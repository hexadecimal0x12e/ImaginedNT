using System.Runtime.InteropServices;
using System.ComponentModel;
using System.Collections.Concurrent;
using System.Buffers.Binary;
using Iced.Intel;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Native;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Pe;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Intercepts direct <c>syscall</c> instructions in the guest image.  The loader rewrites
/// <c>0F 05</c> to <c>CC CC</c> and a vectored exception handler emulates the syscall from the
/// register context. Static TLS loads also trap so guest code uses a guest thread's TLS vector.
///
/// 安装模式同时接管加载的系统 DLL，避免来宾版本的系统调用进入宿主内核。
/// </summary>
public sealed unsafe class SyscallInterceptor : IDisposable
{
    private const uint EXCEPTION_BREAKPOINT = 0x8000_0003;
    private const int EXCEPTION_CONTINUE_EXECUTION = -1;
    private const int EXCEPTION_CONTINUE_SEARCH = 0;

    private static readonly object ActiveGate = new();
    private static readonly ConcurrentDictionary<ulong, SyscallInterceptor> Targets = new();
    private static IntPtr _vectoredHandler;
    private static NativeExceptionFilter? _filter;
    private static int _referenceCount;

    private readonly object _gate = new();
    private readonly Dictionary<ulong, ushort> _patched = new();
    private readonly Dictionary<ulong, (int Register, int Length)> _tlsReads = new();
    private readonly List<(ulong Address, ulong Size, uint OldProtect)> _pages = new();
    private readonly ImaginedProcess _process;
    private readonly ImaginedRuntime _runtime;
    private readonly TraceLog _trace;
    private readonly PeMappedImage _image;
    private bool _disposed;

    public SyscallInterceptor(ImaginedProcess process, PeMappedImage image, TraceLog trace, bool interceptSyscalls = true)
    {
        _process = process;
        _runtime = process.Runtime;
        _trace = trace;
        _image = image;

        lock (ActiveGate)
        {
            if (_referenceCount == 0)
            {
                delegate* unmanaged<EXCEPTION_POINTERS*, int> handler = &VectoredHandler;
                _filter ??= new NativeExceptionFilter((nint)handler);
                _vectoredHandler = NativeMethods.AddVectoredExceptionHandler(1, _filter.Address);
                if (_vectoredHandler == IntPtr.Zero)
                    throw new InvalidOperationException("AddVectoredExceptionHandler failed");
            }
            _referenceCount++;
        }

        try
        {
            ScanAndPatch(interceptSyscalls);
        }
        catch
        {
            lock (ActiveGate)
            {
                _referenceCount--;
                if (_referenceCount == 0 && _vectoredHandler != IntPtr.Zero)
                {
                    NativeMethods.RemoveVectoredExceptionHandler(_vectoredHandler);
                    _vectoredHandler = IntPtr.Zero;
                }
            }
            RestoreAll();
            throw;
        }
    }

    public int PatchedCount
    {
        get { lock (_gate) return _patched.Count - _tlsReads.Count; }
    }

    private void ScanAndPatch(bool interceptSyscalls)
    {
        var hasStaticTls = _image.Image.Tls is { AddressOfIndex: > 0 };
        var clr = _image.Image.IsCoreCLRManagedAssembly;
        var functions = new List<(uint Start, uint End)>();
        if (clr && _image.Image.DataDirectories[PeImage.ExceptionDirectoryIndex] is { IsPresent: true } exception)
        {
            var data = _image.Image.ReadRva(exception.VirtualAddress, checked((int)exception.Size));
            for (var i = 0; i + 12 <= data.Length; i += 12)
            {
                var start = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(i));
                var end = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(i + 4));
                if (start < end) functions.Add((start, end));
            }
            functions.Sort((a, b) => a.Start.CompareTo(b.Start));
        }
        foreach (var section in _image.Image.Sections)
        {
            if (!section.IsExecutable || section.SizeOfRawData == 0) continue;
            var length = (int)Math.Min(section.SizeOfRawData, section.VirtualSize == 0 ? section.SizeOfRawData : Math.Max(section.VirtualSize, 1u));
            if (length < 2) continue;
            var address = _image.BaseAddress + section.VirtualAddress;
            var size = (ulong)length;
            if (!NativeMethods.VirtualProtect((IntPtr)(long)address, (UIntPtr)size, NativeMethods.PAGE_EXECUTE_READWRITE, out var old))
                throw new Win32Exception(Marshal.GetLastWin32Error(), $"syscall scan: VirtualProtect failed for {_image.Image.FileName}!{section.Name}");

            var syscallCount = 0;
            var tlsReadCount = 0;
            try
            {
                // CLR executable sections also contain IL and metadata; only decode native functions.
                var ranges = clr
                    ? functions.Where(f => f.Start >= section.VirtualAddress && (ulong)f.End <= (ulong)section.VirtualAddress + size)
                    : new[] { (Start: section.VirtualAddress, End: checked(section.VirtualAddress + (uint)length)) };
                foreach (var range in ranges)
                {
                    var decoder = Decoder.Create(64, new ByteArrayCodeReader(_image.Image.ReadRva(range.Start, checked((int)(range.End - range.Start)))));
                    decoder.IP = _image.BaseAddress + range.Start;
                    while (decoder.IP < _image.BaseAddress + range.End)
                    {
                        decoder.Decode(out var instruction);
                        if (decoder.IP > _image.BaseAddress + range.End) break;
                        if (instruction.IsInvalid) continue;
                        var syscall = interceptSyscalls && (instruction.Code == Code.Syscall ||
                            (instruction.Code == Code.Int_imm8 && instruction.Immediate8 == 0x2E));
                        var tlsRead = hasStaticTls && (instruction.Code is Code.Mov_r64_rm64 or Code.Mov_RAX_moffs64) &&
                            instruction.Op1Kind == OpKind.Memory && instruction.SegmentPrefix == Register.GS &&
                            instruction.MemoryBase == Register.None && instruction.MemoryIndex == Register.None &&
                            instruction.MemoryDisplacement64 == 0x58;
                        if (!syscall && !tlsRead) continue;
                        var ip = instruction.IP;
                        // Export redirection may already own this address.
                        if (tlsRead && *(byte*)ip == 0xCC) continue;
                        lock (_gate)
                        {
                            if (!Targets.TryAdd(ip, this))
                                throw new InvalidOperationException($"duplicate instruction trap at 0x{ip:X16}");
                            _patched.Add(ip, *(ushort*)ip);
                            if (tlsRead) _tlsReads.Add(ip, ((int)instruction.Op0Register - (int)Register.RAX, instruction.Length));
                            _filter!.Add(ip);
                            *(byte*)ip = 0xCC;
                            if (syscall) *(byte*)(ip + 1) = 0xCC;
                        }
                        if (syscall) syscallCount++;
                        else tlsReadCount++;
                    }
                }
            }
            finally
            {
                NativeMethods.FlushInstructionCache(NativeMethods.GetCurrentProcess(), (IntPtr)(long)address, (UIntPtr)size);
                if (!NativeMethods.VirtualProtect((IntPtr)(long)address, (UIntPtr)size, old, out _))
                    _trace.Warn($"instruction scan: failed to restore protection for {section.Name}");
                else
                    lock (_gate) _pages.Add((address, size, old));
            }
            if (syscallCount > 0)
                _trace.Emit(TraceKind.Syscall, $"patched {syscallCount} syscall instruction(s) in {_image.Image.FileName}!{section.Name}");
            if (tlsReadCount > 0)
                _trace.Emit(TraceKind.Image, $"virtualized {tlsReadCount} static TLS loads in {_image.Image.FileName}!{section.Name}", _process.Id);
        }
    }

    internal bool TryHandle(ulong exceptionAddress, CONTEXT* context)
    {
        (int Register, int Length) tlsRead;
        lock (_gate)
        {
            if (!_patched.ContainsKey(exceptionAddress)) return false;
            _tlsReads.TryGetValue(exceptionAddress, out tlsRead);
        }
        if (tlsRead.Length != 0)
        {
            var id = NativeMethods.GetCurrentThreadId();
            var tlsThread = _process.FindThreadByNativeId(id) ?? _process.GetOrRegisterHostThread(id);
            (&context->Rax)[tlsRead.Register] = _process.StaticTls.GetVector(tlsThread);
            context->Rip = exceptionAddress + (uint)tlsRead.Length;
            return true;
        }

        var number = (uint)context->Rax;
        var args = new ulong[16];
        args[0] = context->R10;
        args[1] = context->Rdx;
        args[2] = context->R8;
        args[3] = context->R9;
        var caller = exceptionAddress;
        var known = _runtime.Syscalls.TryGetSystemCallName(number, out var name);
        try
        {
            // The caller's stack arguments start after the return address and shadow space.
            caller = _process.Memory.Read<ulong>(context->Rsp);
            var count = known &&
                NativeApiSignatures.TryGet(name, out var signature) ? signature.ArgumentCount : 6;
            for (var i = 4; i < count; i++)
                args[i] = _process.Memory.Read<ulong>(context->Rsp + 0x28 + (ulong)(i - 4) * 8);
        }
        catch
        {
            // no stack arguments; leave them zero
        }

        var nativeId = NativeMethods.GetCurrentThreadId();
        var thread = _process.FindThreadByNativeId(nativeId) ?? _process.GetOrRegisterHostThread(nativeId);
        _trace.Emit(TraceKind.Syscall,
            $"trapped syscall 0x{number:X} ({(known ? name : VirtualSyscallNumbers.NameOf(number))}) at 0x{exceptionAddress:X16} caller=0x{caller:X16}",
            _process.Id, thread.Id);

        var status = _runtime.Syscalls.Dispatch(number, args, caller, out var result, context->Rsp);
        if (thread.HasRequestedExit && thread.ExitTrampolineAddress != 0)
        {
            // The syscall path does not execute a guest `ret`, so redirect RIP to the same
            // per-thread exit trampoline the IAT dispatcher uses.  The trampoline restores the
            // launcher frame and returns into managed code.
            context->Rax = result;
            context->Rip = thread.ExitTrampolineAddress;
            return true;
        }
        context->Rax = NtStatus.IsSuccess(status) ? result : status;
        context->Rip = exceptionAddress + 2;
        return true;
    }

    private void RestoreAll()
    {
        List<(ulong Address, ushort Original)> patches;
        List<(ulong Address, ulong Size, uint OldProtect)> pages;
        lock (_gate)
        {
            patches = _patched.Select(kv => (kv.Key, kv.Value)).ToList();
            _patched.Clear();
            _tlsReads.Clear();
            pages = _pages.ToList();
            _pages.Clear();
        }

        foreach (var (address, original) in patches)
        {
            try
            {
                if (NativeMethods.VirtualProtect((IntPtr)(long)address, (UIntPtr)2, NativeMethods.PAGE_EXECUTE_READWRITE, out var old))
                {
                    *(ushort*)(long)address = original;
                    NativeMethods.FlushInstructionCache(NativeMethods.GetCurrentProcess(), (nint)address, (UIntPtr)2);
                    NativeMethods.VirtualProtect((IntPtr)(long)address, (UIntPtr)2, old, out _);
                }
            }
            catch { }
            Targets.TryRemove(address, out _);
            _filter!.Remove(address);
        }

        foreach (var (address, size, old) in pages)
        {
            try { NativeMethods.VirtualProtect((IntPtr)(long)address, (UIntPtr)size, old, out _); } catch { }
        }
    }

    [UnmanagedCallersOnly]
    private static int VectoredHandler(EXCEPTION_POINTERS* pointers)
    {
        try
        {
            var record = pointers->ExceptionRecord;
            if (record is null || record->ExceptionCode != EXCEPTION_BREAKPOINT) return EXCEPTION_CONTINUE_SEARCH;
            var context = pointers->ContextRecord;
            if (context is null) return EXCEPTION_CONTINUE_SEARCH;
            var address = (ulong)(long)record->ExceptionAddress;
            if (!Targets.TryGetValue(address, out var interceptor)) return EXCEPTION_CONTINUE_SEARCH;
            try
            {
                if (interceptor.TryHandle(address, context)) return EXCEPTION_CONTINUE_EXECUTION;
            }
            catch (Exception ex)
            {
                lock (interceptor._gate)
                {
                    if (interceptor._patched.ContainsKey(address) && !interceptor._tlsReads.ContainsKey(address))
                    {
                        context->Rip = address + 2;
                        context->Rax = NtStatus.NotImplemented;
                        return EXCEPTION_CONTINUE_EXECUTION;
                    }
                }
                interceptor._trace.Error($"guest static TLS access failed at 0x{address:X16}: {ex}", interceptor._process.Id);
            }
        }
        catch
        {
            // fall through to the next handler
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    public void Dispose()
    {
        lock (ActiveGate)
        {
            if (_disposed) return;
            _disposed = true;
            _referenceCount--;
            if (_referenceCount <= 0)
            {
                _referenceCount = 0;
                if (_vectoredHandler != IntPtr.Zero)
                {
                    NativeMethods.RemoveVectoredExceptionHandler(_vectoredHandler);
                    _vectoredHandler = IntPtr.Zero;
                }
            }
        }
        RestoreAll();
    }

    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EXCEPTION_RECORD
    {
        [FieldOffset(0)] public uint ExceptionCode;
        [FieldOffset(4)] public uint ExceptionFlags;
        [FieldOffset(8)] public IntPtr ExceptionRecord;
        [FieldOffset(16)] public IntPtr ExceptionAddress;
        [FieldOffset(24)] public uint NumberParameters;
        [FieldOffset(32)] public fixed ulong ExceptionInformation[15];
    }

    [StructLayout(LayoutKind.Explicit)]
    internal unsafe struct EXCEPTION_POINTERS
    {
        [FieldOffset(0)] public EXCEPTION_RECORD* ExceptionRecord;
        [FieldOffset(8)] public CONTEXT* ContextRecord;
    }

    [StructLayout(LayoutKind.Explicit, Size = 0x4D0)]
    internal struct CONTEXT
    {
        [FieldOffset(0x30)] public uint ContextFlags;
        [FieldOffset(0x44)] public uint EFlags;
        [FieldOffset(0x48)] public ulong Dr0;
        [FieldOffset(0x50)] public ulong Dr1;
        [FieldOffset(0x58)] public ulong Dr2;
        [FieldOffset(0x60)] public ulong Dr3;
        [FieldOffset(0x68)] public ulong Dr6;
        [FieldOffset(0x70)] public ulong Dr7;
        [FieldOffset(0x78)] public ulong Rax;
        [FieldOffset(0x80)] public ulong Rcx;
        [FieldOffset(0x88)] public ulong Rdx;
        [FieldOffset(0x90)] public ulong Rbx;
        [FieldOffset(0x98)] public ulong Rsp;
        [FieldOffset(0xA0)] public ulong Rbp;
        [FieldOffset(0xA8)] public ulong Rsi;
        [FieldOffset(0xB0)] public ulong Rdi;
        [FieldOffset(0xB8)] public ulong R8;
        [FieldOffset(0xC0)] public ulong R9;
        [FieldOffset(0xC8)] public ulong R10;
        [FieldOffset(0xD0)] public ulong R11;
        [FieldOffset(0xD8)] public ulong R12;
        [FieldOffset(0xE0)] public ulong R13;
        [FieldOffset(0xE8)] public ulong R14;
        [FieldOffset(0xF0)] public ulong R15;
        [FieldOffset(0xF8)] public ulong Rip;
    }
}
