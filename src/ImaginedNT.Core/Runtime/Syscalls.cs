using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Virtual syscall numbers understood by the managed layer.  These are deliberately in a
/// private range: a real Windows syscall number is meaningless without a matching kernel ABI,
/// so ImaginedNT only claims numbers it can emulate completely.  A future port would replace
/// this table with ntdll stub parsing and a per-build syscall map.
/// </summary>
public static class VirtualSyscallNumbers
{
    public const uint NtImaginedTest = 0x1000;
    public const uint NtImaginedGetProcessId = 0x1001;
    public const uint NtImaginedGetThreadId = 0x1002;
    public const uint NtImaginedQuerySystemTime = 0x1003;
    public const uint NtImaginedAllocate = 0x1010;
    public const uint NtImaginedFree = 0x1011;
    public const uint NtImaginedWrite = 0x1020;
    public const uint NtImaginedExitThread = 0x1021;

    public static string NameOf(uint number) => number switch
    {
        NtImaginedTest => "NtImaginedTest",
        NtImaginedGetProcessId => "NtImaginedGetProcessId",
        NtImaginedGetThreadId => "NtImaginedGetThreadId",
        NtImaginedQuerySystemTime => "NtImaginedQuerySystemTime",
        NtImaginedAllocate => "NtImaginedAllocate",
        NtImaginedFree => "NtImaginedFree",
        NtImaginedWrite => "NtImaginedWrite",
        NtImaginedExitThread => "NtImaginedExitThread",
        _ => $"0x{number:X}"
    };
}

public delegate ulong SyscallHandler(SyscallContext context);

public sealed class SyscallContext
{
    public required ImaginedRuntime Runtime { get; init; }
    public required ImaginedProcess Process { get; init; }
    public required ImaginedThread Thread { get; init; }
    public required uint Number { get; init; }
    public required ulong[] Arguments { get; init; }
    public required ulong ReturnAddress { get; init; }
    public ulong Arg(int index) => index >= 0 && index < Arguments.Length ? Arguments[index] : 0;
}

public sealed class SyscallDispatcher
{
    private readonly Dictionary<uint, (string Name, SyscallHandler Handler)> _handlers = new();
    private readonly ImaginedRuntime _runtime;

    public SyscallDispatcher(ImaginedRuntime runtime)
    {
        _runtime = runtime;
        Register(VirtualSyscallNumbers.NtImaginedTest, "NtImaginedTest", ctx => 41);
        Register(VirtualSyscallNumbers.NtImaginedGetProcessId, "NtImaginedGetProcessId", ctx => (ulong)ctx.Process.Id);
        Register(VirtualSyscallNumbers.NtImaginedGetThreadId, "NtImaginedGetThreadId", ctx => (ulong)ctx.Thread.Id);
        Register(VirtualSyscallNumbers.NtImaginedQuerySystemTime, "NtImaginedQuerySystemTime", ctx => (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
        Register(VirtualSyscallNumbers.NtImaginedAllocate, "NtImaginedAllocate", ctx =>
        {
            var size = ctx.Arg(0);
            var protection = (MemoryProtection)ctx.Arg(1);
            if (protection == 0) protection = MemoryProtection.ReadWrite;
            var status = ctx.Process.Memory.TryAllocate(0, size, protection, AllocationType.Commit | AllocationType.Reserve,
                out var baseAddress, out _, "syscall allocation");
            return NtStatus.IsSuccess(status) ? baseAddress : 0;
        });
        Register(VirtualSyscallNumbers.NtImaginedFree, "NtImaginedFree", ctx =>
        {
            var status = ctx.Process.Memory.TryFree(ctx.Arg(0), 0, FreeType.Release);
            return status;
        });
        Register(VirtualSyscallNumbers.NtImaginedWrite, "NtImaginedWrite", ctx =>
        {
            var address = ctx.Arg(0);
            var length = (int)Math.Min(ctx.Arg(1), 1 << 20);
            var bytes = ctx.Process.Memory.ReadBytes(address, length);
            var stdout = _runtime.Options.StandardOutput;
            stdout.Write(bytes, 0, bytes.Length);
            stdout.Flush();
            return (ulong)bytes.Length;
        });
        Register(VirtualSyscallNumbers.NtImaginedExitThread, "NtImaginedExitThread", ctx =>
        {
            ctx.Process.ExitCurrentThread((int)ctx.Arg(0));
            return Nt.NtStatus.Success;
        });
    }

    public int Count => _handlers.Count;

    internal bool TryGetSystemCallName(uint number, out string name) => _runtime.Installation is { } installation
        ? installation.TryGetSyscall(number, out name) : NativeSyscallMap.TryGetName(number, out name);

    public void Register(uint number, string name, SyscallHandler handler)
    {
        if (!_handlers.TryAdd(number, (name, handler)))
            throw new InvalidOperationException($"duplicate syscall number 0x{number:X}");
    }

    public uint Dispatch(uint number, ulong[] args, ulong returnAddress, out ulong result, ulong returnAddressSlot = 0)
    {
        result = 0;
        // Isolated User Mode syscalls (the 0x8000000 range issued by iumbase.dll/IUMDLL.dll).
        // There is no virtual IUM service, but bcryptPrimitives' DllMain asks it for the FIPS
        // mode and for a seed during initialisation and refuses to load when the query fails.
        // IumCrypto (0x8000005) therefore answers those two requests itself and reports every
        // other command as unsupported, which is what the iumbase wrapper expects.
        if (number is >= 0x8000000 and < 0x8001000)
        {
            var iumProcess = _runtime.GetCurrentThread()?.Process;
            if (number == 0x8000005 && iumProcess is not null && args.Length != 0 && args[0] != 0)
            {
                var memory = iumProcess.Memory;
                var request = args[0];
                if (memory.IsReadable(request, 0x78))
                {
                    var command = memory.Read<ushort>(request);
                    if (command == 5)
                    {
                        var fipsMode = memory.Read<ulong>(request + 0x60);
                        if (fipsMode != 0 && memory.IsWritable(fipsMode, 4)) memory.Write(fipsMode, 0u);
                        _runtime.Trace.Emit(TraceKind.Syscall,
                            $"IUM syscall 0x{number:X} command=5 (FIPS mode) -> FIPS off", iumProcess.Id);
                        return Nt.NtStatus.Success;
                    }
                    if (command == 4)
                    {
                        // Seed request: the caller passes the destination buffer in the request (bcrypt
                        // seeds its primitive state from it).  The length field is sometimes zero, so
                        // fill the buffer with the default primitive seed size and report it back.
                        var seedBuffer = memory.Read<ulong>(request + 0x40);
                        if (seedBuffer == 0) seedBuffer = memory.Read<ulong>(request + 0x60);
                        var seedSize = memory.Read<ulong>(request + 0x60);
                        var length = seedSize is > 0 and <= 64 ? (int)seedSize : 32;
                        if (seedBuffer != 0 && memory.IsWritable(seedBuffer, (ulong)length))
                        {
                            var seed = new byte[length];
                            Random.Shared.NextBytes(seed);
                            memory.WriteBytes(seedBuffer, seed);
                            memory.Write(request + 0x70, (ulong)length);
                            _runtime.Trace.Emit(TraceKind.Syscall,
                                $"IUM syscall 0x{number:X} command=4 (seed) -> {length} bytes at 0x{seedBuffer:X}", iumProcess.Id);
                            return Nt.NtStatus.Success;
                        }
                    }
                }
            }
            var iumDetail = number == 0x8000005 && iumProcess is not null && args.Length != 0 && args[0] != 0 &&
                            iumProcess.Memory.IsReadable(args[0], 0x78)
                ? $", command=0x{iumProcess.Memory.Read<ushort>(args[0]):X}, arg40=0x{iumProcess.Memory.Read<ulong>(args[0] + 0x40):X}, arg60=0x{iumProcess.Memory.Read<ulong>(args[0] + 0x60):X}"
                : "";
            _runtime.Trace.Emit(TraceKind.Syscall,
                $"IUM syscall 0x{number:X} -> STATUS_NOT_SUPPORTED (virtual){iumDetail}", iumProcess?.Id ?? (_runtime.GetCurrentThread()?.Process.Id ?? 0));
            return Nt.NtStatus.NotSupported;
        }
        if (!_handlers.TryGetValue(number, out var entry) || _runtime.Installation is not null)
        {
            // Installation numbers take precedence over sample syscalls, including win32k's 0x1000 range.
            if (TryGetSystemCallName(number, out var nativeName))
            {
                var module = _runtime.Installation is not null && number >= 0x1000 ? "win32u" : "ntdll";
                var status = _runtime.DispatchManagedByName(module, nativeName, args, returnAddress, out result, returnAddressSlot);
                _runtime.Trace.Emit(TraceKind.Syscall,
                    $"syscall 0x{number:X} {nativeName} -> 0x{result:X} status=0x{status:X} caller=0x{returnAddress:X16}",
                    _runtime.GetCurrentThread()?.Process.Id ?? 0);
                return status;
            }

            _runtime.Trace.Emit(TraceKind.Syscall, $"unhandled syscall 0x{number:X} from 0x{returnAddress:X16}", _runtime.GetCurrentThread()?.Process.Id ?? 0);
            return Nt.NtStatus.NotImplemented;
        }

        var nativeId = Native.NativeMethods.GetCurrentThreadId();
        var thread = _runtime.GetCurrentThread() ?? _runtime.PrimaryProcess?.GetOrRegisterHostThread(nativeId);
        var process = thread?.Process;
        if (process is null || thread is null) return Nt.NtStatus.ProcessIsTerminating;
        var context = new SyscallContext
        {
            Runtime = _runtime,
            Process = process,
            Thread = thread,
            Number = number,
            Arguments = args,
            ReturnAddress = returnAddress
        };

        try
        {
            result = entry.Handler(context);
            _runtime.Trace.Emit(TraceKind.Syscall,
                $"syscall 0x{number:X} {entry.Name} -> 0x{result:X} caller=0x{returnAddress:X16}", process.Id, thread.Id);
            return Nt.NtStatus.Success;
        }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"syscall {entry.Name} failed: {ex.GetType().Name}: {ex.Message}", process.Id, thread.Id);
            result = 0;
            return Nt.NtStatus.NotImplemented;
        }
    }
}
