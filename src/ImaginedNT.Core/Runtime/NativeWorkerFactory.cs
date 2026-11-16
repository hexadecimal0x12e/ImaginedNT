using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using Microsoft.Win32.SafeHandles;

namespace ImaginedNT.Core.Runtime;

internal sealed unsafe class NativeWorkerFactory : NtObject
{
    private static readonly ConcurrentDictionary<nint, NativeWorkerFactory> Factories = new();
    private static long _nextId;
    private SafeFileHandle _handle;
    private readonly nint _id;
    private int _stopping;
    private int _stackLogged;
    internal ImaginedProcess Process { get; }
    internal ulong StartRoutine { get; }
    internal ulong StartParameter { get; }
    public override ObjectType ObjectType => ObjectType.Unknown;
    public override string TypeName => "WorkerFactory";
    public override nint GetNativeHandle() => _handle.DangerousGetHandle();

    private NativeWorkerFactory(ImaginedProcess process, ulong start, ulong parameter)
    {
        Process = process;
        StartRoutine = start;
        StartParameter = parameter;
        _id = (nint)Interlocked.Increment(ref _nextId);
        _handle = new SafeFileHandle(0, true);
    }

    internal static uint Create(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        if (c.Arg(4) != ulong.MaxValue) return NtStatus.NotSupported;
        if (c.Arg(5) == 0 || c.Process.FindModule(c.Arg(5)) is null) return NtStatus.InvalidParameter;
        if (c.Arg(2) != 0)
        {
            var a = c.ReadObjectAttributes(c.Arg(2));
            if (a.Length != 48) return NtStatus.InvalidParameter;
            if (a.RootDirectory != 0 || !string.IsNullOrEmpty(a.Name) || a.SecurityDescriptor != 0)
                return NtStatus.NotSupported;
        }
        var status = c.Handles.AcquireNative(c.Arg(3), true, out var port);
        if (status != NtStatus.Success) return status;
        using var factory = new NativeWorkerFactory(c.Process, c.Arg(5), c.Arg(6));
        try
        {
            var stackReserve = Math.Max(c.Arg(8), 4UL * 1024 * 1024);
            var stackCommit = Math.Min(Math.Max(c.Arg(9), 64UL * 1024), stackReserve);
            delegate* unmanaged<nint, uint> start = &RunWorker;
            status = HostCreateWorkerFactory(out var handle, c.Arg32(1) | 0x20, 0,
                port!.GetNativeHandle(), -1, (nint)start, factory._id, c.Arg32(7), (nuint)stackReserve, (nuint)stackCommit);
            if (status != NtStatus.Success) return status;
            factory._handle.Dispose();
            factory._handle = new SafeFileHandle(handle, true);
            Factories[factory._id] = factory;
            c.Process.AddWorkerFactory(factory);
            var value = c.Handles.Create(factory, c.Arg32(1));
            try { c.Write(c.Arg(0), value); }
            catch { c.Handles.Close(value); throw; }
            c.Runtime.Trace.Emit(TraceKind.Thread,
                $"worker factory created: handle=0x{value:X}, start={c.Process.DescribeAddress(c.Arg(5))}, maximum={c.Arg32(7)}, stackReserve=0x{stackReserve:X}, stackCommit=0x{stackCommit:X}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
        finally { port!.Release(); }
    }

    internal uint Shutdown(out int pending)
    {
        pending = 0;
        if (Interlocked.Exchange(ref _stopping, 1) != 0) return NtStatus.Success;
        // Late native starts can safely miss this key; no raw GCHandle is passed to the kernel.
        Factories.TryRemove(_id, out _);
        var status = _handle.IsInvalid || _handle.IsClosed ? NtStatus.Success : HostShutdownWorkerFactory(GetNativeHandle(), ref pending);
        Process.Trace.Emit(TraceKind.Thread, $"worker factory shutdown: status=0x{status:X8}, pending={pending}", Process.Id);
        return status;
    }

    [UnmanagedCallersOnly]
    private static uint RunWorker(nint id)
    {
        if (!Factories.TryGetValue(id, out var factory) || Volatile.Read(ref factory._stopping) != 0) return 0;
        var info = stackalloc ulong[6];
        var status = HostQueryThread(-2, 0, (nint)info, 48, 0);
        if (status != NtStatus.Success) return status;
        if (Interlocked.Exchange(ref factory._stackLogged, 1) == 0)
            factory.Process.Trace.Info($"worker factory host stack size=0x{*(ulong*)(info[1] + 8) - *(ulong*)(info[1] + 0x10):X}", factory.Process.Id);
        // Guest TppWorkerThread uses the host TEB. Restore ThreadPoolData before host RtlExitUserThread.
        var slot = (ulong*)(info[1] + 0x1778);
        var previous = *slot;
        try { factory.Process.RunWorkerThread(factory.StartRoutine, factory.StartParameter); }
        catch (Exception ex) { factory.Process.Trace.Error($"worker factory thread failed: {ex}", factory.Process.Id); }
        finally
        {
            try { UnlinkWorker(factory.Process, info[1], *slot); }
            finally { *slot = previous; }
        }
        return 0;
    }

    private static void UnlinkWorker(ImaginedProcess process, ulong teb, ulong entry)
    {
        if (process.IsTerminating || process.UserPebAddress == 0 || entry < *(ulong*)(teb + 0x10) || entry > *(ulong*)(teb + 8) - 16) return;
        var gate = (nint)(process.UserPebAddress + 0x388);
        HostAcquireSrw(gate);
        try
        {
            var next = *(ulong*)entry;
            var previous = *(ulong*)(entry + 8);
            if (!process.Memory.IsReadable(next, 16) || !process.Memory.IsReadable(previous, 16) ||
                *(ulong*)(next + 8) != entry || *(ulong*)previous != entry) return;
            *(ulong*)(next + 8) = previous;
            *(ulong*)previous = next;
        }
        finally { HostReleaseSrw(gate); }
    }

    protected override void OnDispose()
    {
        Shutdown(out _);
        Process.RemoveWorkerFactory(this);
        _handle.Dispose();
    }

    [DllImport("ntdll.dll", EntryPoint = "NtCreateWorkerFactory", ExactSpelling = true)]
    private static extern uint HostCreateWorkerFactory(out nint handle, uint access, nint attributes,
        nint completion, nint process, nint start, nint parameter, uint maximum, nuint reserve, nuint commit);

    [DllImport("ntdll.dll", EntryPoint = "NtShutdownWorkerFactory", ExactSpelling = true)]
    private static extern uint HostShutdownWorkerFactory(nint handle, ref int pending);
    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationThread", ExactSpelling = true)]
    private static extern uint HostQueryThread(nint thread, uint informationClass, nint buffer, uint length, nint returnLength);
    [DllImport("ntdll.dll", EntryPoint = "RtlAcquireSRWLockExclusive", ExactSpelling = true)]
    private static extern void HostAcquireSrw(nint gate);
    [DllImport("ntdll.dll", EntryPoint = "RtlReleaseSRWLockExclusive", ExactSpelling = true)]
    private static extern void HostReleaseSrw(nint gate);
}
