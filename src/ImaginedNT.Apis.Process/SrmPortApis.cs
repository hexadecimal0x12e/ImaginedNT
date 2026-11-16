using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Collections.Concurrent;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static unsafe class SrmPortApis
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, SrmState> States = new();

    private sealed class SrmState
    {
        internal readonly object Gate = new();
        internal ImaginedProcess? Owner;
        internal bool Pending, Listening, Accepted;
        internal volatile bool Connected, Closed;
        internal ulong View;
        internal readonly ConcurrentDictionary<(int Owner, ulong Process, ulong Thread, uint Message), byte> NativeRequests = new();
    }

    private sealed class SrmPort(SrmState state, int role) : NtObject
    {
        internal SrmState State { get; } = state;
        internal int Role { get; } = role; // listener, SRM command connection, LSA callback connection
        public override ObjectType ObjectType => ObjectType.Unknown;
        public override string TypeName => "ALPC Port";
        protected override void OnDispose()
        {
            lock (State.Gate)
                if (Role != 0 || !State.Accepted) State.Closed = true;
        }
    }

    internal static uint CreateCallback(ApiCallContext c)
    {
        if (!c.Thread.EffectiveToken.IsSystem || c.Process.SessionId != 0) return NtStatus.AccessDenied;
        var state = States.GetOrCreateValue(c.Runtime);
        lock (state.Gate)
        {
            if (state.Owner is not null) return NtStatus.ObjectNameCollision;
            state.Owner = c.Process;
            state.Pending = state.Listening = state.Accepted = state.Connected = state.Closed = false;
            using var port = new SrmPort(state, 0) { Security = new ResourceSecurity([new("S-1-5-18", 0x1F0001)]) };
            var handle = c.Handles.Create(port, 0x1F0001, name: @"\SeLsaCommandPort");
            if (handle == 0) return NtStatus.AccessDenied;
            c.Write(c.Arg(0), handle);
            return NtStatus.Success;
        }
    }

    internal static uint ConnectMonitor(ApiCallContext c)
    {
        if (!States.TryGetValue(c.Runtime, out var state) || state.Owner != c.Process || !c.Thread.EffectiveToken.IsSystem) return NtStatus.AccessDenied;
        if (c.Arg(3) != 0 || c.Arg(4) != 0 || c.Arg(6) != 0) return NtStatus.NotSupported;
        if (!c.Memory.IsReadable(c.Arg(2), 12)) return NtStatus.AccessViolation;
        if (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 4)) return NtStatus.AccessViolation;
        if (c.Arg(7) != 0 && !c.Memory.IsWritable(c.Arg(7), 4)) return NtStatus.AccessViolation;
        lock (state.Gate)
        {
            if (state.Closed || state.Pending) return 0xC0000041;
            using var port = new SrmPort(state, 1);
            var handle = c.Handles.Create(port, 0x1F0001);
            c.Write(c.Arg(0), handle);
            if (c.Arg(5) != 0) c.Write(c.Arg(5), 512u);
            if (c.Arg(7) != 0) c.Write(c.Arg(7), 0u);
            state.Pending = true;
            c.Runtime.Trace.Info("SRM command channel connected; LSA callback pending", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtListenPort", ApiCategory.Object, "ntdll!ZwListenPort")]
    private static ulong Listen(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not SrmPort port) return CallNative(c, 1);
        if (port.Role != 0) return NtStatus.ObjectTypeMismatch;
        if (!c.Memory.IsWritable(c.Arg(1), 40)) return NtStatus.AccessViolation;
        while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked)
        {
            lock (port.State.Gate)
            {
                if (port.State.Closed) return 0xC0000037;
                if (port.State.Pending && !port.State.Listening)
                {
                    c.WriteBytes(c.Arg(1), new byte[40]);
                    c.Write(c.Arg(1) + 2, (ushort)40);
                    c.Write(c.Arg(1) + 4, (ushort)10);
                    c.Write(c.Arg(1) + 8, 4UL);
                    c.Write(c.Arg(1) + 24, 1u);
                    c.Write(c.Arg(1) + 32, 0x10000UL);
                    port.State.Listening = true;
                    return NtStatus.Success;
                }
            }
            HostWait(c.Process.ExitWaitHandle, 100);
        }
        return NtStatus.ProcessIsTerminating;
    }

    [VirtualApi("ntdll.dll", "NtAcceptConnectPort", ApiCategory.Object, "ntdll!ZwAcceptConnectPort")]
    private static ulong Accept(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8) || !c.Memory.IsReadable(c.Arg(2), 40)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        if (c.Read<ulong>(c.Arg(2) + 8) != 4) return AcceptNative(c);
        if (!States.TryGetValue(c.Runtime, out var state) || state.Owner != c.Process) return NtStatus.InvalidCid;
        if (c.Arg(4) != 0) return NtStatus.NotSupported;
        if (c.Arg(5) != 0 && (!c.Memory.IsWritable(c.Arg(5), 24) || c.Read<uint>(c.Arg(5)) != 24)) return NtStatus.InvalidParameter;
        lock (state.Gate)
        {
            if (!state.Listening || state.Accepted || state.Closed || c.Read<uint>(c.Arg(2) + 24) != 1) return NtStatus.InvalidParameter;
            if (!c.ArgBool(3))
            {
                state.Closed = true;
                return NtStatus.Success;
            }
            var status = c.Memory.TryAllocate(0, 0x10000, MemoryProtection.ReadWrite,
                AllocationType.Reserve | AllocationType.Commit, out state.View, out _, "SRM shared callback view");
            if (status != NtStatus.Success) return status;
            using var port = new SrmPort(state, 2);
            c.Write(c.Arg(0), c.Handles.Create(port, 0x1F0001));
            if (c.Arg(5) != 0)
            {
                c.Write(c.Arg(5) + 8, 0x10000UL);
                c.Write(c.Arg(5) + 16, state.View);
            }
            state.Accepted = true;
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtCompleteConnectPort", ApiCategory.Object, "ntdll!ZwCompleteConnectPort")]
    private static ulong Complete(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not SrmPort port) return CallNative(c);
        lock (port.State.Gate)
        {
            if (port.Role != 2 || !port.State.Accepted || port.State.Closed) return NtStatus.InvalidParameter;
            port.State.Connected = true;
            c.Runtime.Trace.Info("SRM callback channel established", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtRequestWaitReplyPort", ApiCategory.Object, "ntdll!ZwRequestWaitReplyPort")]
    private static ulong RequestReply(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not SrmPort port) return CallNative(c, 2);
        if (port.Role != 1 || !port.State.Connected || port.State.Closed) return 0xC0000037;
        if (!c.Memory.IsReadable(c.Arg(1), 48) || !c.Memory.IsWritable(c.Arg(2), 48)) return NtStatus.AccessViolation;
        var length = c.Read<ushort>(c.Arg(1) + 2);
        if (length < 48 || length > 512 || !c.Memory.IsReadable(c.Arg(1), length)) return NtStatus.InvalidParameter;
        var api = c.Read<uint>(c.Arg(1) + 40);
        c.WriteBytes(c.Arg(2), c.ReadBytes(c.Arg(1), 48));
        c.Write(c.Arg(2), (ushort)8);
        c.Write(c.Arg(2) + 2, (ushort)48);
        c.Write(c.Arg(2) + 4, (ushort)2);
        c.Write(c.Arg(2) + 40, NtStatus.NotSupported);
        c.Runtime.Trace.Warn($"SRM request unsupported: api={api}, length={length - 48}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtReplyWaitReceivePort", ApiCategory.Object, "ntdll!ZwReplyWaitReceivePort")]
    [VirtualApi("ntdll.dll", "NtReplyWaitReceivePortEx", ApiCategory.Object, "ntdll!ZwReplyWaitReceivePortEx")]
    private static ulong ReplyReceive(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not SrmPort port) return CallNative(c, 3);
        if (port.Role != 2 || c.Arg(2) != 0) return NtStatus.InvalidParameter;
        if (!c.Memory.IsWritable(c.Arg(3), 40) || c.Arg(1) != 0 && !c.Memory.IsWritable(c.Arg(1), 8)) return NtStatus.AccessViolation;
        while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked && !port.State.Closed)
            HostWait(c.Process.ExitWaitHandle, 100);
        return NtStatus.ProcessIsTerminating;
    }

    private static ulong CallNative(ApiCallContext c, int receive = -1)
    {
        if (!c.Handles.TryGet(c.Arg(0), out var obj) || obj is not NativeAlpcPort) return NtStatus.ObjectTypeMismatch;
        if (receive >= 0 && !c.Memory.IsWritable(c.Arg(receive), 512)) return NtStatus.AccessViolation;
        var status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        try
        {
            var address = c.Runtime.NativeApis.Resolve("ntdll.dll", c.Name, null, out _);
            if (address == 0) return NtStatus.NotImplemented;
            var call = (delegate* unmanaged<ulong, ulong, ulong, ulong, ulong, ulong>)address;
            status = (uint)call((ulong)port!.GetNativeHandle(), c.Arg(1), c.Arg(2), c.Arg(3), c.Arg(4));
            if (status == NtStatus.Success && receive >= 0 && (c.Read<ushort>(c.Arg(receive) + 4) & 0xFFF) == 10)
                States.GetOrCreateValue(c.Runtime).NativeRequests.TryAdd((c.Process.Id, c.Read<ulong>(c.Arg(receive) + 8),
                    c.Read<ulong>(c.Arg(receive) + 16), c.Read<uint>(c.Arg(receive) + 24)), 0);
            return status;
        }
        finally { port!.Release(); }
    }

    private static uint AcceptNative(ApiCallContext c)
    {
        if (c.Arg(4) != 0) return NtStatus.NotSupported;
        if (!States.TryGetValue(c.Runtime, out var state) || !state.NativeRequests.TryRemove((c.Process.Id,
            c.Read<ulong>(c.Arg(2) + 8), c.Read<ulong>(c.Arg(2) + 16), c.Read<uint>(c.Arg(2) + 24)), out _)) return NtStatus.InvalidCid;
        if (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 24)) return NtStatus.AccessViolation;
        var status = HostAccept(out var handle, (nint)c.Arg(1), (nint)c.Arg(2), c.ArgBool(3), 0, (nint)c.Arg(5));
        if (status != NtStatus.Success || !c.ArgBool(3)) return status;
        using var port = new NativeAlpcPort(c.Process, handle, null, null);
        lock (c.Process.LifecycleGate)
        {
            if (c.Process.IsTerminating || c.Process.DisposalRequested) return NtStatus.ProcessIsTerminating;
            lock (c.Runtime.StateGate) c.Runtime.AlpcPorts.Add(port);
            c.Write(c.Arg(0), c.Handles.Create(port, 0x1F0001));
            return NtStatus.Success;
        }
    }

    [DllImport("ntdll.dll", EntryPoint = "NtAcceptConnectPort", ExactSpelling = true)]
    private static extern uint HostAccept(out nint port, nint context, nint request, [MarshalAs(UnmanagedType.U1)] bool accept, nint serverView, nint clientView);
    [DllImport("kernel32.dll", EntryPoint = "WaitForSingleObject", ExactSpelling = true)]
    private static extern uint HostWait(nint handle, uint timeout);
}
