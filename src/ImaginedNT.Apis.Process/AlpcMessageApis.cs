using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static unsafe partial class AlpcApis
{
    private sealed record SendingMessage(AccessToken Token, uint Level, ulong ModifiedId);
    private sealed record ReceivedMessage(ulong Pid, ulong Tid, SendingMessage Identity);
    private sealed class MessageIds
    {
        public ConcurrentDictionary<(int Owner, uint Id, ulong Pid, ulong Tid), ReceivedMessage> Entries { get; } = new();
        public ConcurrentDictionary<uint, SendingMessage> Sending { get; } = new();
        public ConcurrentDictionary<(uint Tid, uint Id), SendingMessage> Sent { get; } = new();
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, MessageIds> Messages = new();

    private static uint CheckMessageAttributes(ApiCallContext c, ulong address, bool receive = false)
    {
        if (address == 0) return NtStatus.Success;
        if (!c.Memory.IsWritable(address, 8)) return NtStatus.AccessViolation;
        var allocated = c.Read<uint>(address);
        if ((c.Read<uint>(address + 4) & ~allocated) != 0) return NtStatus.InvalidParameter;
        if ((allocated & ~0xFE000000u) != 0) return NtStatus.InvalidParameter;
        if (!c.Memory.IsWritable(address, HostGetHeaderSize(allocated))) return NtStatus.AccessViolation;
        if (!receive && (c.Read<uint>(address + 4) & ~0xA2000000u) != 0)
        {
            c.Runtime.Trace.Warn($"ALPC message attributes unsupported: allocated=0x{allocated:X8}, valid=0x{c.Read<uint>(address + 4):X8}, " +
                $"data={Convert.ToHexString(c.ReadBytes(address, checked((int)HostGetHeaderSize(allocated))))}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotSupported;
        }
        return NtStatus.Success;
    }

    private static uint CaptureMessage(ApiCallContext c, ulong address, out byte[]? message)
    {
        message = null;
        if (!c.Memory.IsReadable(address, 40)) return NtStatus.AccessViolation;
        var length = c.Read<ushort>(address + 2);
        if (length < 40 || c.Read<ushort>(address) > length - 40) return NtStatus.InvalidParameter;
        if (!c.Memory.IsReadable(address, length)) return NtStatus.AccessViolation;
        message = c.ReadBytes(address, length);
        return NtStatus.Success;
    }

    private static uint RestoreMessageIds(ApiCallContext c, byte[] message)
    {
        var key = (c.Process.Id, BitConverter.ToUInt32(message, 24), BitConverter.ToUInt64(message, 8), BitConverter.ToUInt64(message, 16));
        if (Messages.GetOrCreateValue(c.Runtime).Entries.TryGetValue(key, out var ids))
        {
            BitConverter.TryWriteBytes(message.AsSpan(8), ids.Pid);
            BitConverter.TryWriteBytes(message.AsSpan(16), ids.Tid);
            return NtStatus.Success;
        }
        // New requests receive a kernel-assigned client ID; replies must refer to a received message.
        return (BitConverter.ToUInt16(message, 4) & 0xFFF) is 2 or 10 ? NtStatus.InvalidCid : NtStatus.Success;
    }

    private static uint VirtualizeMessageIds(ApiCallContext c, ulong address, ulong capacity)
    {
        if (capacity < 40 || !c.Memory.IsReadable(address, 40)) return NtStatus.InfoLengthMismatch;
        var length = c.Read<ushort>(address + 2);
        if (length < 40 || length > capacity || c.Read<ushort>(address) > length - 40) return NtStatus.InfoLengthMismatch;
        var pid = c.Read<ulong>(address + 8);
        var tid = c.Read<ulong>(address + 16);
        if (pid == 0 && tid == 0) return NtStatus.Success;
        if (pid != (ulong)Environment.ProcessId) return NtStatus.InvalidCid;
        var sender = c.Runtime.FindThreadByNativeId((uint)tid) ?? c.Runtime.Processes
            .SelectMany(p => p.Threads).FirstOrDefault(t => t.NativeId == tid);
        if (sender is null) return NtStatus.InvalidCid;
        if ((c.Read<ushort>(address + 4) & 0xFFF) is 1 or 10)
        {
            var messages = Messages.GetOrCreateValue(c.Runtime);
            var id = c.Read<uint>(address + 24);
            if (!messages.Sent.TryRemove(((uint)tid, id), out var identity) && !messages.Sending.TryGetValue((uint)tid, out identity))
                identity = new(sender.EffectiveToken.Clone(), 0, sender.EffectiveToken.Id);
            messages.Entries[(c.Process.Id, id, (ulong)sender.Process.Id, (ulong)sender.Id)] = new(pid, tid, identity);
        }
        c.Write(address + 8, (ulong)sender.Process.Id);
        c.Write(address + 16, (ulong)sender.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtAlpcSendWaitReceivePort", ApiCategory.Object, "ntdll!ZwAlpcSendWaitReceivePort")]
    internal static ulong SendWaitReceive(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort alpc) return NtStatus.ObjectTypeMismatch;
        byte[]? send = null;
        if (c.Arg(2) != 0)
        {
            status = CaptureMessage(c, c.Arg(2), out send);
            if (status != NtStatus.Success) return status;
            status = RestoreMessageIds(c, send!);
            if (status != NtStatus.Success) return status;
        }
        foreach (var index in new[] { 3, 6 })
        {
            status = CheckMessageAttributes(c, c.Arg(index), index == 6);
            if (status != NtStatus.Success) return status;
        }
        ulong capacity = 0;
        if (c.Arg(4) != 0)
        {
            if (!c.Memory.IsReadable(c.Arg(5), 8) || !c.Memory.IsWritable(c.Arg(5), 8)) return NtStatus.AccessViolation;
            capacity = c.Read<ulong>(c.Arg(5));
            if (capacity > 0x10000) return NtStatus.InvalidParameter;
            if (!c.Memory.IsWritable(c.Arg(4), capacity)) return NtStatus.AccessViolation;
        }
        if (c.Arg(7) != 0 && !c.Memory.IsReadable(c.Arg(7), 8)) return NtStatus.AccessViolation;
        status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        var traceRpc = string.Equals(alpc.FullPath, @"\RPC Control\lsapolicylookup", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alpc.FullPath, @"\RPC Control\ntsvcs", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alpc.FullPath, @"\RPC Control\epmapper", StringComparison.OrdinalIgnoreCase);
        var messages = Messages.GetOrCreateValue(c.Runtime);
        messages.Sending.TryGetValue(c.Thread.NativeId, out var previousSend);
        var sourceToken = !alpc.DynamicTracking && alpc.ConnectionToken is { } token ? token : c.Thread.EffectiveToken;
        var identity = send is null ? null : new SendingMessage(sourceToken.Clone(), alpc.ImpersonationLevel, sourceToken.Id);
        if (identity is not null) messages.Sending[c.Thread.NativeId] = identity;
        try
        {
            // Request only attributes whose payloads can cross the virtual handle boundary.
            // The kernel retains responsibility for rejecting messages that require other attributes.
            var receiveAttributes = c.Arg(6) == 0 ? null : new byte[HostGetHeaderSize(c.Read<uint>(c.Arg(6)) & 0xFE000000u)];
            if (receiveAttributes is not null)
                BitConverter.TryWriteBytes(receiveAttributes.AsSpan(), c.Read<uint>(c.Arg(6)) & 0xA2000000u);
            do
            {
                if (c.Process.IsTerminating || c.Runtime.IsBugChecked) return NtStatus.ProcessIsTerminating;
                long timeout = -1000000;
                var poll = send is null && c.Arg(4) != 0 && c.Arg(7) == 0;
                if (send is not null && (traceRpc || c.Process.LoadedModules.Any(m => m.Image.FileName.Equals("rpcepmap.dll", StringComparison.OrdinalIgnoreCase))))
                    c.Runtime.Trace.Emit(TraceKind.Api, $"ALPC RPC send: port={alpc.FullPath}, pid={c.Process.Id}, tid={c.Thread.Id}, type={BitConverter.ToUInt16(send, 4) & 0xFFF}, length={send.Length}, id={BitConverter.ToUInt32(send, 24)}, payload={Convert.ToHexString(send.AsSpan(Math.Min(40, send.Length), Math.Min(1024, Math.Max(0, send.Length - 40))))}",
                        c.Process.Id, c.Thread.Id);
                fixed (byte* message = send)
                fixed (byte* attributes = receiveAttributes)
                    status = HostSendWaitReceive(port!.GetNativeHandle(), c.Arg32(1), (nint)message, (nint)c.Arg(3),
                        (nint)c.Arg(4), (nint)c.Arg(5), (nint)attributes, poll ? (nint)(&timeout) : (nint)c.Arg(7));
                if (traceRpc && status == NtStatus.Success && send is not null)
                {
                    var responseLength = c.Arg(4) == 0 ? 0 : c.Read<ushort>(c.Arg(4) + 2);
                    var response = c.Arg(4) == 0 ? "none" : $"type={c.Read<ushort>(c.Arg(4) + 4) & 0xFFF}, length={responseLength}, id={c.Read<uint>(c.Arg(4) + 24)}, payload={Convert.ToHexString(c.ReadBytes(c.Arg(4) + 40, Math.Min(1024, Math.Max(0, responseLength - 40))))}";
                    c.Runtime.Trace.Emit(TraceKind.Api, $"ALPC RPC completed: port={alpc.FullPath}, pid={c.Process.Id}, tid={c.Thread.Id}, response={response}",
                        c.Process.Id, c.Thread.Id);
                }
                if (status != NtStatus.WaitTimeout || !poll) break;
                c.Write(c.Arg(5), capacity);
            } while (true);
            if (status == NtStatus.Success && send is not null && c.Arg(4) == 0 &&
                (BitConverter.ToUInt16(send, 4) & 0xFFF) is 0 or 1)
                messages.Sent[(c.Thread.NativeId, BitConverter.ToUInt32(send, 24))] = identity!;
            if (status == NtStatus.Success && receiveAttributes is not null)
            {
                c.WriteBytes(c.Arg(6), receiveAttributes);
            }
            if (status == NtStatus.Success && c.Arg(4) != 0)
                status = VirtualizeMessageIds(c, c.Arg(4), Math.Min(capacity, c.Read<ulong>(c.Arg(5))));
            if (status == NtStatus.Success && send is not null && (BitConverter.ToUInt16(send, 4) & 0xFFF) == 2)
                Messages.GetOrCreateValue(c.Runtime).Entries.TryRemove((c.Process.Id, BitConverter.ToUInt32(send, 24),
                    c.Read<ulong>(c.Arg(2) + 8), c.Read<ulong>(c.Arg(2) + 16)), out _);
            return status;
        }
        finally
        {
            if (previousSend is not null) messages.Sending[c.Thread.NativeId] = previousSend;
            else messages.Sending.TryRemove(c.Thread.NativeId, out _);
            port!.Release();
        }
    }

    [VirtualApi("ntdll.dll", "NtAlpcAcceptConnectPort", ApiCategory.Object, "ntdll!ZwAlpcAcceptConnectPort")]
    private static ulong AcceptConnect(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var status = c.Handles.TryGet(c.Arg(1), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort listener) return NtStatus.ObjectTypeMismatch;
        if (listener.Owner != c.Process || listener.NativeName is null) return NtStatus.AccessDenied;
        status = CaptureMessage(c, c.Arg(6), out var message);
        if (status != NtStatus.Success) return status;
        if ((BitConverter.ToUInt16(message!, 4) & 0xFFF) != 10) return NtStatus.InvalidParameter;
        status = RestoreMessageIds(c, message!);
        if (status != NtStatus.Success) return status;
        status = CheckMessageAttributes(c, c.Arg(7));
        if (status != NtStatus.Success) return status;
        var attributes = new NativeObjectAttributes { Length = 48 };
        ResourceSecurity? security = null;
        if (c.Arg(3) != 0)
        {
            var a = c.ReadObjectAttributes(c.Arg(3));
            if (a.Length != 48 || a.RootDirectory != 0 || a.Name is not null) return NtStatus.InvalidParameter;
            attributes.Attributes = a.Attributes & 2;
            try { security = ReadSecurity(c, a.SecurityDescriptor); }
            catch (ArgumentException) { return NtStatus.InvalidParameter; }
        }
        if (c.Arg(4) != 0 && !c.Memory.IsReadable(c.Arg(4), 72)) return NtStatus.AccessViolation;
        status = c.Handles.AcquireNative(c.Arg(1), true, out var port);
        if (status != NtStatus.Success) return status;
        try
        {
            nint handle;
            fixed (byte* request = message)
                status = HostAcceptConnect(out handle, port!.GetNativeHandle(), c.Arg32(2), (nint)(&attributes),
                    (nint)c.Arg(4), (nint)c.Arg(5), (nint)request, (nint)c.Arg(7), c.ArgBool(8) ? (byte)1 : (byte)0);
            if (status != NtStatus.Success) return status;
            Messages.GetOrCreateValue(c.Runtime).Entries.TryRemove((c.Process.Id, c.Read<uint>(c.Arg(6) + 24),
                c.Read<ulong>(c.Arg(6) + 8), c.Read<ulong>(c.Arg(6) + 16)), out _);
            if (handle == 0) return NtStatus.Success;
            using var accepted = new NativeAlpcPort(c.Process, handle, null, null) { Security = security };
            accepted.SetParent(listener);
            lock (c.Process.LifecycleGate)
            {
                if (c.Process.IsTerminating || c.Process.DisposalRequested) return NtStatus.ProcessIsTerminating;
                lock (c.Runtime.StateGate) c.Runtime.AlpcPorts.Add(accepted);
                c.Write(c.Arg(0), c.Handles.Create(accepted, 0x1F0001, inheritable: (attributes.Attributes & 2) != 0));
            }
            return NtStatus.Success;
        }
        finally { port!.Release(); }
    }

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcSendWaitReceivePort", ExactSpelling = true)]
    private static extern uint HostSendWaitReceive(nint port, uint flags, nint send, nint sendAttributes,
        nint receive, nint receiveLength, nint receiveAttributes, nint timeout);

    [DllImport("ntdll.dll", EntryPoint = "AlpcGetHeaderSize", ExactSpelling = true)]
    private static extern uint HostGetHeaderSize(uint flags);

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcAcceptConnectPort", ExactSpelling = true)]
    private static extern uint HostAcceptConnect(out nint port, nint listener, uint flags, nint attributes,
        nint portAttributes, nint context, nint message, nint messageAttributes, byte accept);
}
