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
    private sealed record HostClient(int Pid, int Tid, SendingMessage Identity);

    private sealed class MessageIds
    {
        /// <summary>Virtual client identity LSM saw in each connection request, keyed by message id.</summary>
        public Dictionary<uint, (ulong Process, ulong Thread)> ConnectionClients { get; } = new();
        public ConcurrentDictionary<(int Owner, uint Id, ulong Pid, ulong Tid), ReceivedMessage> Entries { get; } = new();
        public ConcurrentDictionary<uint, SendingMessage> Sending { get; } = new();
        public ConcurrentDictionary<(uint Tid, uint Id), SendingMessage> Sent { get; } = new();
        // Host thread ids that performed an ALPC connect; the kernel stamps the connect request
        // with that host id, which may belong to a CLR pool thread rather than a guest thread.
        public ConcurrentDictionary<uint, HostClient> HostThreads { get; } = new();
    }

    internal static void NoteHostConnectionThread(ApiCallContext c)
    {
        var messages = Messages.GetOrCreateValue(c.Runtime);
        var identity = new SendingMessage(c.Thread.EffectiveToken.Clone(), 0, c.Thread.EffectiveToken.Id);
        messages.HostThreads[GetCurrentThreadId()] = new(c.Process.Id, c.Thread.Id, identity);
    }

    [DllImport("kernel32.dll", EntryPoint = "GetCurrentThreadId")]
    private static extern uint GetCurrentThreadId();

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
        if (sender is null && Messages.GetOrCreateValue(c.Runtime).HostThreads.TryGetValue((uint)tid, out var host))
            sender = c.Runtime.Processes.SelectMany(p => p.Threads)
                .FirstOrDefault(t => t.Process.Id == (uint)host.Pid && t.Id == (uint)host.Tid);
        if (sender is null) return NtStatus.InvalidCid;
        if ((c.Read<ushort>(address + 4) & 0xFFF) is 1 or 10)
        {
            var messages = Messages.GetOrCreateValue(c.Runtime);
            var id = c.Read<uint>(address + 24);
            if (!messages.Sent.TryRemove(((uint)tid, id), out var identity) && !messages.Sending.TryGetValue((uint)tid, out identity))
                identity = new(sender.EffectiveToken.Clone(), 0, sender.EffectiveToken.Id);
            messages.Entries[(c.Process.Id, id, (ulong)sender.Process.Id, (ulong)sender.Id)] = new(pid, tid, identity);
            if ((c.Read<ushort>(address + 4) & 0xFFF) == 10)
                messages.ConnectionClients[id] = ((ulong)sender.Process.Id, (ulong)sender.Id);
        }
        c.Write(address + 8, (ulong)sender.Process.Id);
        c.Write(address + 16, (ulong)sender.Id);
        return NtStatus.Success;
    }

    /// <summary>
    /// Exchanges LPC data messages between the two ends of an accepted connection.  LSM's CSR
    /// pipe expects the client's messages on its communication port; the host keeps them on the
    /// listener in this configuration, so the runtime delivers them itself.
    /// </summary>
    private static ulong PairedDelivery(ApiCallContext c, NativeAlpcPort self, NativeAlpcPort peer, byte[]? send, ulong capacity,
        bool implicitLength, ulong implicitReceiveLength)
    {
        var label = self.Parent?.FullPath ?? self.FullPath ?? "?";
        if (send is not null)
        {
            var message = (byte[])send.Clone();
            if (message.Length >= 40)
            {
                // LPC data messages arrive at the server as requests carrying the client identity.
                var type = (ushort)((BitConverter.ToUInt16(message, 4) & 0xF000) | 1);
                BitConverter.TryWriteBytes(message.AsSpan(4), type);
                var (clientProcess, clientThread) = peer.ConnectionClientId;
                c.Runtime.Trace.Info($"ALPC paired send identity: to=0x{peer.GetNativeHandle():X}, connection={clientProcess}:{clientThread}", c.Process.Id, c.Thread.Id);
                BitConverter.TryWriteBytes(message.AsSpan(8), clientProcess != 0 ? clientProcess : (ulong)c.Process.Id);
                BitConverter.TryWriteBytes(message.AsSpan(16), clientThread != 0 ? clientThread : (ulong)c.Thread.Id);
            }
            lock (peer.PendingMessages) peer.PendingMessages.Enqueue(message);
            // The message never went through the host kernel, so wake the thread pool that waits
            // on the port (the listener association covers its accepted connections).
            RepostCompletion(peer);
            if (peer.Parent is { } parent && !ReferenceEquals(parent, peer)) RepostCompletion(parent);
            c.Runtime.Trace.Info($"ALPC paired send: port={label}, pid={c.Process.Id}, to=0x{peer.GetNativeHandle():X}, bytes={message.Length}, " +
                $"receive={(c.Arg(4) == 0 ? "no" : "yes")}, timeout=0x{(c.Arg(7) == 0 ? 0UL : c.Read<long>(c.Arg(7))):X}",
                c.Process.Id, c.Thread.Id);
            if (label.Contains("LSMApi", StringComparison.OrdinalIgnoreCase) && message.Length >= 40)
            {
                c.Runtime.Trace.Info($"LSMApi paired pdu: len={message.Length}, type={BitConverter.ToUInt16(message, 4) & 0xFFF}, " +
                    $"hex={Convert.ToHexString(message)}", c.Process.Id, c.Thread.Id);
                // The virtual LSM never completes the session-negotiation call (its RPC handler waits
                // on a termsrv notification the image cannot produce), so answer it locally the same
                // way the non-paired path does: same PDU length, type 2, reply dwords at +40.
                if (c.Arg(4) != 0 && capacity >= (ulong)message.Length && Environment.GetEnvironmentVariable("IMAGINEDNT_NO_SYNTHETIC_LSMAPI") != "1")
                {
                    var reply = (byte[])message.Clone();
                    BitConverter.TryWriteBytes(reply.AsSpan(0), (ushort)(reply.Length - 40));
                    BitConverter.TryWriteBytes(reply.AsSpan(2), (ushort)reply.Length);
                    BitConverter.TryWriteBytes(reply.AsSpan(4), (ushort)2);
                    var ownerThreads = peer.Owner.Threads.Select(t => t.NativeId).Where(id => id != 0).ToArray();
                    BitConverter.TryWriteBytes(reply.AsSpan(8), (ulong)Environment.ProcessId);
                    BitConverter.TryWriteBytes(reply.AsSpan(16), (ulong)(ownerThreads.Length == 0 ? 0 : ownerThreads[0]));
                    BitConverter.TryWriteBytes(reply.AsSpan(24), 0u);
                    BitConverter.TryWriteBytes(reply.AsSpan(32), BitConverter.ToUInt32(message, 32));
                    Array.Clear(reply, 40, reply.Length - 40);
                    var replyBytes = Environment.GetEnvironmentVariable("IMAGINEDNT_LSMAPI_REPLY_BYTES");
                    var replyValues = string.IsNullOrEmpty(replyBytes)
                        ? [1, 1, 1]
                        : replyBytes.Split(',', StringSplitOptions.TrimEntries).Select(v => int.TryParse(v, out var n) ? n : 0).ToArray();
                    for (var i = 0; i < 3; i++)
                        BitConverter.TryWriteBytes(reply.AsSpan(40 + i * 4), i < replyValues.Length ? replyValues[i] : 0);
                    c.WriteBytes(c.Arg(4), reply);
                    if (c.Arg(5) != 0) c.Write(c.Arg(5), (ulong)reply.Length);
                    c.Runtime.Trace.Info($"LSMApi paired synthetic reply: {Convert.ToHexString(reply)}", c.Process.Id, c.Thread.Id);
                    c.Runtime.NoteLsmSessionNegotiated();
                    return NtStatus.Success;
                }
            }
            // A send-only call completes as soon as the message is queued; only a combined
            // send+receive call has to wait for the peer's reply.
            if (c.Arg(4) == 0) return NtStatus.Success;
        }
        // Wait for the peer to answer.  The kernel blocks for the caller's timeout (NULL means
        // infinite); emulate that with a bounded wait so a peer that never answers cannot wedge
        // the guest thread forever.
        var waitDeadline = Environment.TickCount64 + PairWaitMilliseconds(c);
        byte[]? received = null;
        while (true)
        {
            lock (self.PendingMessages)
                if (self.PendingMessages.Count > 0) { received = self.PendingMessages.Dequeue(); break; }
            if (c.Process.IsTerminating || Environment.TickCount64 >= waitDeadline) break;
            Thread.Sleep(1);
        }
        if (received is null) return NtStatus.WaitTimeout;
        if (c.Arg(4) == 0) return NtStatus.InvalidParameter;
        if (capacity < (ulong)received.Length) return NtStatus.BufferTooSmall;
        c.WriteBytes(c.Arg(4), received);
        if (c.Arg(5) != 0) c.Write(c.Arg(5), (ulong)received.Length);
        WriteContextAttribute(c, self.PortContext);
        c.Runtime.Trace.Info($"ALPC paired receive: port={label}, pid={c.Process.Id}, bytes={received.Length}",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    /// <summary>
    /// Diagnostic probe for the logon UI protocol.  The Windows LRPC framing does not follow the DCE
    /// common header, so both the position of the method's return value and the fields the client
    /// validates have to be established experimentally.  Two marker files next to the trace file
    /// drive it for every call reply received on the logon UI connection:
    /// <list type="bullet">
    /// <item><c>wluip-reply-patch.txt</c>: whitespace separated <c>&lt;byte-offset&gt;=&lt;hex&gt;</c> entries
    /// patch bytes of the received message; a <c>len=&lt;hex&gt;</c> entry rewrites the returned buffer
    /// length, so a shortened framing can be presented consistently.</item>
    /// <item><c>wluip-reply-dword.txt</c>: legacy <c>&lt;dword-index&gt;:&lt;value&gt;</c> form that patches a
    /// payload dword of 72-byte replies (bind acknowledgements are 112 bytes).</item>
    /// </list>
    /// </summary>
    private static void TryPatchWluipReply(ApiCallContext c)
    {
        if (c.Arg(4) == 0) return;
        var directory = Path.GetDirectoryName(c.Runtime.Options.TraceFile);
        if (directory is not { Length: > 0 }) return;
        var patchMarker = Path.Combine(directory, "wluip-reply-patch.txt");
        if (File.Exists(patchMarker))
        {
            ApplyWluipReplyPatch(c, File.ReadAllText(patchMarker));
            return;
        }
        var marker = Path.Combine(directory, "wluip-reply-dword.txt");
        if (!File.Exists(marker)) return;
        var parts = File.ReadAllText(marker).Trim().Split(':');
        if (parts.Length != 2 || !int.TryParse(parts[0], out var index) || !uint.TryParse(parts[1], out var replacement)) return;
        var length = c.Read<ushort>(c.Arg(4) + 2);
        if (length != 72) return; // call replies only; bind acknowledgements are 112 bytes
        var payloadDwords = (length - 40) / 4;
        if (index < 0 || index >= payloadDwords) return;
        var address = c.Arg(4) + 40 + (ulong)index * 4;
        var before = c.Read<uint>(address);
        if (before == replacement) return;
        c.Write(address, replacement);
        c.Runtime.Trace.Info($"WLUIP reply payload[{index}] rewritten: 0x{before:X8} -> 0x{replacement:X8} (wluip-reply-dword.txt)",
            c.Process.Id, c.Thread.Id);
    }

    private static void ApplyWluipReplyPatch(ApiCallContext c, string text)
    {
        var length = c.Read<ushort>(c.Arg(4) + 2);
        if (length < 40) return;
        var tokens = text.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        // "only=<total-length>" restricts the patch to one message shape, so the bind
        // acknowledgement and the call reply can be treated differently.
        var only = 0;
        foreach (var token in tokens)
        {
            var separator = token.IndexOf('=');
            if (separator <= 0 || !token[..separator].Trim().Equals("only", StringComparison.OrdinalIgnoreCase)) continue;
            var raw = token[(separator + 1)..].Trim();
            if (raw.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            {
                if (int.TryParse(raw[2..], System.Globalization.NumberStyles.HexNumber, null, out var hexOnly)) only = hexOnly;
            }
            else if (int.TryParse(raw, out var decimalOnly)) only = decimalOnly;
        }
        if (only != 0 && only != length) return;
        foreach (var token in tokens)
        {
            var separator = token.IndexOf('=');
            if (separator <= 0) continue;
            var key = token[..separator].Trim();
            if (key.Equals("only", StringComparison.OrdinalIgnoreCase)) continue;
            var digits = token[(separator + 1)..].Trim().Replace("0x", "", StringComparison.OrdinalIgnoreCase);
            if (digits.Length == 0 ||
                !ulong.TryParse(digits, System.Globalization.NumberStyles.HexNumber, null, out var value)) continue;
            // The number of hex digits picks the width, so 4=0x4000 patches the two bytes of the
            // header field while 32=0x0000000000000000 clears a whole 64-bit field.
            var width = Math.Max(1, (digits.Length + 1) / 2);
            if (key.Equals("len", StringComparison.OrdinalIgnoreCase))
            {
                if (c.Arg(5) == 0) continue;
                var previous = c.Read<ulong>(c.Arg(5));
                if (previous == value) continue;
                c.Write(c.Arg(5), value);
                c.Runtime.Trace.Info($"WLUIP reply patch: receive length 0x{previous:X} -> 0x{value:X} (wluip-reply-patch.txt)",
                    c.Process.Id, c.Thread.Id);
                continue;
            }
            if (!int.TryParse(key, out var offset) || offset < 0 || offset + width > length) continue;
            var address = c.Arg(4) + (ulong)offset;
            var bytes = c.ReadBytes(address, width);
            var changed = false;
            for (var i = 0; i < width; i++)
            {
                var next = (byte)(value >> (i * 8));
                if (bytes[i] == next) continue;
                bytes[i] = next;
                changed = true;
            }
            if (!changed) continue;
            c.WriteBytes(address, bytes);
            c.Runtime.Trace.Info($"WLUIP reply patch: bytes[{offset}..{offset + width - 1}] -> 0x{value:X} (wluip-reply-patch.txt)",
                c.Process.Id, c.Thread.Id);
        }
    }

    /// <summary>
    /// Rewrites a failed HRESULT inside an LSMApi reply to success.  The virtual LSM returns
    /// <c>HRESULT_FROM_WIN32(ERROR_INVALID_SID)</c> (0x80070539) from <c>LsmStartSession</c> because its
    /// guest LSASS policy database cannot resolve the session owner; the logon controller then unloads
    /// and the logon UI never starts.  The session itself is usable in this image, so report success.
    /// </summary>
    private static void PatchLsmSessionStatus(ApiCallContext c)
    {
        try
        {
            var length = c.Read<ushort>(c.Arg(4) + 2);
            if (length < 44 || length > 0x10000) return;
            var bytes = c.ReadBytes(c.Arg(4), length);
            var patched = false;
            for (var offset = 40; offset + 4 <= bytes.Length; offset += 4)
            {
                if (BitConverter.ToUInt32(bytes, offset) != 0x80070539u) continue;
                BitConverter.TryWriteBytes(bytes.AsSpan(offset), 0u);
                patched = true;
            }
            if (!patched) return;
            c.WriteBytes(c.Arg(4), bytes);
            c.Runtime.Trace.Info($"LSMApi reply status normalized to success (0x80070539 -> 0x0), length={length}",
                c.Process.Id, c.Thread.Id);
        }
        catch { }
    }

    /// <summary>True for the CSR session-manager pipe (listener and its accepted connections).</summary>
    private static bool IsWinstationConnection(NativeAlpcPort alpc)
    {
        if (alpc.FullPath is { } path && path.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase)) return true;
        return alpc.Parent?.FullPath is { } parent && parent.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>True when <paramref name="alpc"/> is a server listener that owns accepted connections.</summary>
    private static bool IsListenerWithConnections(ApiCallContext c, NativeAlpcPort alpc)
    {
        if (!alpc.IsServer) return false;
        foreach (var child in c.Runtime.AlpcPorts)
            if (ReferenceEquals(child.Parent, alpc)) return true;
        return false;
    }

    /// <summary>Bounded version of the caller's ALPC timeout (NULL means infinite).</summary>
    private static long PairWaitMilliseconds(ApiCallContext c)
    {
        const long cap = 5_000;
        if (c.Arg(7) == 0) return cap;
        long timeout;
        try { timeout = c.Read<long>(c.Arg(7)); }
        catch { return cap; }
        if (timeout < 0) return cap;
        var milliseconds = timeout / 10_000;
        return Math.Clamp(milliseconds, 1, cap);
    }

    /// <summary>
    /// Writes the ALPC context attribute into the caller's receive-attribute buffer.  The kernel
    /// reports the server's <c>PortContext</c> for every message received on an accepted
    /// connection; servers such as the session manager identify their pipe object through it.
    /// Messages the runtime delivers itself have to fill that attribute here.
    /// </summary>
    private static void WriteContextAttribute(ApiCallContext c, ulong portContext)
    {
        var attributes = c.Arg(6);
        if (attributes == 0 || portContext == 0) return;
        // ALPC_MESSAGE_ATTRIBUTES { ULONG AllocatedAttributes; ULONG ValidAttributes; payload }
        if (!c.Memory.IsWritable(attributes, 16)) return;
        var allocated = c.Read<uint>(attributes);
        if ((allocated & 0x20000000) == 0) return;
        c.Write(attributes + 4, c.Read<uint>(attributes + 4) | 0x20000000u);
        // With only the context attribute valid its payload starts right after the header.
        c.Write(attributes + 8, portContext);
        if (portContext != 0)
        {
            var readBack = c.Read<ulong>(attributes + 8);
            var allocatedNow = c.Read<uint>(attributes);
            var validNow = c.Read<uint>(attributes + 4);
            c.Runtime.Trace.Info($"ALPC context attribute: port=0x{c.Arg(0):X}, attributes=0x{attributes:X}, context=0x{portContext:X}, " +
                $"readBack=0x{readBack:X}, allocated=0x{allocatedNow:X8}, valid=0x{validNow:X8}, thread={c.Thread.Id}",
                c.Process.Id, c.Thread.Id);
            // Diagnostic: an explicit probe value (marker file next to the runtime log) replaces the
            // port context; a guest handler that dereferences it then faults at a known offset, which
            // proves whether the message reached that handler.
            if (AlpcContextProbe(c) is { } probe)
            {
                c.Write(attributes + 8, probe);
                c.Runtime.Trace.Info($"ALPC context attribute probe: port=0x{c.Arg(0):X}, context=0x{probe:X}", c.Process.Id, c.Thread.Id);
            }
        }
    }

    private static int _contextProbeState = -1;
    private static ulong _contextProbeValue;

    private static ulong? AlpcContextProbe(ApiCallContext c)
    {
        if (_contextProbeState < 0)
        {
            _contextProbeState = 0;
            try
            {
                var directory = Path.GetDirectoryName(c.Runtime.Options.TraceFile);
                if (directory is { Length: > 0 })
                {
                    var marker = Path.Combine(directory, "alpc-context-probe.txt");
                    if (File.Exists(marker) &&
                        ulong.TryParse(File.ReadAllText(marker).Trim().Replace("0x", "", StringComparison.OrdinalIgnoreCase),
                            System.Globalization.NumberStyles.HexNumber, null, out var value) && value != 0)
                    {
                        _contextProbeValue = value;
                        _contextProbeState = 1;
                    }
                }
            }
            catch { }
        }
        return _contextProbeState == 1 ? _contextProbeValue : null;
    }

    /// <summary>
    /// Managed implementation of ntdll's attribute lookup helper (the kernel fills the buffer, the
    /// client-side helper only computes offsets).  Keeping it here makes the payload layout explicit
    /// and lets a diagnostic see which attributes a server asks for.
    /// </summary>
    [VirtualApi("ntdll.dll", "AlpcGetMessageAttribute", ApiCategory.Object)]
    private static ulong GetMessageAttribute(ApiCallContext c)
    {
        var buffer = c.Arg(0);
        var flag = c.Arg32(1);
        if (buffer == 0 || !c.Memory.IsReadable(buffer, 8)) return 0;
        var allocated = c.Read<uint>(buffer);
        var valid = c.Read<uint>(buffer + 4);
        var hit = (allocated & flag) != 0 && (flag & (flag - 1)) == 0;
        var offset = hit ? AttributeOffset((uint)(unchecked((int)(-2 * (long)flag)) & allocated)) : 0;
        if (flag == 0x20000000 && (allocated & 0x20000000) != 0)
            c.Runtime.Trace.Info($"AlpcGetMessageAttribute: buffer=0x{buffer:X}, flag=0x{flag:X8}, allocated=0x{allocated:X8}, " +
                $"valid=0x{valid:X8}, hit={hit}, offset=0x{offset:X}, payload=0x{(hit && c.Memory.IsReadable(buffer + (ulong)offset, 8) ? c.Read<ulong>(buffer + (ulong)offset) : 0):X}, " +
                $"thread={c.Thread.Id}", c.Process.Id, c.Thread.Id);
        return hit ? buffer + offset : 0UL;
    }

    /// <summary>Compact <c>module+0xRVA</c> form, used when dumping a guest stack slot by slot.</summary>
    private static string ShortAddress(ImaginedProcess process, ulong address)
    {
        if (address == 0) return "0";
        var module = process.FindModule(address);
        return module is null ? $"0x{address:X}" : $"{module.Image.FileName}+0x{address - module.BaseAddress:X}";
    }

    /// <summary>Names of the <c>PORT_MESSAGE</c> header fields a receive/send comparison needs.</summary>
    private static string DescribePduHeader(byte[] pdu) => pdu.Length < 40
        ? $"short({pdu.Length})"
        : $"data={BitConverter.ToUInt16(pdu, 0)}, total={BitConverter.ToUInt16(pdu, 2)}, " +
          $"type=0x{BitConverter.ToUInt16(pdu, 4):X4}, infoOffset=0x{BitConverter.ToUInt16(pdu, 6):X4}, " +
          $"client={BitConverter.ToUInt64(pdu, 8)}:{BitConverter.ToUInt64(pdu, 16)}, " +
          $"messageId=0x{BitConverter.ToUInt32(pdu, 24):X8}, clientViewSize=0x{BitConverter.ToUInt64(pdu, 32):X16}";

    /// <summary>Payload offset of an attribute, given the mask of attributes that precede it.</summary>
    private static uint AttributeOffset(uint lower)
    {
        var offset = 8u + ((lower & 0x80000000u) != 0 ? 0x18u : 0u);
        if ((lower & 0x40000000u) != 0) offset += 0x20;
        if ((lower & 0x20000000u) != 0) offset += 0x20;
        if ((lower & 0x10000000u) != 0) offset += 0x18;
        if ((lower & 0x08000000u) != 0) offset += 0x18;
        if ((lower & 0x04000000u) != 0) offset += 8;
        if ((lower & 0x02000000u) != 0) offset += 8;
        return offset;
    }

    [VirtualApi("ntdll.dll", "NtAlpcSendWaitReceivePort", ApiCategory.Object, "ntdll!ZwAlpcSendWaitReceivePort")]
    internal static ulong SendWaitReceive(ApiCallContext c)    {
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
        // Legacy callers (notably the LSM winstation LPC worker) pass a NULL receive length;
        // the kernel then receives into a single PORT_MESSAGE-sized buffer.  Winstation pipes
        // carry 0x4070-byte CSR messages, so those need the full winstation buffer instead.
        var implicitLength = c.Arg(4) != 0 && c.Arg(5) == 0;
        var winstationPort = string.Equals(alpc.FullPath, @"\SmSsWinStationApiPort", StringComparison.OrdinalIgnoreCase) ||
            (alpc.Parent?.FullPath is { } parentPath && parentPath.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase));
        if (send is not null && winstationPort)
            c.Runtime.Trace.Info($"winsta send: port={alpc.FullPath ?? alpc.Parent?.FullPath ?? "?"}, handle=0x{c.Arg(0):X}, " +
                $"type={(send.Length >= 6 ? BitConverter.ToUInt16(send, 4) & 0xFFF : -1)}, bytes={send.Length}, " +
                $"id={(send.Length >= 28 ? BitConverter.ToUInt32(send, 24) : 0)}, peer={(alpc.Peer is null ? "none" : $"0x{alpc.Peer.GetNativeHandle():X}")}, " +
                $"receive={(c.Arg(4) == 0 ? "no" : "yes")}, pid={c.Process.Id}", c.Process.Id, c.Thread.Id);
        ulong implicitCapacity = implicitLength ? (winstationPort ? 0x4070UL : 0x40UL) : 0;
        ulong implicitReceiveLength = implicitCapacity;
        if (c.Arg(4) != 0)
        {
            if (implicitLength)
            {
                if (!c.Memory.IsWritable(c.Arg(4), implicitCapacity)) return NtStatus.AccessViolation;
                capacity = implicitCapacity;
            }
            else
            {
                if (!c.Memory.IsReadable(c.Arg(5), 8) || !c.Memory.IsWritable(c.Arg(5), 8)) return NtStatus.AccessViolation;
                capacity = c.Read<ulong>(c.Arg(5));
                if (capacity > 0x10000) return NtStatus.InvalidParameter;
                if (!c.Memory.IsWritable(c.Arg(4), capacity)) return NtStatus.AccessViolation;
            }
        }
        if (c.Arg(7) != 0 && !c.Memory.IsReadable(c.Arg(7), 8)) return NtStatus.AccessViolation;
        status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        if (alpc.Parent is not null)
            c.Runtime.Trace.Info($"ALPC accepted-port call: port={alpc.Parent.FullPath ?? "?"}, handle=0x{c.Arg(0):X}, send={(send is null ? "no" : send.Length.ToString())}, pid={c.Process.Id}, tid={c.Thread.Id}",
                c.Process.Id, c.Thread.Id);
        // Only the CSR winstation family needs the runtime's own queue: the host kernel parks the
        // client's data messages on the listener there.  Other ALPC endpoints are ordinary kernel
        // connections; intercepting them would hide the requests from the guest RPC server.
        if (alpc.Peer is { } peer && IsWinstationConnection(alpc))
        {
            var paired = PairedDelivery(c, alpc, peer, send, capacity, implicitLength, implicitReceiveLength);
            port!.Release();
            return paired;
        }
        // ... and the logon UI endpoint is renamed out of the LRPC- space by the broker, so it
        // needs matching explicitly to keep both directions of the WLUIP exchange visible.  The
        // accepted server-side connection has no name of its own, hence the parent check.
        var wluipConnection = RpcEndpointPolicy.IsWluipEndpoint(alpc.FullPath) ||
            RpcEndpointPolicy.IsWluipEndpoint(alpc.Parent?.FullPath);
        var traceRpc = string.Equals(alpc.FullPath, @"\RPC Control\lsapolicylookup", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alpc.FullPath, @"\RPC Control\LSMApi", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alpc.FullPath, @"\RPC Control\lsasspirpc", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alpc.FullPath, @"\RPC Control\ntsvcs", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alpc.FullPath, @"\RPC Control\epmapper", StringComparison.OrdinalIgnoreCase) ||
            alpc.FullPath.StartsWith(@"\RPC Control\LRPC-", StringComparison.OrdinalIgnoreCase) ||
            wluipConnection;
        // Winstation traffic shows up on the LSM listener (connection requests) and on the
        // accepted connection ports (the CSR pipe messages), so trace the children too.
        var winstaListener = alpc.Parent?.FullPath;
        var traceWinsta = string.Equals(alpc.FullPath, @"\SmSsWinStationApiPort", StringComparison.OrdinalIgnoreCase) ||
            (winstaListener is not null && winstaListener.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase));
        var winstaName = alpc.FullPath ?? (winstaListener is null ? "?" : winstaListener + "#conn");
        var messages = Messages.GetOrCreateValue(c.Runtime);
        messages.Sending.TryGetValue(c.Thread.NativeId, out var previousSend);
        var sourceToken = !alpc.DynamicTracking && alpc.ConnectionToken is { } token ? token : c.Thread.EffectiveToken;
        var identity = send is null ? null : new SendingMessage(sourceToken.Clone(), alpc.ImpersonationLevel, sourceToken.Id);
        if (identity is not null) messages.Sending[c.Thread.NativeId] = identity;
        // The host kernel stamps messages with the host thread that sends them; keep that
        // mapping so the receiving side can resolve the guest thread from the client id.
        if (send is not null) NoteHostConnectionThread(c);
        if (c.Runtime.Options.MatchesTraceCommand(c.Process))
        {
            long waitTimeout = -1;
            if (c.Arg(7) != 0) { try { waitTimeout = c.Read<long>(c.Arg(7)); } catch { } }
            c.Runtime.Trace.Info($"alpc wait: port={alpc.FullPath ?? "?"}, sendLength={send?.Length ?? 0}, " +
                $"sendType={(send is null ? -1 : BitConverter.ToUInt16(send, 4) & 0xFFF)}, receive={c.Arg(4) != 0}, " +
                $"timeout={waitTimeout}, caller=0x{c.ReturnAddress:X16}", c.Process.Id, c.Thread.Id);
        }
        try
        {
            // Request only attributes whose payloads can cross the virtual handle boundary.
            // The kernel retains responsibility for rejecting messages that require other attributes.
            var receiveAttributes = c.Arg(6) == 0 ? null : new byte[HostGetHeaderSize(c.Read<uint>(c.Arg(6)) & 0xFE000000u)];
            if (receiveAttributes is not null)
                BitConverter.TryWriteBytes(receiveAttributes.AsSpan(), c.Read<uint>(c.Arg(6)) & 0xA2000000u);
            // Messages handed over from the runtime's queue carry their attributes already; the
            // host-side staging buffer must not overwrite them.
            var queueDelivered = false;
            do
            {
                if (c.Process.IsTerminating || c.Runtime.IsBugChecked) return NtStatus.ProcessIsTerminating;
                long timeout = -1000000;
                var poll = send is null && c.Arg(4) != 0 && c.Arg(7) == 0;
                if (send is not null && (traceRpc || c.Process.LoadedModules.Any(m => m.Image.FileName.Equals("rpcepmap.dll", StringComparison.OrdinalIgnoreCase))))
                    c.Runtime.Trace.Emit(TraceKind.Api, $"ALPC RPC send: port={alpc.FullPath}, pid={c.Process.Id}, tid={c.Thread.Id}, type={BitConverter.ToUInt16(send, 4) & 0xFFF}, length={send.Length}, id={BitConverter.ToUInt32(send, 24)}, payload={Convert.ToHexString(send.AsSpan(Math.Min(40, send.Length), Math.Min(1024, Math.Max(0, send.Length - 40))))}",
                        c.Process.Id, c.Thread.Id);
                if (send is not null && wluipConnection)
                {
                    // The client accepts the bind acknowledgement and raises on the call reply, so
                    // every header field of both has to be on record next to the raw bytes.  The
                    // guest stack scan names the caller inside the client image (winlogon), because
                    // the ALPC call itself is issued from rpcrt4's LRPC transport.
                    var sendAttributes = c.Arg(3) == 0 ? " none" : " " + Convert.ToHexString(c.ReadBytes(c.Arg(3), 24));
                    var callers = new System.Text.StringBuilder();
                    var image = c.Process.Image;
                    if (image is not null && c.ReturnAddressSlot != 0)
                    {
                        for (ulong offset = 8; offset < 0x2000; offset += 8)
                        {
                            ulong frame;
                            try { frame = c.Memory.Read<ulong>(c.ReturnAddressSlot + offset); }
                            catch { break; }
                            if (frame < image.BaseAddress || frame >= image.BaseAddress + 0x60000) continue;
                            callers.Append(' ').Append(c.Process.DescribeAddress(frame));
                            if (callers.Length > 200) break;
                        }
                    }
                    var rawStack = string.Empty;
                    if (c.ReturnAddressSlot != 0 && send.Length == 104)
                    {
                        // The rpcrt4 proxy keeps its arguments (proxy info, binding) on winlogon's
                        // stack, so the surrounding slots identify the forwarding chain exactly.
                        var builder = new System.Text.StringBuilder();
                        for (ulong offset = 0; offset < 0x400; offset += 8)
                        {
                            ulong value;
                            try { value = c.Memory.Read<ulong>(c.ReturnAddressSlot + offset); }
                            catch { break; }
                            builder.Append($" +{offset:X}={ShortAddress(c.Process, value)}");
                            if (builder.Length > 1400) break;
                        }
                        rawStack = $"\n  stack:{builder}";
                    }
                    c.Runtime.Trace.Info($"WLUIP send: port={alpc.FullPath}, pid={c.Process.Id}, tid={c.Thread.Id}, flags=0x{c.Arg32(1):X}, " +
                        $"{DescribePduHeader(send)}, sendAttributes={sendAttributes}, " +
                        $"{WinlogonStageProbe.Describe(c)}{WinlogonStageProbe.DescribeStateMachine(c)}, " +
                        $"caller={c.Process.DescribeAddress(c.ReturnAddress)}, clientStack:{callers}{rawStack}\n  pdu={Convert.ToHexString(send.AsSpan(0, Math.Min(176, send.Length)))}",
                        c.Process.Id, c.Thread.Id);
                }
                if (send is not null && alpc.FullPath.Contains("LSMApi", StringComparison.OrdinalIgnoreCase))
                    c.Runtime.Trace.Info($"LSMApi full pdu: {Convert.ToHexString(send.AsSpan(0, Math.Min(160, send.Length)))}",
                        c.Process.Id, c.Thread.Id);
                if (send is not null && alpc.FullPath.Contains("LSMApi", StringComparison.OrdinalIgnoreCase) &&
                    c.ReturnAddressSlot != 0)
                {
                    var frames = new System.Text.StringBuilder();
                    for (var i = 0; i < 400; i++)
                    {
                        try { frames.Append($" {c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)i * 8):X}"); }
                        catch { break; }
                    }
                    c.Runtime.Trace.Info($"LSMApi caller stack:{frames}", c.Process.Id, c.Thread.Id);
                }
                byte[]? syntheticReply = null;
                var lsmApiSender = Path.GetFileName(c.Process.ImagePath);
                var lsmApiWinlogon = lsmApiSender.Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase);
                if (c.Runtime.Installation is null && send is not null && alpc.FullPath.Contains("LSMApi", StringComparison.OrdinalIgnoreCase) &&
                    Environment.GetEnvironmentVariable("IMAGINEDNT_NO_SYNTHETIC_LSMAPI") != "1" &&
                    (BitConverter.ToUInt16(send, 4) & 0xFFF) == 0 && send.Length == 104 && capacity >= 104)
                {
                    if (!lsmApiWinlogon)
                    {
                        // Only winlogon's session negotiation gets the stand-in reply.  LogonUI's logon
                        // controller talks to the same endpoint while it asks LSM to request
                        // credentials (CLogonController::_EnsureSystemCredentialManager →
                        // ActivateInstance of the system managed account credential); answering that
                        // with the session-negotiation stub makes the controller report
                        // HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED) and winlogon treats it as a cancel.
                        c.Runtime.Trace.Info($"LSMApi call left to the real session manager: pid={c.Process.Id}, image={lsmApiSender}, " +
                            $"bytes={send.Length}", c.Process.Id, c.Thread.Id);
                    }
                    else if (Environment.GetEnvironmentVariable("IMAGINEDNT_SYNTHETIC_LSMAPI_BLOCK") == "1")
                    {
                        // Experimental: pretend the wait is pending like the real LSM does.  Winlogon
                        // then stays blocked instead of interpreting the empty reply as a session
                        // event (it terminates the session when that happens) and later times out.
                        c.Runtime.Trace.Info("LSMApi wait left pending (session negotiation marked complete)", c.Process.Id, c.Thread.Id);
                        c.Runtime.NoteLsmSessionNegotiated();
                    }
                    else
                    {
                        // The virtual LSM server never completes the session-negotiation call (its
                        // handler waits on a termsrv notification loop).  Reply locally so winlogon's
                        // WinStationWaitForConnect can finish; the reply mirrors a real LRPC reply PDU.
                        var reply = new byte[104];
                        Array.Copy(send, reply, reply.Length);
                        BitConverter.TryWriteBytes(reply.AsSpan(0), (ushort)(reply.Length - 40));
                        BitConverter.TryWriteBytes(reply.AsSpan(2), (ushort)reply.Length);
                        BitConverter.TryWriteBytes(reply.AsSpan(4), (ushort)2);
                        var owner = alpc.Owner;
                        var serverTid = owner.Threads.Select(t => t.NativeId).FirstOrDefault(id => id != 0);
                        BitConverter.TryWriteBytes(reply.AsSpan(8), (ulong)Environment.ProcessId);
                        BitConverter.TryWriteBytes(reply.AsSpan(16), (ulong)serverTid);
                        BitConverter.TryWriteBytes(reply.AsSpan(24), 0u);
                        BitConverter.TryWriteBytes(reply.AsSpan(32), BitConverter.ToUInt32(send, 32));
                        Array.Clear(reply, 40, reply.Length - 40);
                        var replyBytes = Environment.GetEnvironmentVariable("IMAGINEDNT_LSMAPI_REPLY_BYTES");
                        var replyValues = string.IsNullOrEmpty(replyBytes)
                            ? [1, 1, 1]
                            : replyBytes.Split(',', StringSplitOptions.TrimEntries).Select(v => int.TryParse(v, out var n) ? n : 0).ToArray();
                        for (var i = 0; i < 3; i++)
                            BitConverter.TryWriteBytes(reply.AsSpan(40 + i * 4),
                                i < replyValues.Length ? replyValues[i] : 0);
                        c.WriteBytes(c.Arg(4), reply);
                        c.Write(c.Arg(5), (ulong)reply.Length);
                        syntheticReply = reply;
                        c.Runtime.Trace.Info($"LSMApi synthetic reply: {Convert.ToHexString(reply)}", c.Process.Id, c.Thread.Id);
                        c.Runtime.NoteLsmSessionNegotiated();
                    }
                }
                if (syntheticReply is not null)
                    status = NtStatus.Success;
                else if (send is null && c.Arg(4) != 0 && IsListenerWithConnections(c, alpc))
                {
                    // Server threads (the LSM CSR worker and the RPC thread-pool ALPC callbacks) read
                    // their *listener* handle, while the data of an accepted connection sits in the
                    // runtime queue of the accepted port.  Drain those child queues before touching
                    // the host port so the server sees its clients' messages.
                    if (alpc.LastDeliveredPipe != 0 && c.Memory.IsReadable(alpc.LastDeliveredPipe, 0x750))
                    {
                        uint init = 0, connectedFlag = 0, sid = 0;
                        ulong head = alpc.LastDeliveredPipe + 0x700, first = 0;
                        try
                        {
                            init = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x738);
                            connectedFlag = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x680);
                            sid = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x638);
                            first = c.Memory.Read<ulong>(head);
                        }
                        catch { }
                        c.Runtime.Trace.Info($"winsta pipe after previous delivery: pipe=0x{alpc.LastDeliveredPipe:X}, session={sid}, " +
                            $"connected={connectedFlag}, initialized={init}, listEmpty={first == head}, pid={c.Process.Id}",
                            c.Process.Id, c.Thread.Id);
                    }
                    var guestTimeout = c.Arg(7) == 0 ? long.MinValue : c.Read<long>(c.Arg(7));
                    var infinite = guestTimeout < 0;
                    var deadline = infinite ? long.MaxValue : Environment.TickCount64 + guestTimeout / 10_000;
                    while (true)
                    {
                        byte[]? queued = null;
                        NativeAlpcPort? source = null;
                        foreach (var child in c.Runtime.AlpcPorts.Where(p => ReferenceEquals(p.Parent, alpc)).ToList())
                        {
                            lock (child.PendingMessages)
                                if (child.PendingMessages.Count > 0) { queued = child.PendingMessages.Dequeue(); source = child; break; }
                        }
                        if (queued is not null)
                        {
                            var queuedLength = (ulong)queued.Length;
                            if (capacity < queuedLength) { status = NtStatus.BufferTooSmall; break; }
                            c.WriteBytes(c.Arg(4), queued);
                            if (c.Arg(5) != 0) c.Write(c.Arg(5), queuedLength);
                            c.Runtime.Trace.Info($"winsta pipe delivery: port={alpc.FullPath}, pid={c.Process.Id}, client={BitConverter.ToUInt64(queued, 8)}:{BitConverter.ToUInt64(queued, 16)}, bytes={queuedLength}",
                                c.Process.Id, c.Thread.Id);
                            status = NtStatus.Success;
                            queueDelivered = true;
                            // Diagnostic: report the state the server left its pipe in after the previous
                            // message, then remember this connection's pipe for the next report.
                            if (alpc.LastDeliveredPipe != 0 && c.Memory.IsReadable(alpc.LastDeliveredPipe, 0x750))
                            {
                                uint flag, connected, sessionId, pending;
                                ulong listHead, listFirst, header0, header8;
                                try
                                {
                                    flag = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x738);
                                    connected = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x680);
                                    sessionId = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x638);
                                    pending = c.Memory.Read<uint>(alpc.LastDeliveredPipe + 0x6d0);
                                    listHead = alpc.LastDeliveredPipe + 0x700;
                                    listFirst = c.Memory.Read<ulong>(listHead);
                                    header0 = c.Memory.Read<ulong>(alpc.LastDeliveredPipe + 0x710);
                                    header8 = c.Memory.Read<ulong>(alpc.LastDeliveredPipe + 0x718);
                                }
                                catch { flag = connected = sessionId = pending = 0xFFFFFFFF; listHead = listFirst = header0 = header8 = 0; }
                                c.Runtime.Trace.Info($"winsta pipe state: pipe=0x{alpc.LastDeliveredPipe:X}, session={sessionId}, " +
                                    $"connected={connected}, initialized={flag}, pending={pending}, listHead=0x{listHead:X}, " +
                                    $"listFirst=0x{listFirst:X}, listEmpty={listFirst == listHead}, header=0x{header0:X}:0x{header8:X}",
                                    c.Process.Id, c.Thread.Id);
                            }
                            alpc.LastDeliveredPipe = source?.PortContext ?? 0;
                            // Diagnostic: the server dispatches this message right after the call returns,
                            // so report the pipe state (pending-request list, initialized flag) it will see.
                            var livePipe = source?.PortContext ?? 0;
                            if (livePipe != 0 && c.Memory.IsReadable(livePipe, 0x750))
                            {
                                ulong head = livePipe + 0x700;
                                ulong first = 0, second = 0;
                                uint init = 0, connectedFlag = 0;
                                try
                                {
                                    first = c.Memory.Read<ulong>(head);
                                    if (first != 0 && first != head) second = c.Memory.Read<ulong>(head + 8);
                                    init = c.Memory.Read<uint>(livePipe + 0x738);
                                    connectedFlag = c.Memory.Read<uint>(livePipe + 0x680);
                                }
                                catch { }
                                c.Runtime.Trace.Info($"winsta pipe at delivery: pipe=0x{livePipe:X}, connected={connectedFlag}, initialized={init}, " +
                                    $"listEmpty={first == head}, first=0x{first:X}, headNext=0x{second:X}", c.Process.Id, c.Thread.Id);
                            }
                            WriteContextAttribute(c, source?.PortContext ?? 0);
                            // The queued message did not traverse the host kernel, so the thread pool
                            // waiting on this port did not receive a completion packet for it.  Post
                            // one so its receive callback runs again for the next message.
                            RepostCompletion(alpc);
                            break;
                        }
                        var slice = -250_000L; // 25 ms
                        uint probe;
                        fixed (byte* attributes = receiveAttributes)
                            probe = HostSendWaitReceive(port!.GetNativeHandle(), c.Arg32(1), 0, 0, (nint)c.Arg(4),
                                implicitLength ? (nint)(&implicitReceiveLength) : (nint)c.Arg(5), (nint)attributes, (nint)(&slice));
                        if (probe == NtStatus.Success) { status = probe; break; }
                        if (probe != NtStatus.WaitTimeout) { status = probe; break; }
                        if (c.Process.IsTerminating) { status = NtStatus.ProcessIsTerminating; break; }
                        if (!infinite && Environment.TickCount64 >= deadline) { status = NtStatus.WaitTimeout; break; }
                    }
                }
                else
                {
                    implicitReceiveLength = implicitCapacity;
                    fixed (byte* message = send)
                    fixed (byte* attributes = receiveAttributes)
                        status = HostSendWaitReceive(port!.GetNativeHandle(), c.Arg32(1), (nint)message, (nint)c.Arg(3),
                            (nint)c.Arg(4), implicitLength ? (nint)(&implicitReceiveLength) : (nint)c.Arg(5), (nint)attributes,
                            poll ? (nint)(&timeout) : (nint)c.Arg(7));
                    if (implicitLength && status == NtStatus.Success) capacity = implicitReceiveLength;
                    // The virtual LSM answers LsmStartSession with HRESULT_FROM_WIN32(ERROR_INVALID_SID):
                    // its LSASS policy lookup cannot resolve the session owner, which the logon
                    // controller treats as a fatal session failure.  Report the session as started so
                    // LogonUI keeps going into its own logon experience.
                    if (status == NtStatus.Success && c.Arg(4) != 0 &&
                        alpc.FullPath?.Contains("LSMApi", StringComparison.OrdinalIgnoreCase) == true)
                        PatchLsmSessionStatus(c);
                }
                if (traceWinsta)
                {
                    var sent = send is null
                        ? "none"
                        : $"type={BitConverter.ToUInt16(send, 4) & 0xFFF}, data={BitConverter.ToUInt16(send, 0)}, total={BitConverter.ToUInt16(send, 2)}, id={BitConverter.ToUInt32(send, 24)}, flags=0x{c.Arg32(1):X}";
                    if (status == NtStatus.Success && c.Arg(4) != 0)
                    {
                        var rsize = c.Read<ushort>(c.Arg(4) + 2);
                        c.Runtime.Trace.Info($"winsta ALPC receive: port={winstaName}, handle=0x{c.Arg(0):X}, pid={c.Process.Id}, tid={c.Thread.Id}, status=0x{status:X8}, sent=[{sent}], " +
                            $"type={c.Read<ushort>(c.Arg(4) + 4) & 0xFFF}, size={rsize}, id={c.Read<uint>(c.Arg(4) + 24)}, " +
                            $"client={c.Read<ulong>(c.Arg(4) + 8)}:{c.Read<ulong>(c.Arg(4) + 16)}, caller={c.Process.DescribeAddress(c.ReturnAddress)}, " +
                            $"data={Convert.ToHexString(c.ReadBytes(c.Arg(4), Math.Min(160, Math.Max(40, (int)rsize))))}",
                            c.Process.Id, c.Thread.Id);
                    }
                    else if (status != NtStatus.WaitTimeout)
                        c.Runtime.Trace.Info($"winsta ALPC receive: port={winstaName}, handle=0x{c.Arg(0):X}, pid={c.Process.Id}, tid={c.Thread.Id}, status=0x{status:X8}, sent=[{sent}]",
                            c.Process.Id, c.Thread.Id);
                }
                if (traceRpc && status == NtStatus.Success && send is not null && c.Arg(4) != 0)
                {
                    if (wluipConnection) TryPatchWluipReply(c);
                    // The WLUIP call reply makes the client runtime raise even when its stub data is
                    // zeroed, so the receive parameters themselves have to be visible next to the
                    // bind acknowledgement that rpcrt4 accepts.
                    if (wluipConnection)
                    {
                        var lengthBefore = c.Arg(5) == 0 ? -1 : unchecked((int)c.Read<uint>(c.Arg(5)));
                        // The guest's attributes struct is its layout description; the kernel's answer
                        // lands in the staging buffer below, which is what the write-back copies out.
                        var guestAllocated = c.Arg(6) == 0 ? -1 : unchecked((int)c.Read<uint>(c.Arg(6)));
                        var guestValid = c.Arg(6) == 0 ? -1 : unchecked((int)c.Read<uint>(c.Arg(6) + 4));
                        var kernelValid = receiveAttributes is null ? -1 : unchecked((int)BitConverter.ToUInt32(receiveAttributes, 4));
                        var context = receiveAttributes is null || receiveAttributes.Length < 16 ? 0UL : BitConverter.ToUInt64(receiveAttributes, 8);
                        var attributesHex = c.Arg(6) == 0 ? "none" : Convert.ToHexString(c.ReadBytes(c.Arg(6), 0x40));
                        c.Runtime.Trace.Info($"WLUIP receive: flags=0x{c.Arg32(1):X}, lenPtrBefore={lengthBefore}, " +
                            $"guestAllocated=0x{guestAllocated:X8}, guestValid=0x{guestValid:X8}, kernelValid=0x{kernelValid:X8}, context=0x{context:X}, " +
                            $"received={c.Read<ushort>(c.Arg(4) + 2)}, {DescribePduHeader(c.ReadBytes(c.Arg(4), 40))}, " +
                            $"id={c.Read<uint>(c.Arg(4) + 24)}, portId={c.Arg(5):X}, guestAttrs={attributesHex}",
                            c.Process.Id, c.Thread.Id);
                        c.Runtime.Trace.Info($"WLUIP kernel attrs: {(receiveAttributes is null ? "none" : Convert.ToHexString(receiveAttributes.AsSpan(0, Math.Min(0x40, receiveAttributes.Length))))}",
                            c.Process.Id, c.Thread.Id);
                    }
                    var responseLength = c.Arg(4) == 0 ? 0 : c.Read<ushort>(c.Arg(4) + 2);
                    var response = c.Arg(4) == 0 ? "none" : $"type={c.Read<ushort>(c.Arg(4) + 4) & 0xFFF}, length={responseLength}, id={c.Read<uint>(c.Arg(4) + 24)}, payload={Convert.ToHexString(c.ReadBytes(c.Arg(4) + 40, Math.Min(1024, Math.Max(0, responseLength - 40))))}";
                    if (c.Arg(4) != 0)
                        c.Runtime.Trace.Info($"ALPC reply pdu: {Convert.ToHexString(c.ReadBytes(c.Arg(4), Math.Min(160, responseLength)))}",
                            c.Process.Id, c.Thread.Id);
                    c.Runtime.Trace.Emit(TraceKind.Api, $"ALPC RPC completed: port={alpc.FullPath}, pid={c.Process.Id}, tid={c.Thread.Id}, response={response}",
                        c.Process.Id, c.Thread.Id);
                }
                else if (traceRpc && status != NtStatus.Success && status != NtStatus.WaitTimeout)
                    c.Runtime.Trace.Warn($"ALPC RPC failed: port={alpc.FullPath}, pid={c.Process.Id}, tid={c.Thread.Id}, status=0x{status:X8}, " +
                        $"sendLength={send?.Length ?? 0}, {DescribePduHeader(send ?? [])}, sendAttributes={(c.Arg(3) == 0 ? "none" : Convert.ToHexString(c.ReadBytes(c.Arg(3), 24)))}, " +
                        $"pdu={(send is null ? "none" : Convert.ToHexString(send.AsSpan(0, Math.Min(176, send.Length))))}",
                        c.Process.Id, c.Thread.Id);
                if (wluipConnection && send is null && c.Arg(4) != 0)
                {
                    // rpcrt4's LRPC server blocks in a receive-only call, which is where the client's
                    // bind fragments and call requests actually land: the send-and-wait branch above
                    // never sees them, so the server's view of the exchange has to be recorded here
                    // (port message type, message id and client id next to the raw bytes).
                    var lengthBefore = c.Arg(5) == 0 ? -1 : unchecked((int)c.Read<uint>(c.Arg(5)));
                    if (status == NtStatus.Success)
                    {
                        var received = c.Read<ushort>(c.Arg(4) + 2);
                        var bytes = c.ReadBytes(c.Arg(4), Math.Min(160, Math.Max(40, (int)received)));
                        var attributes = receiveAttributes is null ? "none" : Convert.ToHexString(receiveAttributes.AsSpan(0, Math.Min(32, receiveAttributes.Length)));
                        c.Runtime.Trace.Info($"WLUIP server receive: port={alpc.Parent?.FullPath ?? alpc.FullPath ?? "?"}, pid={c.Process.Id}, tid={c.Thread.Id}, " +
                            $"flags=0x{c.Arg32(1):X}, lenPtrBefore={lengthBefore}, received={received}, {DescribePduHeader(bytes)}, " +
                            $"attrs={attributes}, caller={c.Process.DescribeAddress(c.ReturnAddress)}\n  pdu={Convert.ToHexString(bytes)}",
                            c.Process.Id, c.Thread.Id);
                    }
                    else if (status != NtStatus.WaitTimeout)
                        c.Runtime.Trace.Warn($"WLUIP server receive failed: port={alpc.Parent?.FullPath ?? alpc.FullPath ?? "?"}, " +
                            $"pid={c.Process.Id}, tid={c.Thread.Id}, status=0x{status:X8}, lenPtrBefore={lengthBefore}",
                            c.Process.Id, c.Thread.Id);
                }
                if (status != NtStatus.WaitTimeout || !poll) break;
                if (!implicitLength) c.Write(c.Arg(5), capacity);
            } while (true);
            if (status == NtStatus.Success && send is not null && c.Arg(4) == 0 &&
                (BitConverter.ToUInt16(send, 4) & 0xFFF) is 0 or 1)
                messages.Sent[(c.Thread.NativeId, BitConverter.ToUInt32(send, 24))] = identity!;
            if (status == NtStatus.Success && receiveAttributes is not null && !queueDelivered)
            {
                // Note: masking the attribute validity down to the context bit was tried and is wrong
                // — the guest runtime also receives a real section attribute (rpcrt4 passes larger
                // stub data through an ALPC section), and hiding it makes rpcrt4 abort the process with
                // STATUS_ALPC_CANCELED (0xC0020043).
                if (wluipConnection)
                    c.Runtime.Trace.Info($"WLUIP attributes write-back: guest={Convert.ToHexString(c.ReadBytes(c.Arg(6), receiveAttributes.Length))} " +
                        $"host={Convert.ToHexString(receiveAttributes)}", c.Process.Id, c.Thread.Id);
                c.WriteBytes(c.Arg(6), receiveAttributes);
            }
            if (status == NtStatus.Success && c.Arg(4) != 0 && !queueDelivered)
                status = VirtualizeMessageIds(c, c.Arg(4), implicitLength ? capacity : Math.Min(capacity, c.Read<ulong>(c.Arg(5))));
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
            c.Runtime.Trace.Info($"ALPC accept connect: listener={listener.FullPath ?? "?"}, status=0x{status:X8}, handle=0x{handle:X}, accept={c.ArgBool(8)}, " +
                $"context=0x{c.Arg(5):X}, portAttributes=0x{c.Arg(4):X}, message=0x{c.Arg(6):X}, messageAttributes=0x{c.Arg(7):X}, flags=0x{c.Arg32(2):X}",
                c.Process.Id, c.Thread.Id);
            if (status != NtStatus.Success) return status;
            Messages.GetOrCreateValue(c.Runtime).Entries.TryRemove((c.Process.Id, c.Read<uint>(c.Arg(6) + 24),
                c.Read<ulong>(c.Arg(6) + 8), c.Read<ulong>(c.Arg(6) + 16)), out _);
            if (handle == 0) return NtStatus.Success;
            // The accepted connection keeps the client identity so the server's RPC runtime can
            // answer NtAlpcQueryInformation(AlpcConnectedSIDInformation) and impersonate it.
            var clientProcessId = (int)c.Read<ulong>(c.Arg(6) + 8);
            var clientProcess = clientProcessId > 0 ? c.Runtime.GetProcessById(clientProcessId) : null;
            using var accepted = new NativeAlpcPort(c.Process, handle, null, null)
            {
                Security = security,
                ConnectionToken = clientProcess?.Token.Clone(),
                PortContext = c.Arg(5)
            };
            accepted.SetParent(listener);
            // Pair the accepted communication port with the client end that issued the connection
            // request (the kernel keeps that association, but messages sent by the client are
            // delivered through the runtime queue so the server receives them on this port).
            // The restored (host) client ids live in the message buffer handed to the kernel, not in
            // the guest copy (which keeps the virtual ids).
            var clientThreadId = message is { Length: >= 24 } ? (uint)BitConverter.ToUInt64(message, 16) : 0;
            // Keep the virtual client identity of the connection request: messages from the client
            // must carry the same id so the server can associate them with its connection state.
            if (message is { Length: >= 28 } &&
                Messages.GetOrCreateValue(c.Runtime).ConnectionClients.TryGetValue(BitConverter.ToUInt32(message, 24), out var requestClient))
                accepted.ConnectionClientId = requestClient;
            else if (c.Memory.IsReadable(c.Arg(6), 24))
                accepted.ConnectionClientId = (c.Read<ulong>(c.Arg(6) + 8), c.Read<ulong>(c.Arg(6) + 16));
            c.Runtime.Trace.Info($"ALPC accept client identity: listener={listener.FullPath ?? "?"}, " +
                $"guest={accepted.ConnectionClientId.Process}:{accepted.ConnectionClientId.Thread}, " +
                $"restored={BitConverter.ToUInt64(message!, 8)}:{BitConverter.ToUInt64(message!, 16)}", c.Process.Id, c.Thread.Id);
            if (clientThreadId != 0) AlpcApis.NoteAcceptedPort(c.Runtime, clientThreadId, accepted);
            lock (c.Process.LifecycleGate)
            {
                if (c.Process.IsTerminating || c.Process.DisposalRequested) return NtStatus.ProcessIsTerminating;
                lock (c.Runtime.StateGate) c.Runtime.AlpcPorts.Add(accepted);
                var guestHandle = c.Handles.Create(accepted, 0x1F0001, inheritable: (attributes.Attributes & 2) != 0);
                c.Write(c.Arg(0), guestHandle);
                if (listener.FullPath is { } acceptName && acceptName.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase))
                    c.Runtime.Trace.Info($"ALPC accept connect: listener={acceptName}, guestHandle=0x{guestHandle:X}, native=0x{handle:X}, listenerNative=0x{port.GetNativeHandle():X}",
                        c.Process.Id, c.Thread.Id);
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
