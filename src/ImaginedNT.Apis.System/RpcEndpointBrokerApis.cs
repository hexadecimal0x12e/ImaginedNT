using System.Runtime.CompilerServices;
using System.Text;
using ImaginedNT.Core.Objects;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Bindings for the image's local RPC servers.
///
/// LogonUI and winlogon reach each other over the "WLUIP" interface, whose UUID both sides derive
/// from the session id.  rpcrt4 normally pairs that UUID with a dynamic endpoint published through
/// the endpoint mapper; this image's mapper cannot answer lookups, rpcrt4 then raises an exception
/// inside the client call, and winlogon tears the logon session down before the logon UI is ever
/// asked to show anything.
///
/// The broker removes the mapper from the path without re-entering guest code:
/// <list type="bullet">
/// <item>the ALPC layer publishes LogonUI's dynamic server port under the deterministic name from
/// <see cref="RpcEndpointPolicy"/> instead of the random one rpcrt4 picked;</item>
/// <item><c>RpcStringBindingComposeW</c> is a pure formatter, so it runs here and completes a WLUIP
/// binding with that same endpoint.  The client then binds straight to the server port.</item>
/// </list>
/// </summary>
public static class RpcEndpointBrokerApis
{
    private const uint RpcSOk = 0;
    private const uint RpcSInvalidArg = 87;
    private const uint RpcSOutOfMemory = 14;
    private const uint RpcSInvalidStringUuid = 1705;
    private const uint EptSNotRegistered = 1753;
    private static readonly Guid SystemNotificationInterface = new("c9ac6db5-82b7-4e55-ae8a-e464ed7b4277");

    private sealed class Broker
    {
        /// <summary>Guest strings composed here, so <c>RpcStringFreeW</c> only frees its own.</summary>
        internal readonly HashSet<ulong> Composed = new();
        internal readonly Dictionary<Guid, NativeAlpcPort> NotificationPorts = new();
        internal readonly Dictionary<uint, bool> WluipListening = new();
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, Broker> Brokers = new();
    private static Broker Get(ImaginedRuntime runtime) => Brokers.GetValue(runtime, _ => new());

    internal static bool HasNotificationPort(ImaginedProcess process)
    {
        var broker = Get(process.Runtime);
        lock (broker)
            return broker.NotificationPorts.Values.Any(port => port.Owner == process && !port.IsDisconnected);
    }

    private static bool IsAnsi(ApiCallContext c) => c.Name.EndsWith('A');

    private static string? ReadString(ApiCallContext c, int index, bool ansi)
    {
        var address = c.Arg(index);
        if (address == 0) return null;
        try { return ansi ? c.ReadAnsiString(address) : c.ReadUnicodeString(address); }
        catch { return null; }
    }

    private static string FormatUuid(ApiCallContext c, ulong address)
    {
        try
        {
            if (!c.Memory.IsReadable(address, 16)) return "?";
            return new Guid(c.ReadBytes(address, 16)).ToString("D");
        }
        catch { return "?"; }
    }

    private static ulong RpcExport(ApiCallContext c, string name) =>
        c.Process.FindModuleByName("rpcrt4.dll") is { } rpc ? c.Runtime.ResolveExport(c.Process, rpc.BaseAddress, name) : 0;

    [VirtualApi("imagined.rpc.dll", "RpcServerUseProtseqExW", ApiCategory.System)]
    private static ulong UseServiceProtocol(ApiCallContext c)
    {
        // SessionEnv has a local listener. The farm TCP listener has no transport in the image.
        if (string.Equals(ReadString(c, 0, false), "ncacn_ip_tcp", StringComparison.OrdinalIgnoreCase)) return RpcSOk;
        var entry = RpcExport(c, c.Name);
        return entry == 0 ? 1703u : c.Thread.InvokeGuest(entry, [c.Arg(0), c.Arg(1), c.Arg(2), c.Arg(3)]);
    }

    [VirtualApi("imagined.rpc.dll", "RpcBindingCreateW", ApiCategory.System)]
    private static ulong CreateBinding(ApiCallContext c)
    {
        var entry = RpcExport(c, "RpcBindingCreateW");
        if (entry == 0) return 1722; // RPC_S_SERVER_UNAVAILABLE
        const int templateSize = 56;
        var template = c.Arg(0);
        var args = new[] { template, c.Arg(1), c.Arg(2), c.Arg(3) };
        if (!c.Memory.IsReadable(template, templateSize) || c.Read<uint>(template) != 1 ||
            c.Read<uint>(template + 8) != 3 || c.Read<ulong>(template + 24) != 0)
            return c.Thread.InvokeGuest(entry, args);
        var objectBytes = c.ReadBytes(template + 40, 16);
        var id = new Guid(objectBytes);
        var broker = Get(c.Runtime);
        NativeAlpcPort? port;
        lock (broker) broker.NotificationPorts.TryGetValue(id, out port);
        if (port is null || port.IsDisconnected || port.Owner.IsTerminating || port.FullPath is not { } path)
        {
            var name = Encoding.ASCII.GetString(objectBytes).TrimEnd('\0');
            if (name.Length != 0 && name.All(ch => char.IsAsciiLetterOrDigit(ch) || ch == '_') &&
                ImaginedRegistry.GetSnapshot(c.Runtime, c.Process.FileSystem.Root,
                    @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Winlogon\Notifications\Components\" + name) is not null)
                return EptSNotRegistered;
            return c.Thread.InvokeGuest(entry, args);
        }

        var endpoint = Encoding.Unicode.GetBytes(ObjectManager.GetName(path) + '\0');
        var copy = c.Process.Heap.Allocate((ulong)(templateSize + endpoint.Length), threadId: c.Thread.Id);
        if (copy == 0) return RpcSOutOfMemory;
        try
        {
            c.WriteBytes(copy, c.ReadBytes(template, templateSize));
            c.WriteBytes(copy + templateSize, endpoint);
            c.Write(copy + 24, copy + templateSize);
            args[0] = copy;
            c.Runtime.Trace.Info($"RPC notification binding: object={id}, endpoint={path}", c.Process.Id, c.Thread.Id);
            return c.Thread.InvokeGuest(entry, args);
        }
        finally { c.Process.Heap.Free(copy); }
    }

    /// <summary>
    /// Builds the MS-RPCE string binding.  The shape was taken from the host runtime's own
    /// <c>RpcStringBindingComposeW</c>: the object UUID is normalised to its lower-case "D" form
    /// (braces are rejected with RPC_S_INVALID_STRING_UUID), the colon after the protocol sequence
    /// is always present, and the bracketed endpoint section appears whenever an endpoint or
    /// transport options are supplied — <c>ncalrpc</c>, <c>ncalrpc:host</c>, <c>ncalrpc:[Wluip1]</c>,
    /// <c>ncalrpc:[,opt1]</c>.
    /// </summary>
    internal static string? FormatStringBinding(string? objectUuid, string? protseq, string? networkAddress,
        string? endpoint, string? options)
    {
        var text = new StringBuilder();
        if (!string.IsNullOrEmpty(objectUuid))
        {
            if (!Guid.TryParseExact(objectUuid, "D", out var uuid)) return null;
            text.Append(uuid.ToString("D")).Append('@');
        }
        text.Append(protseq).Append(':');
        if (!string.IsNullOrEmpty(networkAddress)) text.Append(networkAddress);
        if (!string.IsNullOrEmpty(endpoint) || !string.IsNullOrEmpty(options))
        {
            text.Append('[');
            if (!string.IsNullOrEmpty(endpoint)) text.Append(endpoint);
            if (!string.IsNullOrEmpty(options)) text.Append(',').Append(options);
            text.Append(']');
        }
        return text.ToString();
    }

    /// <summary>
    /// Composes a binding, and completes the session's WLUIP binding with its deterministic
    /// endpoint so the client never resolves the interface through the endpoint mapper.
    /// </summary>
    [VirtualApi("rpcrt4.dll", "RpcStringBindingComposeW", ApiCategory.System)]
    [VirtualApi("rpcrt4.dll", "RpcStringBindingComposeA", ApiCategory.System)]
    private static ulong StringBindingCompose(ApiCallContext c)
    {
        var ansi = IsAnsi(c);
        var output = c.Arg(5);
        if (output == 0 || !c.Memory.IsWritable(output, 8)) return RpcSInvalidArg;
        var objectUuid = ReadString(c, 0, ansi);
        var protseq = ReadString(c, 1, ansi);
        var networkAddress = ReadString(c, 2, ansi);
        var endpoint = ReadString(c, 3, ansi);
        var options = ReadString(c, 4, ansi);
        if (string.IsNullOrEmpty(protseq)) return 1704; // RPC_S_INVALID_RPC_PROTSEQ
        var brokered = false;
        if (string.IsNullOrEmpty(endpoint) && protseq.Equals("ncalrpc", StringComparison.OrdinalIgnoreCase) &&
            RpcEndpointPolicy.TryWluipSession(objectUuid, out var sessionId))
        {
            endpoint = RpcEndpointPolicy.WluipEndpoint(sessionId);
            brokered = true;
        }
        var composed = FormatStringBinding(objectUuid, protseq, networkAddress, endpoint, options);
        if (composed is null) return RpcSInvalidStringUuid;
        var bytes = ansi ? Encoding.ASCII.GetBytes(composed + "\0") : Encoding.Unicode.GetBytes(composed + "\0");
        var allocation = c.Process.Heap.Allocate((ulong)bytes.Length, zero: false, threadId: c.Thread.Id);
        if (allocation == 0) return RpcSOutOfMemory;
        try
        {
            c.WriteBytes(allocation, bytes);
            c.Write(output, allocation);
        }
        catch
        {
            c.Process.Heap.Free(allocation);
            throw;
        }
        var broker = Get(c.Runtime);
        lock (broker) broker.Composed.Add(allocation);
        c.Runtime.Trace.Info($"RpcStringBindingCompose(obj='{objectUuid}', protseq='{protseq}', " +
            $"network='{networkAddress}', endpoint='{endpoint}'{(brokered ? " (brokered)" : "")}) -> '{composed}'",
            c.Process.Id, c.Thread.Id);
        return RpcSOk;
    }

    /// <summary>
    /// Frees a binding composed here.  Strings the guest runtime allocated are left in place:
    /// freeing them through the virtual heap would corrupt the guest's own allocator, and leaking a
    /// few strings is harmless in this image.
    /// </summary>
    [VirtualApi("rpcrt4.dll", "RpcStringFreeW", ApiCategory.System)]
    [VirtualApi("rpcrt4.dll", "RpcStringFreeA", ApiCategory.System)]
    private static ulong StringFree(ApiCallContext c)
    {
        var slot = c.Arg(0);
        if (slot == 0 || !c.Memory.IsWritable(slot, 8)) return RpcSInvalidArg;
        var value = c.Read<ulong>(slot);
        c.Write(slot, 0UL);
        if (value == 0) return RpcSOk;
        var broker = Get(c.Runtime);
        bool ours;
        lock (broker) ours = broker.Composed.Remove(value);
        if (ours)
        {
            try { c.Process.Heap.Free(value); } catch { }
        }
        else
        {
            c.Runtime.Trace.Info($"RpcStringFree of a guest-allocated string 0x{value:X}; left to the guest heap",
                c.Process.Id, c.Thread.Id);
        }
        return RpcSOk;
    }

    /// <summary>
    /// Publishes system notification objects against their guest ALPC listener.
    /// </summary>
    [VirtualApi("rpcrt4.dll", "RpcEpRegisterW", ApiCategory.System)]
    [VirtualApi("rpcrt4.dll", "RpcEpRegisterA", ApiCategory.System)]
    [VirtualApi("rpcrt4.dll", "RpcEpRegisterNoReplaceW", ApiCategory.System)]
    [VirtualApi("rpcrt4.dll", "RpcEpRegisterNoReplaceA", ApiCategory.System)]
    private static ulong EpRegister(ApiCallContext c)
    {
        var ansi = IsAnsi(c);
        var ifSpec = c.Arg(0);
        var annotation = ReadString(c, 3, ansi);
        var interfaceId = ifSpec == 0 ? "?" : FormatUuid(c, ifSpec + 4);
        var objects = ReadObjectIds(c);
        if (Guid.TryParse(interfaceId, out var id) && id == SystemNotificationInterface &&
            c.Process.FindModule(c.ReturnAddress)?.Image.FileName.Equals("sysntfy.dll", StringComparison.OrdinalIgnoreCase) == true)
        {
            NativeAlpcPort? port;
            lock (c.Runtime.StateGate)
                port = c.Runtime.AlpcPorts.LastOrDefault(p => p.Owner == c.Process && p.IsServer && !p.IsDisconnected &&
                    p.FullPath?.StartsWith(@"\RPC Control\", StringComparison.OrdinalIgnoreCase) == true);
            if (port is not null)
            {
                var broker = Get(c.Runtime);
                lock (broker)
                    foreach (var value in objects)
                        if (Guid.TryParse(value, out var objectId) && objectId != Guid.Empty) broker.NotificationPorts[objectId] = port;
                c.Runtime.Trace.Info($"RPC notification endpoint registered: {port.FullPath}, objects=[{string.Join(",", objects)}]",
                    c.Process.Id, c.Thread.Id);
            }
        }
        c.Runtime.Trace.Info($"RpcEpRegister(ifid={interfaceId}, objects=[{string.Join(",", objects)}], " +
            $"annotation='{annotation}') accepted; endpoints are brokered by port name", c.Process.Id, c.Thread.Id);
        return RpcSOk;
    }

    private static List<string> ReadObjectIds(ApiCallContext c)
    {
        var uuidVector = c.Arg(2);
        var objects = new List<string>();
        try
        {
            if (uuidVector != 0 && c.Memory.IsReadable(uuidVector, 8))
            {
                var count = Math.Min(c.Read<uint>(uuidVector), 16u);
                for (var i = 0u; i < count; i++)
                {
                    var slot = uuidVector + 8 + (ulong)i * 8;
                    if (!c.Memory.IsReadable(slot, 8)) break;
                    objects.Add(FormatUuid(c, c.Read<ulong>(slot)));
                }
            }
        }
        catch { }
        return objects;
    }

    [VirtualApi("rpcrt4.dll", "RpcEpUnregister", ApiCategory.System)]
    private static ulong EpUnregister(ApiCallContext c)
    {
        if (c.Arg(0) != 0 && Guid.TryParse(FormatUuid(c, c.Arg(0) + 4), out var id) && id == SystemNotificationInterface)
        {
            var objects = ReadObjectIds(c);
            var broker = Get(c.Runtime);
            lock (broker)
                foreach (var value in objects)
                    if (Guid.TryParse(value, out var objectId) && broker.NotificationPorts.TryGetValue(objectId, out var port) &&
                        port.Owner == c.Process)
                        broker.NotificationPorts.Remove(objectId);
        }
        c.Runtime.Trace.Info("RpcEpUnregister accepted; endpoints are brokered by port name",
            c.Process.Id, c.Thread.Id);
        return RpcSOk;
    }

    [VirtualApi("imagined.rpc.dll", "RpcMgmtIsServerListening", ApiCategory.System)]
    private static ulong IsServerListening(ApiCallContext c)
    {
        if (c.Arg(0) != 0 && c.Process.SessionId > 0 &&
            Path.GetFileName(c.Process.ImagePath).Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase))
        {
            var endpoint = @"\RPC Control\" + RpcEndpointPolicy.WluipEndpoint(unchecked((int)c.Process.SessionId));
            bool listening;
            lock (c.Runtime.StateGate)
                listening = c.Runtime.AlpcPorts.Any(p => p.IsServer && !p.IsDisconnected &&
                    p.Owner.SessionId == c.Process.SessionId && p.Owner.ExitCode is null && !p.Owner.IsTerminating &&
                    p.FullPath?.Equals(endpoint, StringComparison.OrdinalIgnoreCase) == true &&
                    Path.GetFileName(p.Owner.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase));
            // WLUIP is auto-listening; the broker must check its published port, not just a binding.
            var broker = Get(c.Runtime);
            lock (broker)
            {
                if (!broker.WluipListening.TryGetValue(c.Process.SessionId, out var previous) || previous != listening)
                    c.Runtime.Trace.Info($"WLUIP listening changed: endpoint={endpoint}, listening={listening}", c.Process.Id, c.Thread.Id);
                broker.WluipListening[c.Process.SessionId] = listening;
            }
            return listening ? RpcSOk : 1715u; // RPC_S_NOT_LISTENING
        }
        var entry = RpcExport(c, "RpcMgmtIsServerListening");
        if (entry == 0) return 1722; // RPC_S_SERVER_UNAVAILABLE
        // A binding alone does not prove that LogonUI's server is ready.
        var status = c.Thread.InvokeGuest(entry, [c.Arg(0)]);
        c.Runtime.Trace.Info($"RpcMgmtIsServerListening: binding=0x{c.Arg(0):X}, caller={c.Process.DescribeAddress(c.ReturnAddress)}, " +
            $"status=0x{status:X8}", c.Process.Id, c.Thread.Id);
        return status;
    }
}
