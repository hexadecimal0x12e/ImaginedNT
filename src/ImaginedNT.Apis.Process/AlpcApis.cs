using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static unsafe partial class AlpcApis
{
    /// <summary>
    /// LPC client ports waiting for the server to accept them, keyed by the host thread that
    /// performed the connect (the connection request carries that id back to the server).
    /// </summary>
    private sealed class PendingClients
    {
        /// <summary>Client ports whose connection request the server has not accepted yet.</summary>
        public Dictionary<uint, NativeAlpcPort> Clients { get; } = new();
        /// <summary>Accepted ports waiting for the client end to finish connecting.</summary>
        public Dictionary<uint, NativeAlpcPort> Servers { get; } = new();
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ImaginedRuntime, PendingClients> ConnectingPorts = new();
    private static readonly Lazy<string> HostPortDirectory = new(GetHostPortDirectory);

    private static string GetHostPortDirectory()
    {
        if (!HostOpenProcessToken(-1, 8, out var token))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            if (!HostGetTokenInformation(token, 29, out var isAppContainer, 4, out _))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if (isAppContainer == 0) return @"\RPC Control";

            // 使用令牌对应的完整 NT 路径；容器的 ALPC 端口位于 RPC Control 子目录。
            var status = HostGetAppContainerNamedObjectPath(token, 0, 0, out var path);
            if (status != NtStatus.Success)
                throw new InvalidOperationException($"Cannot resolve host AppContainer directory: status=0x{status:X8}");
            try
            {
                if (path.Buffer == 0 || path.Length == 0)
                    throw new InvalidOperationException("Host AppContainer directory name is empty");
                return Marshal.PtrToStringUni(path.Buffer, path.Length / 2)!.TrimEnd('\\') + @"\RPC Control";
            }
            finally { HostFreeUnicodeString(ref path); }
        }
        finally { HostCloseHandle(token); }
    }

    /// <summary>
    /// How long a connect to the logon UI endpoint waits for the logon controller to publish it.
    /// winlogon connects immediately after spawning LogonUI, while LogonUI only binds its server
    /// once its controller finished initialising, so the connect has to behave like a blocking
    /// connect instead of reporting a dead endpoint.
    /// </summary>
    private const long WluipConnectTimeoutMilliseconds = 30_000;

    /// <summary>Process/port pairs already told that SYSTEM satisfies a service SID requirement.</summary>
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(uint ProcessId, string Name), byte> _relaxedServerSids = new();

    /// <summary>
    /// Pairs a freshly connected client port with the server's accepted port.  The accept usually
    /// happens before the client's connect call returns, so either side may arrive first.
    /// </summary>
    internal static void NoteConnectingPort(ImaginedRuntime runtime, uint hostThreadId, NativeAlpcPort port)
    {
        var pending = ConnectingPorts.GetOrCreateValue(runtime);
        lock (pending)
        {
            if (pending.Servers.TryGetValue(hostThreadId, out var server))
            {
                pending.Servers.Remove(hostThreadId);
                port.Peer = server;
                server.Peer = port;
                runtime.Trace.Info($"ALPC connection paired (late client): hostThread={hostThreadId}, client=0x{port.GetNativeHandle():X}, server=0x{server.GetNativeHandle():X}",
                    runtime.GetCurrentThread()?.Process.Id ?? 0);
                return;
            }
            pending.Clients[hostThreadId] = port;
        }
    }

    internal static void NoteAcceptedPort(ImaginedRuntime runtime, uint clientThreadId, NativeAlpcPort accepted)
    {
        var pending = ConnectingPorts.GetOrCreateValue(runtime);
        lock (pending)
        {
            if (pending.Clients.TryGetValue(clientThreadId, out var client))
            {
                pending.Clients.Remove(clientThreadId);
                client.Peer = accepted;
                accepted.Peer = client;
                runtime.Trace.Info($"ALPC connection paired: client=0x{client.GetNativeHandle():X}, server=0x{accepted.GetNativeHandle():X}",
                    runtime.GetCurrentThread()?.Process.Id ?? 0);
                return;
            }
            pending.Servers[clientThreadId] = accepted;
        }
    }
    [VirtualApi("ntdll.dll", "NtAlpcConnectPort", ApiCategory.Object, "ntdll!ZwAlpcConnectPort")]
    [VirtualApi("ntdll.dll", "NtAlpcConnectPortEx", ApiCategory.Object, "ntdll!ZwAlpcConnectPortEx")]
    private static ulong ConnectPort(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        string? name;
        var extended = c.Name.EndsWith("Ex", StringComparison.Ordinal);
        if (extended)
        {
            if (!c.Memory.IsReadable(c.Arg(1), 48)) return NtStatus.AccessViolation;
            var attributes = c.ReadObjectAttributes(c.Arg(1));
            if (attributes.Length != 48) return NtStatus.InvalidParameter;
            name = attributes.FullPath;
        }
        else
        {
            if (!c.Memory.IsReadable(c.Arg(1), 16)) return NtStatus.AccessViolation;
            var length = c.Read<ushort>(c.Arg(1));
            var buffer = c.Read<ulong>(c.Arg(1) + 8);
            if ((length & 1) != 0 || length > c.Read<ushort>(c.Arg(1) + 2)) return NtStatus.InvalidParameter;
            if (!c.Memory.IsReadable(buffer, length)) return NtStatus.AccessViolation;
            name = Encoding.Unicode.GetString(c.ReadBytes(buffer, length));
        }
        if (string.Equals(name, @"\RPC Control\LSARPC_ENDPOINT", StringComparison.OrdinalIgnoreCase))
            name = @"\RPC Control\lsasspirpc";
        if (name is null) return NtStatus.ObjectNameInvalid;
        if (!name.StartsWith(@"\RPC Control\", StringComparison.OrdinalIgnoreCase) &&
            Environment.GetEnvironmentVariable("IMAGINEDNT_LSM_SM_ENDPOINT") == "0") return NtStatus.ObjectNameInvalid;
        NativeAlpcPort? server = null;
        var isWluip = RpcEndpointPolicy.IsWluipEndpoint(name);
        var waitStart = Environment.TickCount64;
        while (true)
        {
            lock (c.Runtime.StateGate)
            {
                server = c.Runtime.AlpcPorts.FirstOrDefault(p => !p.IsDisconnected && p.NativeName is not null &&
                    string.Equals(p.FullPath, name, StringComparison.OrdinalIgnoreCase));
                if (server is null && isWluip)
                {
                    // The two ends derive the WLUIP endpoint name from a session-ish value that they
                    // do not always compute identically.  Both live in the same session, so fall back
                    // to the logon UI port published for the connecting process's session.
                    server = c.Runtime.AlpcPorts.FirstOrDefault(p => !p.IsDisconnected && p.NativeName is not null &&
                        RpcEndpointPolicy.IsWluipEndpoint(p.FullPath) && p.Owner.SessionId == c.Process.SessionId);
                }
                server?.AddRef();
            }
            if (server is not null || !isWluip) break;
            // winlogon connects to the logon UI as soon as it has spawned it, while the server only
            // publishes its endpoint once the logon controller finished initialising.  A real connect
            // blocks until the port exists, so keep waiting instead of reporting a dead endpoint and
            // letting winlogon tear the session down.
            if (c.Process.IsTerminating || c.Thread.TerminationRequested ||
                Environment.TickCount64 - waitStart > WluipConnectTimeoutMilliseconds) break;
            Thread.Sleep(50);
        }
        if (server is not null && !string.Equals(server.FullPath, name, StringComparison.OrdinalIgnoreCase))
            c.Runtime.Trace.Info($"WLUIP endpoint resolved by session: requested={name}, published={server.FullPath}, " +
                $"session={c.Process.SessionId}, waited={Environment.TickCount64 - waitStart}ms", c.Process.Id, c.Thread.Id);
        if (server is null)
        {
            c.Runtime.Trace.Warn($"ALPC endpoint unavailable: name={name}, waited={Environment.TickCount64 - waitStart}ms",
                c.Process.Id, c.Thread.Id);
            return NtStatus.ObjectNameNotFound;
        }
        try
        {
            if (server.Security is { } security && !security.Allows(c.Thread.EffectiveToken, 1))
            {
                c.Runtime.Trace.Warn($"ALPC access denied: name={name}, client={c.Thread.EffectiveToken.User.Sid}, check=port DACL", c.Process.Id, c.Thread.Id);
                return NtStatus.AccessDenied;
            }
            if (c.Arg(5) != 0)
            {
                if (extended)
                {
                    ResourceSecurity? requirements;
                    try { requirements = ReadSecurity(c, c.Arg(5)); }
                    catch (ArgumentException) { return NtStatus.InvalidParameter; }
                    if (requirements is not null && !requirements.Allows(server.Owner.Token, 1))
                    {
                        c.Runtime.Trace.Warn($"ALPC access denied: name={name}, server={server.Owner.Token.User.Sid}, check=required server DACL; " +
                            string.Join(", ", requirements.Rules.Select(r => $"{r.Principal}:0x{r.Access:X}:{r.Allowed}")) +
                            $"; flags=0x{c.Arg32(4):X}, message=0x{c.Arg(6):X}, length={(c.Arg(7) == 0 ? 0 : c.Read<ulong>(c.Arg(7)))}, outAttributes=0x{c.Arg(8):X}, inAttributes=0x{c.Arg(9):X}, allocated=0x{(c.Arg(9) == 0 ? 0 : c.Read<uint>(c.Arg(9))):X8}", c.Process.Id, c.Thread.Id);
                        return NtStatus.ServerSidMismatch;
                    }
                }
                else
                {
                    var requiredSid = new SecurityIdentifier(c.ReadBytes(c.Arg(5), 8 + 4 * c.Read<byte>(c.Arg(5) + 1)), 0).Value;
                    // Every virtual service runs under SYSTEM, while the real service host the RPC
                    // runtime expects to reach (RpcSs / the endpoint mapper) is a NetworkService
                    // process.  Clients therefore pass a service SID as RequiredServerSid; accept
                    // SYSTEM for those so the RPC runtime can connect to the virtual endpoint
                    // mapper instead of failing with STATUS_SERVER_SID_MISMATCH.
                    var serviceSidSatisfiedBySystem = requiredSid is "S-1-5-19" or "S-1-5-20" &&
                        server.Owner.Token.User.Sid == "S-1-5-18";
                    if (requiredSid != server.Owner.Token.User.Sid && !serviceSidSatisfiedBySystem)
                    {
                        c.Runtime.Trace.Warn($"ALPC required server SID mismatch: name={name}, required={requiredSid}, actual={server.Owner.Token.User.Sid}", c.Process.Id, c.Thread.Id);
                        return NtStatus.ServerSidMismatch;
                    }
                    if (serviceSidSatisfiedBySystem && _relaxedServerSids.TryAdd(((uint)c.Process.Id, name), 0))
                        c.Runtime.Trace.Info($"ALPC required server SID satisfied by SYSTEM: name={name}, required={requiredSid}", c.Process.Id, c.Thread.Id);
                }
            }
            uint flags = 0;
            if (c.Arg(2) != 0)
            {
                var attributes = c.ReadObjectAttributes(c.Arg(2));
                if (attributes.Length != 48 || attributes.RootDirectory != 0 || attributes.Name is not null) return NtStatus.InvalidParameter;
                flags = attributes.Attributes & 2;
            }
            if (c.Arg(3) != 0 && !c.Memory.IsReadable(c.Arg(3), 72)) return NtStatus.AccessViolation;
            if (c.Arg(10) != 0 && !c.Memory.IsReadable(c.Arg(10), 8)) return NtStatus.AccessViolation;
            if (c.Arg(7) != 0 && !c.Memory.IsWritable(c.Arg(7), 8)) return NtStatus.AccessViolation;
            if (c.Arg(6) != 0 && (c.Arg(7) == 0 || !c.Memory.IsWritable(c.Arg(6), c.Read<ulong>(c.Arg(7))))) return NtStatus.AccessViolation;
            // Handle and section attributes require their own virtual object translation.
            foreach (var index in new[] { 8, 9 })
            {
                if (c.Arg(index) == 0) continue;
                if (!c.Memory.IsWritable(c.Arg(index), 8)) return NtStatus.AccessViolation;
                if ((c.Read<uint>(c.Arg(index)) & ~0x20000000u) != 0) return NtStatus.NotSupported;
                if (!c.Memory.IsWritable(c.Arg(index), c.Read<uint>(c.Arg(index)) == 0 ? 8u : 40u)) return NtStatus.AccessViolation;
            }
            fixed (char* text = server.NativeName)
            {
                var unicode = new UnicodeString { Length = (ushort)(server.NativeName!.Length * 2), MaximumLength = (ushort)(server.NativeName.Length * 2), Buffer = (nint)text };
                var attributes = new NativeObjectAttributes { Length = 48, Attributes = flags };
                var length = c.Arg(7) == 0 ? 0 : c.Read<ulong>(c.Arg(7));
                if (length > 0x10000) return NtStatus.InvalidParameter;
                var original = c.Arg(6) == 0 ? null : c.ReadBytes(c.Arg(6), checked((int)length));
                if (string.Equals(name, @"\RPC Control\epmapper", StringComparison.OrdinalIgnoreCase))
                    c.Runtime.Trace.Warn($"epmapper connect: pid={c.Process.Id}, extended={extended}, flags=0x{c.Arg32(4):X}, serverSid=0x{c.Arg(5):X}, message={(original is null ? "none" : Convert.ToHexString(original))}, length={length}, outAttributes=0x{c.Arg(8):X}, inAttributes=0x{c.Arg(9):X}", c.Process.Id, c.Thread.Id);
                nint handle;
                uint status;
                // The host kernel stamps the connection request with the host thread that performs
                // the connect.  Record that mapping before the call so the server side can resolve
                // the client id even when the connect runs on a thread-pool continuation.
                NoteHostConnectionThread(c);
                // A timed-out connect cancels the request, and the server then only receives a
                // PORT_CLOSED notification instead of the request itself.  Servers such as the
                // session manager accept connections late, so wait for the whole guest-requested
                // interval instead of slicing it: NULL (infinite) becomes a long bounded wait.
                long wait = c.Arg(10) == 0 ? -100_000_000 : c.Read<long>(c.Arg(10)); // 10 s when infinite
                if (wait > 0) wait = -wait;
                status = HostConnectPort(out handle, (nint)(&unicode), (nint)(&attributes), (nint)c.Arg(3), c.Arg32(4), 0,
                    (nint)c.Arg(6), (nint)c.Arg(7), (nint)c.Arg(8), (nint)c.Arg(9), (nint)(&wait));
                if (status == NtStatus.WaitTimeout)
                {
                    if (c.Arg(7) != 0) c.Write(c.Arg(7), length);
                    if (original is not null) c.WriteBytes(c.Arg(6), original);
                }
                if (status != NtStatus.Success) return status;
                lock (c.Process.LifecycleGate)
                {
                    using var port = new NativeAlpcPort(c.Process, handle, server.FullPath, server.NativeName)
                    {
                        ImpersonationLevel = c.Arg(3) == 0 ? 0 : c.Read<uint>(c.Arg(3) + 8),
                        DynamicTracking = c.Arg(3) != 0 && c.Read<byte>(c.Arg(3) + 12) != 0,
                        ConnectionToken = c.Thread.EffectiveToken.Clone()
                    };
                    if (c.Process.DisposalRequested || c.Process.IsTerminating) return NtStatus.ProcessIsTerminating;
                    lock (c.Runtime.StateGate) c.Runtime.AlpcPorts.Add(port);
                    var value = c.Handles.Create(port, 0x1F0001, inheritable: flags != 0);
                    try { c.Write(c.Arg(0), value); }
                    catch { c.Handles.Close(value); throw; }
                    NoteHostConnectionThread(c);
                    if (name.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase)) c.Runtime.Trace.Info($"ALPC connected: name={name}, guestHandle=0x{value:X}, native=0x{handle:X}", c.Process.Id, c.Thread.Id); else c.Runtime.Trace.Info($"ALPC connected: name={name}, handle=0x{value:X}", c.Process.Id, c.Thread.Id);
                    // Remember the client end so the accept can pair it with its communication port.
                    NoteConnectingPort(c.Runtime, GetCurrentThreadId(), port);
                    return NtStatus.Success;
                }
            }
        }
        finally { server.Release(); }
    }

    [VirtualApi("ntdll.dll", "NtAlpcCreatePort", ApiCategory.Object, "ntdll!ZwAlpcCreatePort")]
    private static ulong CreatePort(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var a = c.ReadObjectAttributes(c.Arg(1));
        if (c.Arg(1) != 0 && a.Length != 48) return NtStatus.InvalidParameter;
        var requestedName = a.FullPath;
        // LogonUI's logon controller lets rpcrt4 pick a dynamic ncalrpc endpoint.  Both the client
        // (winlogon) and the server derive the interface UUID from the session id, so the port is
        // published under the deterministic WLUIP name the broker hands to the client instead; the
        // endpoint mapper never has to be consulted.
        var name = RpcEndpointPolicy.BrokeredPortName(c.Process, requestedName) ?? requestedName;
        if (!ReferenceEquals(name, requestedName))
            c.Runtime.Trace.Info($"ALPC port renamed for the WLUIP broker: requested={requestedName}, published={name}",
                c.Process.Id, c.Thread.Id);
        if (name is not null && !name.StartsWith(@"\RPC Control\", StringComparison.OrdinalIgnoreCase) &&
            Environment.GetEnvironmentVariable("IMAGINEDNT_LSM_SM_ENDPOINT") == "0") return NtStatus.NotSupported;
        if (a.RootDirectory != 0)
        {
            var status = c.Handles.TryGet(a.RootDirectory, 4, out var root);
            if (status != NtStatus.Success) return status;
            if (root is not DirectoryObject) return NtStatus.ObjectTypeMismatch;
        }
        if (c.Arg(2) != 0 && !c.Memory.IsReadable(c.Arg(2), 72)) return NtStatus.AccessViolation;
        ResourceSecurity? security;
        try { security = ReadSecurity(c, a.SecurityDescriptor); }
        catch (ArgumentException) { return NtStatus.InvalidParameter; }
        var nativeName = name is null ? null : HostPortDirectory.Value + @"\ImaginedNT-" + c.Runtime.AlpcNamespace + "-" +
            Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(name.ToUpperInvariant())));
        lock (c.Process.LifecycleGate)
        lock (c.Runtime.StateGate)
        {
            if (c.Process.DisposalRequested || c.Process.IsTerminating || c.Runtime.IsBugChecked) return NtStatus.ProcessIsTerminating;
            if (name is not null && c.Runtime.AlpcPorts.Any(p => !p.IsDisconnected && string.Equals(p.FullPath, name, StringComparison.OrdinalIgnoreCase)))
            {
                var existing = c.Runtime.AlpcPorts.First(p => !p.IsDisconnected && string.Equals(p.FullPath, name, StringComparison.OrdinalIgnoreCase));
                c.Runtime.Trace.Warn($"ALPC port name collision: name={name}, owner={existing.Owner.Id}, " +
                    $"existingServer={existing.IsServer}, existingHandle=0x{existing.GetNativeHandle():X}, root=0x{a.RootDirectory:X}, " +
                    $"caller={c.Process.DescribeAddress(c.ReturnAddress)}", c.Process.Id, c.Thread.Id);
                return NtStatus.ObjectNameCollision;
            }
            fixed (char* text = nativeName)
            {
                var unicode = new UnicodeString { Length = (ushort)((nativeName?.Length ?? 0) * 2), MaximumLength = (ushort)((nativeName?.Length ?? 0) * 2), Buffer = (nint)text };
                var attributes = new NativeObjectAttributes { Length = 48, Name = (nint)(&unicode), Attributes = a.Attributes & 0x42 };
                var status = HostCreatePort(out var handle, name is null ? 0 : (nint)(&attributes), (nint)c.Arg(2));
                if (status != NtStatus.Success)
                {
                    c.Runtime.Trace.Warn($"ALPC port creation failed: name={name}, nativeName={nativeName}, status=0x{status:X8}", c.Process.Id, c.Thread.Id);
                    return status;
                }
                using var port = new NativeAlpcPort(c.Process, handle, name, nativeName) { Security = security, IsServer = true };
                c.Runtime.AlpcPorts.Add(port);
                // The creating server receives its initial port handle; apply the DACL to later client opens.
                var value = c.Handles.Create(port, 0x1F0001, inheritable: (a.Attributes & 2) != 0, bypassSecurity: true);
                if (value == 0)
                    c.Runtime.Trace.Warn($"ALPC port handle denied: name={name}, user={c.Thread.EffectiveToken.User.Sid}, groups={string.Join(',', c.Thread.EffectiveToken.Groups.Select(g => g.Sid))}, " +
                        $"allowed=0x{security?.GetAllowedAccess(c.Thread.EffectiveToken):X8}, rules={string.Join(';', security?.Rules.Select(r => $"{r.Principal}:0x{r.Access:X}:{r.Allowed}") ?? [])}", c.Process.Id, c.Thread.Id);
                try { c.Write(c.Arg(0), value); }
                catch { c.Handles.Close(value); throw; }
                c.Runtime.Trace.Emit(TraceKind.Object, $"ALPC port created: name={name}, handle=0x{value:X}, identity={c.Thread.EffectiveToken.User.Sid}, " +
                    $"attributes={(c.Arg(2) == 0 ? "default" : Convert.ToHexString(c.ReadBytes(c.Arg(2), 72)))}", c.Process.Id, c.Thread.Id);
                return NtStatus.Success;
            }
        }
    }

    [VirtualApi("ntdll.dll", "NtAlpcSetInformation", ApiCategory.Object, "ntdll!ZwAlpcSetInformation")]    private static ulong SetInformation(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort) return NtStatus.ObjectTypeMismatch;
        if (c.Arg32(1) is not (1 or 2))
        {
            c.Runtime.Trace.Warn($"NtAlpcSetInformation: unsupported class={c.Arg32(1)}, length={c.Arg32(3)}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        if (c.Arg32(3) != (c.Arg32(1) == 1 ? 72 : 16)) return NtStatus.InfoLengthMismatch;
        if (!c.Memory.IsReadable(c.Arg(2), c.Arg32(3))) return NtStatus.AccessViolation;
        status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        try
        {
            if (c.Arg32(1) == 1) return HostSetInformation(port!.GetNativeHandle(), 1, (nint)c.Arg(2), 72);
            status = c.Handles.AcquireNative(c.Read<ulong>(c.Arg(2) + 8), true, out var completion);
            if (status != NtStatus.Success) return status;
            try
            {
                var association = new CompletionAssociation { Key = c.Read<ulong>(c.Arg(2)), Port = completion!.GetNativeHandle() };
                var result = HostSetInformation(port!.GetNativeHandle(), 2, (nint)(&association), 16);
                // Data messages the runtime delivers itself never reach the host kernel, so the
                // thread pool that waits on this association would not be woken for them.  Keep the
                // association recorded to re-post a completion packet for such messages.
                if (obj is NativeAlpcPort associated)
                {
                    associated.CompletionAssociation = (c.Process, c.Read<ulong>(c.Arg(2) + 8), c.Read<ulong>(c.Arg(2)));
                    c.Runtime.Trace.Info($"ALPC completion association: port={(associated.FullPath ?? associated.NativeName ?? "?")}, " +
                        $"iocp=0x{associated.CompletionAssociation!.Value.IocpHandle:X}, key=0x{associated.CompletionAssociation!.Value.Key:X}, " +
                        $"status=0x{result:X8}", c.Process.Id, c.Thread.Id);
                }
                return result;
            }
            finally { completion!.Release(); }
        }
        finally { port!.Release(); }
    }

    [VirtualApi("ntdll.dll", "NtAlpcDisconnectPort", ApiCategory.Object, "ntdll!ZwAlpcDisconnectPort")]
    private static ulong Disconnect(ApiCallContext c)
    {
        if (c.Arg32(1) > 1) return NtStatus.InvalidParameter;
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort port) return NtStatus.ObjectTypeMismatch;
        var result = port.Disconnect(c.Arg32(1));
        if (port.FullPath is { } path && path.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase))
            c.Runtime.Trace.Info($"ALPC disconnect: port={path}, owner={port.Owner.Id}, flags={c.Arg32(1)}, status=0x{result:X8}, " +
                $"server={port.IsServer}, handle=0x{c.Arg(0):X}, native=0x{port.GetNativeHandle():X}, caller={c.Process.DescribeAddress(c.ReturnAddress)}",
                c.Process.Id, c.Thread.Id);
        return result;
    }

    [VirtualApi("ntdll.dll", "NtAlpcQueryInformation", ApiCategory.Object, "ntdll!ZwAlpcQueryInformation")]
    private static ulong QueryInformation(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort port) return NtStatus.ObjectTypeMismatch;
        var infoClass = c.Arg32(1);
        // AlpcConnectedSIDInformation: a PSID describing the connected client.  RPCRT4's server
        // side issues this while validating a bind (RpcBindingInqAuthClient /
        // I_RpcBindingInqLocalClientPID); returning InvalidInfoClass makes it refuse the bind.
        if (infoClass == 3)
        {
            if (c.Arg(2) == 0) return NtStatus.InvalidParameter;
            if (c.Arg(4) != 0) c.Write(c.Arg(4), 8u);
            if (c.Arg32(3) < 8) return NtStatus.InfoLengthMismatch;
            if (!c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
            var address = ConnectedSidAddress(c, port);
            if (address == 0) return NtStatus.NoMemory;
            c.Write(c.Arg(2), address);
            c.Runtime.Trace.Info($"NtAlpcQueryInformation: class=3 (connected SID) owner={port.Owner.Id}, " +
                $"sid=0x{address:X} -> STATUS_SUCCESS", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
        // AlpcServerInformation: the RPC server only needs to know whether a message is already
        // being processed for this connection; report "not connected/busy".
        if (infoClass == 4)
        {
            if (c.Arg(4) != 0) c.Write(c.Arg(4), 16u);
            if (c.Arg32(3) < 16) return NtStatus.InfoLengthMismatch;
            if (!c.Memory.IsWritable(c.Arg(2), 16)) return NtStatus.AccessViolation;
            c.WriteBytes(c.Arg(2), new byte[16]);
            c.Runtime.Trace.Info($"NtAlpcQueryInformation: class=4 (server info) -> not busy", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
        var size = infoClass switch { 0 => 16u, 12 => 8u, _ => 0u };
        if (size == 0)
        {
            c.Runtime.Trace.Warn($"NtAlpcQueryInformation: unsupported class={infoClass}, size={c.Arg32(3)}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.InvalidInfoClass;
        }
        if (c.Arg(4) != 0) c.Write(c.Arg(4), size);
        if (c.Arg32(3) < size) return NtStatus.InfoLengthMismatch;
        if (!c.Memory.IsWritable(c.Arg(2), size)) return NtStatus.AccessViolation;
        if (infoClass == 12)
        {
            c.Write(c.Arg(2), port.Owner.SessionId);
            c.Write(c.Arg(2) + 4, (uint)port.Owner.Id);
            return NtStatus.Success;
        }
        status = c.Handles.AcquireNative(c.Arg(0), true, out var native);
        if (status != NtStatus.Success) return status;
        try { return HostQueryInformation(native!.GetNativeHandle(), 0, (nint)c.Arg(2), size, (nint)c.Arg(4)); }
        finally { native!.Release(); }
    }

    /// <summary>Allocates (once per connection) a guest-addressable copy of the client SID.</summary>
    private static ulong ConnectedSidAddress(ApiCallContext c, NativeAlpcPort port)
    {
        if (port.ConnectedSidAddress != 0) return port.ConnectedSidAddress;
        var sid = new SecurityIdentifier(port.ConnectionToken?.User.Sid ?? port.Owner.Token.User.Sid);
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        var size = (ulong)bytes.Length;
        if (!c.Runtime.Memory.PrepareHostAllocation(size)) return 0;
        ulong address;
        lock (c.Runtime.Memory.Gate)
        {
            var memory = HostLocalAlloc(0x40, (nuint)size);
            if (memory == 0) return 0;
            address = (ulong)memory;
            c.Runtime.Memory.TrackHostAllocation(port.Owner.Id, 0, 0, address, RuntimeMemory.ChargeSize(size),
                HostMemoryKind.Local);
        }
        c.WriteBytes(address, bytes);
        port.ConnectedSidAddress = address;
        return address;
    }

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    private static ResourceSecurity? ReadSecurity(ApiCallContext c, ulong descriptor)
    {
        if (descriptor == 0)
        {
            var owner = c.Thread.EffectiveToken;
            return owner.IsSystem
                ? new ResourceSecurity([new("S-1-5-18", 0x1F0001), new("S-1-5-32-544", 1)])
                : new ResourceSecurity([new(owner.User.Sid, 0x1F0001), new("S-1-5-18", 0x1F0001)]);
        }
        if (c.Read<byte>(descriptor) != 1) throw new ArgumentException("SECURITY_DESCRIPTOR");
        var control = c.Read<ushort>(descriptor + 2);
        if ((control & 4) == 0) return null;
        var acl = (control & 0x8000) != 0 ? c.Read<uint>(descriptor + 16) : c.Read<ulong>(descriptor + 32);
        if (acl == 0) return null;
        if ((control & 0x8000) != 0) acl += descriptor;
        var size = c.Read<ushort>(acl + 2);
        if (size < 8) throw new ArgumentException("ACL");
        var rules = new List<AccessRule>();
        var offset = 8u;
        for (var i = 0; i < c.Read<ushort>(acl + 4); i++)
        {
            if (offset + 8 > size) throw new ArgumentException("ACE");
            var ace = acl + offset;
            var length = c.Read<ushort>(ace + 2);
            var type = c.Read<byte>(ace);
            if (length < 16 || offset + length > size || type > 1) throw new ArgumentException("ACE");
            {
                var mask = c.Read<uint>(ace + 4);
                if ((mask & 0x10000000) != 0) mask = (mask & ~0x10000000u) | 0x1F0001;
                if ((mask & 0xE0000000) != 0) mask = (mask & ~0xE0000000u) | 0x20001;
                rules.Add(new(new SecurityIdentifier(c.ReadBytes(ace + 8, length - 8), 0).Value, mask, type == 0, c.Read<byte>(ace + 1)));
            }
            offset += length;
        }
        return new(rules);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString { public ushort Length, MaximumLength; public nint Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeObjectAttributes { public uint Length; public nint Root, Name; public uint Attributes; public nint Security, Qos; }
    [StructLayout(LayoutKind.Sequential)]
    private struct CompletionAssociation { public ulong Key; public nint Port; }

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcCreatePort", ExactSpelling = true)]
    private static extern uint HostCreatePort(out nint port, nint attributes, nint portAttributes);
    [DllImport("advapi32.dll", EntryPoint = "OpenProcessToken", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostOpenProcessToken(nint process, uint access, out nint token);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetTokenInformation(nint token, uint infoClass, out uint information, uint length, out uint returnLength);
    [DllImport("ntdll.dll", EntryPoint = "RtlGetAppContainerNamedObjectPath", ExactSpelling = true)]
    private static extern uint HostGetAppContainerNamedObjectPath(nint token, nint sid, byte relativePath, out UnicodeString path);
    [DllImport("ntdll.dll", EntryPoint = "RtlFreeUnicodeString", ExactSpelling = true)]
    private static extern void HostFreeUnicodeString(ref UnicodeString path);
    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostCloseHandle(nint handle);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcConnectPort", ExactSpelling = true)]
    private static extern uint HostConnectPort(out nint port, nint name, nint attributes, nint portAttributes, uint flags,
        nint serverSid, nint message, nint length, nint outAttributes, nint inAttributes, nint timeout);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcSetInformation", ExactSpelling = true)]
    private static extern uint HostSetInformation(nint port, uint infoClass, nint information, uint size);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcQueryInformation", ExactSpelling = true)]
    private static extern uint HostQueryInformation(nint port, uint infoClass, nint information, uint size, nint returnLength);
    [DllImport("ntdll.dll", EntryPoint = "NtSetIoCompletion", ExactSpelling = true)]
    private static extern uint HostSetIoCompletion(nint completionPort, ulong key, nint apcContext, uint status, nuint information);

    /// <summary>
    /// Re-posts a completion packet on the port's associated completion port.  The runtime hands
    /// data messages to the client's peer port directly instead of going through the host kernel,
    /// so the thread pool registered with <c>TpAllocAlpcCompletion</c> never sees a completion for
    /// them and would stop calling its receive callback after the first message.
    /// </summary>
    private static int _repostDisabled = -1;

    /// <summary>
    /// Diagnostic switch: a marker file next to the runtime log turns the completion repost off so
    /// its effect on the guest thread pool can be isolated.
    /// </summary>
    private static bool RepostDisabled(NativeAlpcPort port)
    {
        if (_repostDisabled < 0)
        {
            var disabled = false;
            try
            {
                var directory = Path.GetDirectoryName(port.Owner.Runtime.Options.TraceFile);
                if (directory is { Length: > 0 }) disabled = File.Exists(Path.Combine(directory, "disable-alpc-repost.txt"));
            }
            catch { }
            _repostDisabled = disabled ? 1 : 0;
        }
        return _repostDisabled == 1;
    }

    internal static void RepostCompletion(NativeAlpcPort port)
    {
        if (port.CompletionAssociation is not { } association) return;
        if (RepostDisabled(port)) return;
        var status = association.Process.Handles.AcquireNative(association.IocpHandle, true, out var completion);
        if (status != NtStatus.Success)
        {
            port.Owner.Runtime.Trace.Warn($"ALPC completion repost failed: port={port.FullPath ?? port.NativeName ?? "?"}, " +
                $"iocp=0x{association.IocpHandle:X}, status=0x{status:X8}", port.Owner.Id);
            return;
        }
        try
        {
            var posted = HostSetIoCompletion(completion!.GetNativeHandle(), association.Key, 0, 0, 0);
            if (posted != NtStatus.Success)
                port.Owner.Runtime.Trace.Warn($"ALPC completion repost: port={port.FullPath ?? port.NativeName ?? "?"}, " +
                    $"status=0x{posted:X8}", port.Owner.Id);
        }
        finally { completion!.Release(); }
    }
}


