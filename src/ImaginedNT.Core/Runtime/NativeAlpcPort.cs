using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using Microsoft.Win32.SafeHandles;

namespace ImaginedNT.Core.Runtime;

internal sealed class NativeAlpcPort : NtObject
{
    private readonly SafeFileHandle _handle;
    private int _disconnected;
    internal ImaginedProcess Owner { get; }
    internal string? NativeName { get; }
    internal uint ImpersonationLevel { get; init; } = 2;
    internal bool DynamicTracking { get; init; } = true;
    internal Security.AccessToken? ConnectionToken { get; init; }
    /// <summary>Guest-addressable buffer holding the connected client's SID bytes
    /// (returned by NtAlpcQueryInformation(AlpcConnectedSIDInformation)).</summary>
    internal ulong ConnectedSidAddress;
    internal NativeAlpcPort? Parent { get; private set; }

    /// <summary>
    /// The other end of an accepted LPC connection (client port on the accepted port and vice
    /// versa).  LPC data messages are exchanged through <see cref="PendingMessages"/> so that the
    /// server sees them on its accepted communication port, which is what the guest side expects.
    /// </summary>
    internal NativeAlpcPort? Peer;

    /// <summary>
    /// True when this port was created with <c>NtAlpcCreatePort</c> (a server/listener), false for
    /// a port produced by <c>NtAlpcConnectPort</c>.  Both carry the target's <see cref="NtObject.FullPath"/>,
    /// so name lookups must filter on this to find the real listener.
    /// </summary>
    internal bool IsServer { get; init; }

    /// <summary>
    /// Completion port associated through <c>NtAlpcSetInformation</c> (AlpcCompletionPortInformation).
    /// Messages the runtime queues itself have to re-post a completion packet so the thread pool
    /// waiting on the association picks them up.
    /// </summary>
    internal (ImaginedProcess Process, ulong IocpHandle, ulong Key)? CompletionAssociation;

    /// <summary>
    /// Guest value the server passed as <c>PortContext</c> to <c>NtAlpcAcceptConnectPort</c>.
    /// The kernel reports it back in the ALPC context attribute of every received message.
    /// </summary>
    internal ulong PortContext;

    /// <summary>Diagnostic: pipe context of the connection whose message was delivered last.</summary>
    internal ulong LastDeliveredPipe;

    /// <summary>Client identity recorded in the connection request (virtual process/thread ids).</summary>
    internal (ulong Process, ulong Thread) ConnectionClientId;
    internal Queue<byte[]> PendingMessages { get; } = new();
    internal bool IsDisconnected => Volatile.Read(ref _disconnected) != 0;
    public override ObjectType ObjectType => ObjectType.Unknown;
    public override string TypeName => "ALPC Port";
    public override string Info => $"owner={Owner.Id}";
    public override nint GetNativeHandle() => _handle.DangerousGetHandle();

    internal NativeAlpcPort(ImaginedProcess owner, nint handle, string? name, string? nativeName)
    {
        Owner = owner;
        FullPath = name;
        Name = name?.Split('\\').Last();
        NativeName = nativeName;
        OwnerSid = owner.Token.User.Sid;
        GroupSid = OwnerSid;
        IntegrityLevel = owner.Token.IsSystem ? 0x4000u : 0x2000u;
        _handle = new SafeFileHandle(handle, true);
    }

    internal uint Disconnect(uint flags = 0)
    {
        if (Interlocked.Exchange(ref _disconnected, 1) != 0) return NtStatus.Success;
        if (IsWinstation) Owner.Runtime.Trace.Info($"ALPC winstation port disconnect: port={FullPath ?? Parent?.FullPath ?? "?"}, " +
            $"owner={Owner.Id}, native=0x{GetNativeHandle():X}, server={IsServer}, peer={(Peer is null ? "none" : $"0x{Peer.GetNativeHandle():X}")}, " +
            $"refs={ReferenceCount}, site={ManagedSite()}", Owner.Id);
        return HostDisconnect(GetNativeHandle(), flags);
    }

    /// <summary>True for the LSM winstation listener and the connections accepted on it.</summary>
    internal bool IsWinstation =>
        (FullPath?.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase) ?? false) ||
        (Parent?.FullPath?.Contains("SmSsWinStation", StringComparison.OrdinalIgnoreCase) ?? false);

    private string ManagedSite()
    {
        var frames = Environment.StackTrace.Split('\n');
        var picked = new List<string>(4);
        foreach (var frame in frames)
        {
            if (!frame.Contains("ImaginedNT", StringComparison.Ordinal)) continue;
            var text = frame.Trim();
            picked.Add(text);
            if (picked.Count == 5) break;
        }
        return string.Join(" < ", picked);
    }

    internal void SetParent(NativeAlpcPort parent)
    {
        parent.AddRef();
        Parent = parent;
    }

    protected override void OnDispose()
    {
        lock (Owner.Runtime.StateGate) Owner.Runtime.AlpcPorts.Remove(this);
        if (IsWinstation)
            Owner.Runtime.Trace.Info($"ALPC winstation port disposed: port={FullPath ?? Parent?.FullPath ?? "?"}, owner={Owner.Id}, " +
                $"native=0x{GetNativeHandle():X}, server={IsServer}, disconnected={IsDisconnected}, site={ManagedSite()}", Owner.Id);
        Disconnect();
        _handle.Dispose();
        Parent?.Release();
    }

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcDisconnectPort", ExactSpelling = true)]
    private static extern uint HostDisconnect(nint handle, uint flags);
}
