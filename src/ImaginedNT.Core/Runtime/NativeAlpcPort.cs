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
    internal NativeAlpcPort? Parent { get; private set; }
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
        return HostDisconnect(GetNativeHandle(), flags);
    }

    internal void SetParent(NativeAlpcPort parent)
    {
        parent.AddRef();
        Parent = parent;
    }

    protected override void OnDispose()
    {
        lock (Owner.Runtime.StateGate) Owner.Runtime.AlpcPorts.Remove(this);
        Disconnect();
        _handle.Dispose();
        Parent?.Release();
    }

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcDisconnectPort", ExactSpelling = true)]
    private static extern uint HostDisconnect(nint handle, uint flags);
}
