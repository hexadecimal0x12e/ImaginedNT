namespace ImaginedNT.Core.Objects;

/// <summary>
/// Kernel session object opened through <c>NtOpenSession(\KernelObjects\SessionN)</c>.
/// The Local Session Manager opens its session this way and then reports IO state changes with
/// <c>NtNotifyChangeSession</c>; the virtual machine exposes the object so those calls can be
/// serviced without the real kernel.
/// </summary>
public sealed class SessionObject : NtObject
{
    public SessionObject(uint sessionId)
    {
        SessionId = sessionId;
        Name = $"Session{sessionId}";
        FullPath = $@"\KernelObjects\Session{sessionId}";
        OwnerSid = "S-1-5-18";
        GroupSid = OwnerSid;
        IntegrityLevel = 0x4000;
    }

    public uint SessionId { get; }
    public uint IoState { get; set; }
    public uint IoState2 { get; set; }
    public ulong IoStateSequence { get; set; }
    public override ObjectType ObjectType => ObjectType.Unknown;
    public override string TypeName => "Session";
    public override string Info => $"session={SessionId}, state={IoState}";
}
