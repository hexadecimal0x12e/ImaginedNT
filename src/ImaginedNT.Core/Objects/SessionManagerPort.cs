namespace ImaginedNT.Core.Objects;

/// <summary>
/// Virtual session-manager (SM) port.  Real Windows hosts this as smss.exe's
/// <c>\SmApiPort</c>; guest subsystems (LSM, csrsrv) connect to it with
/// <c>RtlConnectToSm</c> and exchange the synchronous 0x148-byte SM API messages with
/// <c>RtlSendMsgToSm</c>.  ImaginedNT services that port from managed code so the
/// session lifecycle can advance without executing the smss.exe image.
/// </summary>
public sealed class SessionManagerPort : NtObject
{
    public SessionManagerPort(string name)
    {
        Name = name;
        FullPath = name;
        OwnerSid = "S-1-5-18";
        GroupSid = OwnerSid;
        IntegrityLevel = 0x4000;
    }

    public override ObjectType ObjectType => ObjectType.Unknown;
    public override string TypeName => "Session Manager Port";
    public override string Info => "smss virtual endpoint";
}
