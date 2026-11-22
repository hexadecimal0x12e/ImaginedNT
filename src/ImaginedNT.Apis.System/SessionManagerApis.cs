using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Managed Session Manager (smss) endpoint.
///
/// Windows subsystems reach the session manager through ntdll's RtlConnectToSm /
/// RtlSendMsgToSm pair, which connect to <c>\SmApiPort</c> and exchange synchronous
/// 0x148-byte SM API messages.  The real smss.exe is not executed by the virtual machine,
/// so the runtime services that port itself: it hands out virtual port handles and answers
/// the messages the guest subsystems need for the session lifecycle (starting a session's
/// CSRSS, reporting session completion, ...).
/// </summary>
public static class SessionManagerApis
{
    private const int MessageSize = 0x148;
    private const string PortName = @"\SmApiPort";

    // SM API numbers carried at message offset 0x28 (see smss!SmpApiDispatch).
    private const uint ApiSessionComplete = 1;
    private const uint ApiExecPgm = 3;
    private const uint ApiLoadDeferredSubsystem = 4;
    private const uint ApiStartCsr = 5;
    private const uint ApiStopCsr = 6;
    private const uint ApiStartServerSilo = 7;
    private const uint ApiAdoptJob = 8;

    [VirtualApi("ntdll.dll", "RtlConnectToSm", ApiCategory.Process)]
    private static ulong ConnectToSm(ApiCallContext c)
    {
        // The virtual session manager is enabled by default; set IMAGINEDNT_LSM_SM_ENDPOINT=0 to
        // emulate the historical native failure (LSM then aborts before the winstation handshake).
        if (Environment.GetEnvironmentVariable("IMAGINEDNT_LSM_SM_ENDPOINT") == "0")
            return NtStatus.ObjectNameInvalid;
        var name = ReadSubsystemName(c, c.Arg(0));
        var port = new SessionManagerPort(PortName);
        var handle = c.Handles.Create(port, 0x1F0001);
        if (c.Arg(3) == 0)
        {
            c.Handles.Close(handle);
            return NtStatus.InvalidParameter;
        }
        c.Write(c.Arg(3), handle);
        c.Runtime.Trace.Info($"RtlConnectToSm: subsystem='{name}', handle=0x{handle:X}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "RtlSendMsgToSm", ApiCategory.Process)]
    private static ulong SendMsgToSm(ApiCallContext c)
    {
        if (!c.TryGetObject(c.Arg(0), out var obj) || obj is not SessionManagerPort)
            return NtStatus.InvalidHandle;
        var address = c.Arg(1);
        if (address == 0 || !c.Memory.IsReadable(address, 0x30) || !c.Memory.IsWritable(address, MessageSize))
            return NtStatus.AccessViolation;
        var message = c.ReadBytes(address, MessageSize);
        var type = BitConverter.ToUInt16(message, 4);
        var api = BitConverter.ToUInt32(message, 0x28);
        var sessionId = BitConverter.ToUInt32(message, 0x30);
        c.Runtime.Trace.Info($"SM API message: pid={c.Process.Id}, type={type}, api={ApiName(api)}, session={sessionId}, bytes={Convert.ToHexString(message.AsSpan(0, 0x50))}",
            c.Process.Id, c.Thread.Id);
        if (api is ApiStartCsr or ApiStopCsr) ScanStack(c, $"SM {ApiName(api)} session={sessionId}");
        var status = NtStatus.Success;
        switch (api)
        {
            case ApiStartCsr:
                status = StartCsr(c, message, sessionId);
                break;
            case ApiSessionComplete:
                c.Runtime.Trace.Info($"SM session complete: session={sessionId}, message={Convert.ToHexString(message.AsSpan(0x30, 0x20))}",
                    c.Process.Id, c.Thread.Id);
                break;
            case ApiExecPgm:
            case ApiStopCsr:
            case ApiStartServerSilo:
            case ApiAdoptJob:
            case ApiLoadDeferredSubsystem:
                c.Runtime.Trace.Info($"SM {ApiName(api)} acknowledged: session={sessionId}", c.Process.Id, c.Thread.Id);
                break;
            default:
                c.Runtime.Trace.Warn($"SM unsupported API 0x{api:X}: pid={c.Process.Id}, type={type}, session={sessionId}, message={Convert.ToHexString(message)}",
                    c.Process.Id, c.Thread.Id);
                status = NtStatus.NotImplemented;
                break;
        }
        if (NtStatus.IsSuccess(status)) c.WriteBytes(address, message);
        return status;
    }

    private static uint StartCsr(ApiCallContext c, byte[] message, uint sessionId)
    {
        var commandLength = Math.Min((int)BitConverter.ToUInt16(message, 0x34), 0x100);
        var command = commandLength >= 2 && 0x38 + commandLength <= message.Length
            ? Encoding.Unicode.GetString(message, 0x38, commandLength & ~1).TrimEnd('\0')
            : string.Empty;
        var csrss = c.Runtime.Processes.FirstOrDefault(p => p.ExitCode is null && p.SessionId == sessionId &&
            Path.GetFileName(p.ImagePath).Equals("csrss.exe", StringComparison.OrdinalIgnoreCase));
        if (csrss is null)
        {
            c.Runtime.Trace.Warn($"SM StartCsr: no CSRSS process for session {sessionId}, command='{command}'",
                c.Process.Id, c.Thread.Id);
            return NtStatus.ObjectNameNotFound;
        }
        var threadId = csrss.Threads.FirstOrDefault()?.Id ?? csrss.Id;
        c.Runtime.Trace.Info($"SM StartCsr: session={sessionId}, pid={csrss.Id}, tid={threadId}, command='{command}'",
            c.Process.Id, c.Thread.Id);
        // Reply layout consumed by lsm!SmStartCsr: +0x30 session id, +0x138/+0x140 the
        // started CSRSS process identifiers (LSM opens both and validates the session).
        BitConverter.TryWriteBytes(message.AsSpan(0x30, 4), sessionId);
        BitConverter.TryWriteBytes(message.AsSpan(0x138, 8), (ulong)csrss.Id);
        BitConverter.TryWriteBytes(message.AsSpan(0x140, 8), (ulong)csrss.Id);
        c.Runtime.NoteSessionCsrStarted(sessionId);
        return NtStatus.Success;
    }

    private static string ApiName(uint api) => api switch
    {
        ApiSessionComplete => "SmpSessionComplete",
        ApiExecPgm => "SmpExecPgm",
        ApiLoadDeferredSubsystem => "SmpLoadDeferredSubsystem",
        ApiStartCsr => "SmpStartCsr",
        ApiStopCsr => "SmpStopCsr",
        ApiStartServerSilo => "SmpStartServerSilo",
        ApiAdoptJob => "SmpAdoptJob",
        _ => $"0x{api:X}"
    };

    [VirtualApi("ntdll.dll", "NtOpenSession", ApiCategory.Object, "ntdll!ZwOpenSession")]
    private static ulong OpenSession(ApiCallContext c)
    {
        if (Environment.GetEnvironmentVariable("IMAGINEDNT_VIRTUAL_SESSIONS") == "0") return NtStatus.NotImplemented;
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var attributes = c.ReadObjectAttributes(c.Arg(2));
        var path = attributes.FullPath;
        if (path is null || !path.StartsWith(@"\KernelObjects\Session", StringComparison.OrdinalIgnoreCase))
            return NtStatus.ObjectNameInvalid;
        if (!uint.TryParse(path.AsSpan(@"\KernelObjects\Session".Length), out var sessionId))
            return NtStatus.ObjectNameInvalid;
        if (c.Runtime.GetSession(sessionId) is null) return NtStatus.ObjectNameNotFound;
        var session = new SessionObject(sessionId);
        var handle = c.Handles.Create(session, c.Arg32(1) & 0x1F0001u);
        c.Write(c.Arg(0), handle);
        c.Runtime.Trace.Info($"NtOpenSession: path={path}, handle=0x{handle:X}, caller={c.Process.DescribeAddress(c.ReturnAddress)}, args={c.Arg(1):X},{c.Arg(2):X}, tid={c.Thread.Id}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtNotifyChangeSession", ApiCategory.Object, "ntdll!ZwNotifyChangeSession")]
    private static ulong NotifyChangeSession(ApiCallContext c)
    {
        if (Environment.GetEnvironmentVariable("IMAGINEDNT_VIRTUAL_SESSIONS") == "0") return NtStatus.NotImplemented;
        var status = c.Handles.TryGet(c.Arg(0), 0, out var obj);
        if (status != NtStatus.Success || obj is not SessionObject session) return NtStatus.InvalidHandle;
        var action = c.Arg32(3);
        var state = c.Arg32(4);
        var state2 = c.Arg32(5);
        var previous = session.IoState;
        session.IoStateSequence = c.Arg(1);
        session.IoState = state;
        session.IoState2 = state2;
        c.Runtime.Trace.Info($"NtNotifyChangeSession: session={session.SessionId}, action={action}, state={state}, state2={state2} (prev={previous}), " +
            $"sequence={c.Arg(1)}, size={c.Arg32(7)}, payload=0x{c.Arg(6):X}, caller={c.Process.DescribeAddress(c.ReturnAddress)}, tid={c.Thread.Id}",
            c.Process.Id, c.Thread.Id);
        if (previous != 0 || c.Arg(1) != 1) DumpStack(c, $"NtNotifyChangeSession session={session.SessionId}");
        return NtStatus.Success;
    }

    private static void DumpStack(ApiCallContext c, string label, int count = 20)
    {
        if (c.ReturnAddressSlot == 0) return;
        var frames = new StringBuilder();
        for (var i = 0; i < count; i++)
        {
            ulong value;
            try { value = c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)i * 8); }
            catch { break; }
            frames.Append(' ').Append(c.Process.DescribeAddress(value));
        }
        c.Runtime.Trace.Info($"{label} stack:{frames}", c.Process.Id, c.Thread.Id);
    }

    /// <summary>Scans the guest stack for return addresses that fall inside a loaded module.</summary>
    private static void ScanStack(ApiCallContext c, string label, int words = 160)
    {
        if (c.ReturnAddressSlot == 0) return;
        var frames = new StringBuilder();
        for (var i = 0; i < words; i++)
        {
            ulong value;
            try { value = c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)i * 8); }
            catch { break; }
            if (value < 0x10000 || value > 0x7FFF_FFFF_FFFF) continue;
            var module = c.Process.FindModule(value);
            if (module is null) continue;
            frames.Append(' ').Append($"{Path.GetFileName(module.Image.FileName)}+0x{value - module.BaseAddress:X}");
            if (frames.Length > 900) break;
        }
        c.Runtime.Trace.Info($"{label} stack-scan:{frames}", c.Process.Id, c.Thread.Id);
    }

    private static string ReadSubsystemName(ApiCallContext c, ulong address)
    {
        if (address == 0 || !c.Memory.IsReadable(address, 16)) return string.Empty;
        try
        {
            var length = c.Read<ushort>(address);
            var buffer = c.Read<ulong>(address + 8);
            if (length is 0 or > 0xF0 || buffer == 0 || !c.Memory.IsReadable(buffer, length)) return string.Empty;
            return Encoding.Unicode.GetString(c.ReadBytes(buffer, length & ~1));
        }
        catch
        {
            return string.Empty;
        }
    }
}
