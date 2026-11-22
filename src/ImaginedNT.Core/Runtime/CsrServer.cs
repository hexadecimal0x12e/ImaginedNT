using System.Collections.Concurrent;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

internal sealed class CsrServer : IDisposable
{
    private sealed class Session : IDisposable
    {
        internal readonly VirtualMemoryManager Memory;
        internal readonly ulong SharedInfo;
        internal int? LogonProcessId;
        internal bool LoggedOn;
        internal readonly Dictionary<int, ulong> BaseControlRoutines = new();

        internal Session(ImaginedProcess process)
        {
            Memory = new(process.Trace, 0, process.Runtime.Memory);
            var status = Memory.TryAllocate(0, 0x200000, MemoryProtection.ReadWrite,
                AllocationType.Reserve | AllocationType.Commit, out SharedInfo, out _, $"CSR USER shared section session {process.SessionId}");
            if (status != NtStatus.Success)
            {
                Memory.Dispose();
                throw new NtMemoryException(status, "Cannot allocate CSR USER shared section.");
            }
            // LTSC AMD64 SHAREDINFO: psi, aheList, HeEntrySize, pDispInfo, ulSharedDelta.
            Memory.Write(SharedInfo, SharedInfo + 0x1000);
            Memory.Write(SharedInfo + 8, SharedInfo + 0x10000);
            Memory.Write(SharedInfo + 16, 24u);
            Memory.Write(SharedInfo + 24, SharedInfo + 0x190000);
        }

        public void Dispose() => Memory.Dispose();
    }

    private readonly object _gate = new();
    private readonly Dictionary<uint, Session> _servers = new();
    private readonly ConcurrentDictionary<(uint Session, uint Api), byte> _unsupported = new();
    internal void Initialize(ImaginedProcess process)
    {
        lock (_gate)
        {
            if (_servers.ContainsKey(process.SessionId)) return;
            _servers.Add(process.SessionId, new(process));
            process.Trace.Info($"CSR USER shared section initialized: session={process.SessionId}", process.Id);
        }
    }

    internal bool IsReady(uint sessionId) { lock (_gate) return _servers.ContainsKey(sessionId); }

    internal uint ConnectBase(ApiCallContext c, ulong buffer, uint length)
    {
        if (buffer == 0 || length != 8) return NtStatus.InvalidParameter;
        if (!c.Memory.IsReadable(buffer, 8)) return NtStatus.AccessViolation;
        lock (_gate)
        {
            if (!_servers.TryGetValue(c.Process.SessionId, out var session)) return 0xC0000037;
            session.BaseControlRoutines[c.Process.Id] = c.Read<ulong>(buffer);
            c.Runtime.Trace.Info($"CSR Base connected: session={c.Process.SessionId}, controlRoutine=0x{session.BaseControlRoutines[c.Process.Id]:X16}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    internal uint ConnectUser(ApiCallContext c, ulong buffer, uint length)
    {
        if (buffer == 0 || length != 0x240) return NtStatus.InvalidParameter;
        if (!c.Memory.IsWritable(buffer, length)) return NtStatus.AccessViolation;
        lock (_gate)
        {
            if (!_servers.TryGetValue(c.Process.SessionId, out var session)) return 0xC0000037;
            c.WriteBytes(buffer, new byte[0x240]);
            c.WriteBytes(buffer + 8, session.Memory.ReadBytes(session.SharedInfo, 0x238));
            c.Runtime.Trace.Info($"CSR USER connected: session={c.Process.SessionId}, sharedInfo=0x{session.SharedInfo:X16}", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    internal uint RegisterLogonProcess(ImaginedProcess process, bool register)
    {
        var processes = process.Runtime.Processes;
        lock (_gate)
        {
            if (!_servers.TryGetValue(process.SessionId, out var session)) return 0xC0000037;
            if (register && session.LogonProcessId is int id && id != process.Id &&
                processes.Any(p => p.Id == id && !p.IsTerminating)) return NtStatus.AccessDenied;
            if (register) session.LogonProcessId = process.Id;
            else if (session.LogonProcessId == process.Id) session.LogonProcessId = null;
            process.Trace.Info($"CSR logon process {(register ? "registered" : "unregistered")}: session={process.SessionId}", process.Id);
            return NtStatus.Success;
        }
    }

    internal uint Call(ApiCallContext c)
    {
        lock (_gate)
        {
            if (!_servers.TryGetValue(c.Process.SessionId, out var session)) return 0xC0000037;
            if (c.Arg32(2) == 0x0001000C)
            {
                // BasepSetProcessShutdownParameters (basesrv slot 12).  Components such as
                // fontdrvhost notify CSR after SetProcessShutdownParameters; the request has no
                // payload that CSR must persist for the virtual subsystem.
                c.Runtime.Trace.Info($"CSR process shutdown parameters accepted: session={c.Process.SessionId}, caller=0x{c.ReturnAddress:X16}, length=0x{c.Arg32(3):X}",
                    c.Process.Id, c.Thread.Id);
                return NtStatus.Success;
            }
            if (c.Arg32(2) != 0x30402) return NtStatus.NotSupported;
            if (c.Arg32(3) != 4 || c.Arg(1) != 0) return NtStatus.InvalidParameter;
            if (!c.Thread.EffectiveToken.IsSystem) return NtStatus.AccessDenied;
            session.LoggedOn = c.Read<uint>(c.Arg(0) + 64) != 0;
            c.Runtime.Trace.Info($"CSR USER logon state: session={c.Process.SessionId}, loggedOn={session.LoggedOn}", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    internal bool ReportUnsupported(uint sessionId, uint api) => _unsupported.TryAdd((sessionId, api), 0);
    internal void RemoveSession(uint sessionId)
    {
        lock (_gate)
            if (_servers.Remove(sessionId, out var session)) session.Dispose();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            foreach (var session in _servers.Values) session.Dispose();
            _servers.Clear();
        }
    }
}
