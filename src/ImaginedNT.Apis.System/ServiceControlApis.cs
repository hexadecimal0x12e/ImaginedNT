using System.Runtime.CompilerServices;
using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Client side of the Service Control Manager.  The real SCM (services.exe) only knows the
/// services it started itself, and the simulator launches service hosts directly, so every
/// service would read as STOPPED to guests querying the SCM.  Netlogon refuses to start when
/// its LanmanWorkstation dependency reads STOPPED ("!FATAL!::Netlogon failed to start"), and
/// Winlogon waits minutes for RPCSS for the same reason.  These entry points keep the service
/// state in the runtime instead; <c>StartServiceCtrlDispatcher</c> notes each service as its
/// host starts, so the answers match what the boot actually launched.
/// </summary>
public static class ServiceControlApis
{
    private sealed class ScmHandle : NtObject
    {
        public override ObjectType ObjectType => ObjectType.Unknown;
        public override string TypeName => "ServiceControlManager";
    }

    private sealed class ServiceHandle(string name, uint access) : NtObject
    {
        public string ServiceName { get; } = name;
        public uint Access { get; } = access;
        public override ObjectType ObjectType => ObjectType.Unknown;
        public override string TypeName => "Service";
        public override string Info => ServiceName;
    }

    private sealed class State
    {
        public Dictionary<string, uint> Services { get; } = new(StringComparer.OrdinalIgnoreCase);
        public Dictionary<string, int> ProcessIds { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, State> States = new();

    private const uint ServiceStopped = 1;
    private const uint ServiceRunning = 4;
    private const uint ServiceTypeWin32ShareProcess = 0x20;

    /// <summary>
    /// Services every workstation has running.  The simulator hosts neither, and nothing asks
    /// them for more than their state, but dependencies such as Netlogon require them running.
    /// </summary>
    private static readonly string[] AlwaysRunning = ["LanmanWorkstation", "LanmanServer"];

    /// <summary>Records that a service host was launched (called by the service dispatcher).</summary>
    public static void NoteServiceRunning(ImaginedRuntime runtime, string? name, int processId = 0)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        var state = States.GetValue(runtime, _ => new State());
        lock (state)
        {
            state.Services[name] = ServiceRunning;
            if (processId != 0) state.ProcessIds[name] = processId;
        }
    }

    public static void NoteServiceStopped(ImaginedRuntime runtime, string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        var state = States.GetValue(runtime, _ => new State());
        lock (state) state.Services[name] = ServiceStopped;
    }

    private static uint QueryState(ImaginedRuntime runtime, string name)
    {
        var state = States.GetValue(runtime, _ => new State());
        lock (state)
            if (state.Services.TryGetValue(name, out var known)) return known;
        foreach (var service in AlwaysRunning)
            if (service.Equals(name, StringComparison.OrdinalIgnoreCase)) return ServiceRunning;
        return ServiceStopped;
    }

    private static bool TryGetService(ApiCallContext c, ulong handle, out ServiceHandle service)
    {
        service = null!;
        return handle != 0 && c.TryGetObject(handle, out var obj) && obj is ServiceHandle found &&
            (service = found) is not null;
    }

    private static string ReadName(ApiCallContext c, ulong address, bool ansi) =>
        address == 0 ? "" : ansi ? c.ReadAnsiString(address) : c.ReadUnicodeString(address);

    private static void WriteStatus(ApiCallContext c, ulong address, string service, bool processInfo)
    {
        var state = QueryState(c.Runtime, service);
        if (!c.Memory.IsWritable(address, processInfo ? 36u : 28u)) return;
        c.Write(address, ServiceTypeWin32ShareProcess);
        c.Write(address + 4, state);
        c.Write(address + 8, 0u);   // controls accepted
        c.Write(address + 12, 0u);  // win32 exit code
        c.Write(address + 16, 0u);  // service specific exit code
        c.Write(address + 20, 0u);  // checkpoint
        c.Write(address + 24, 0u);  // wait hint
        if (processInfo) c.Write(address + 28, 0u);
    }

    [VirtualApi("advapi32.dll", "OpenSCManagerW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "OpenSCManagerW", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "OpenSCManagerA", ApiCategory.System)]
    [VirtualApi("sechost.dll", "OpenSCManagerA", ApiCategory.System)]
    private static ulong OpenSCManager(ApiCallContext c)
    {
        var handle = c.Handles.Create(new ScmHandle());
        c.Runtime.Trace.Info($"OpenSCManager: database='{ReadName(c, c.Arg(1), c.Name.EndsWith('A'))}', access=0x{c.Arg32(2):X8}, handle=0x{handle:X}",
            c.Process.Id, c.Thread.Id);
        return handle;
    }

    [VirtualApi("advapi32.dll", "OpenServiceW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "OpenServiceW", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "OpenServiceA", ApiCategory.System)]
    [VirtualApi("sechost.dll", "OpenServiceA", ApiCategory.System)]
    private static ulong OpenService(ApiCallContext c)
    {
        var name = ReadName(c, c.Arg(1), c.Name.EndsWith('A'));
        if (name.Length == 0) return BoolResult(c, false, 87);
        var handle = c.Handles.Create(new ServiceHandle(name, c.Arg32(2)));
        var state = QueryState(c.Runtime, name);
        c.Runtime.Trace.Info($"OpenService: name='{name}', access=0x{c.Arg32(2):X8}, state={state}, handle=0x{handle:X}",
            c.Process.Id, c.Thread.Id);
        return handle;
    }

    [VirtualApi("advapi32.dll", "CloseServiceHandle", ApiCategory.System)]
    [VirtualApi("sechost.dll", "CloseServiceHandle", ApiCategory.System)]
    private static ulong CloseServiceHandle(ApiCallContext c)
    {
        var status = c.Handles.Close(c.Arg(0));
        return BoolResult(c, status == NtStatus.Success, status == NtStatus.Success ? 0 : 6);
    }

    [VirtualApi("advapi32.dll", "QueryServiceConfigW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "QueryServiceConfigW", ApiCategory.System)]
    private static ulong QueryServiceConfig(ApiCallContext c)
    {
        if (!TryGetService(c, c.Arg(0), out var service)) return BoolResult(c, false, Win32Error.InvalidHandle);
        if ((service.Access & (1 | NtAccess.GenericRead | NtAccess.GenericAll | NtAccess.MaximumAllowed)) == 0)
            return BoolResult(c, false, Win32Error.AccessDenied);
        if (service.ServiceName.Contains('\\') || service.ServiceName.Contains('/'))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        if (!c.Memory.IsWritable(c.Arg(3), 4)) return BoolResult(c, false, Win32Error.InvalidParameter);
        var key = ImaginedRegistry.GetSnapshot(c.Runtime, c.Process.FileSystem.Root,
            @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\" + service.ServiceName);
        if (key is null) return BoolResult(c, false, 1060); // ERROR_SERVICE_DOES_NOT_EXIST
        var values = key.Values.ToDictionary(value => value.Name, StringComparer.OrdinalIgnoreCase);
        uint Number(string name) => values.GetValueOrDefault(name) is { Type: 4, Data.Length: 4 } value
            ? BitConverter.ToUInt32(value.Data) : 0;
        string Text(string name) => values.GetValueOrDefault(name) is { Type: 1 or 2 or 7 } value
            ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0') : "";

        var dependencies = string.Join('\0', Text("DependOnService").Split('\0', StringSplitOptions.RemoveEmptyEntries)
            .Concat(Text("DependOnGroup").Split('\0', StringSplitOptions.RemoveEmptyEntries).Select(group => "+" + group)));
        (uint Offset, byte[] Data)[] strings =
        [
            (16, Encoding.Unicode.GetBytes(Text("ImagePath") + '\0')),
            (24, Encoding.Unicode.GetBytes(Text("Group") + '\0')),
            (40, Encoding.Unicode.GetBytes(dependencies + "\0\0")),
            (48, Encoding.Unicode.GetBytes(Text("ObjectName") + '\0')),
            (56, Encoding.Unicode.GetBytes((Text("DisplayName") is { Length: > 0 } display ? display : service.ServiceName) + '\0'))
        ];
        const uint headerSize = 64;
        var size = headerSize + (uint)strings.Sum(field => field.Data.Length);
        c.Write(c.Arg(3), size);
        var address = c.Arg(1);
        if (c.Arg32(2) < size) return BoolResult(c, false, Win32Error.InsufficientBuffer);
        if (!c.Memory.IsWritable(address, size)) return BoolResult(c, false, Win32Error.InvalidParameter);
        c.WriteBytes(address, new byte[headerSize]);
        c.Write(address, Number("Type"));
        c.Write(address + 4, Number("Start"));
        c.Write(address + 8, Number("ErrorControl"));
        c.Write(address + 32, Number("Tag"));
        var text = address + headerSize;
        foreach (var field in strings)
        {
            c.Write(address + field.Offset, text);
            c.WriteBytes(text, field.Data);
            text += (uint)field.Data.Length;
        }
        return BoolResult(c, true, 0);
    }

    [VirtualApi("advapi32.dll", "EnumServicesStatusExW", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "EnumServicesStatusExA", ApiCategory.System)]
    [VirtualApi("sechost.dll", "EnumServicesStatusExW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "EnumServicesStatusExA", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "EnumServicesStatusW", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "EnumServicesStatusA", ApiCategory.System)]
    [VirtualApi("sechost.dll", "EnumServicesStatusW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "EnumServicesStatusA", ApiCategory.System)]
    private static ulong EnumServicesStatus(ApiCallContext c)
    {
        if (!c.TryGetObject(c.Arg(0), out var obj) || obj is not ScmHandle)
            return BoolResult(c, false, Win32Error.InvalidHandle);
        var extended = c.Name.Contains("Ex", StringComparison.Ordinal);
        var i = extended ? 1 : 0;
        if (extended && c.Arg32(1) != 0 || c.Arg32(2 + i) is < 1 or > 3 ||
            !c.Memory.IsWritable(c.Arg(5 + i), 4) || !c.Memory.IsWritable(c.Arg(6 + i), 4) ||
            c.Arg(7 + i) != 0 && !c.Memory.IsWritable(c.Arg(7 + i), 4))
            return BoolResult(c, false, Win32Error.InvalidParameter);

        const string path = @"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services";
        var state = States.GetValue(c.Runtime, _ => new State());
        string[] names;
        lock (state) names = state.Services.Keys.ToArray();
        names = names.Concat(ImaginedRegistry.GetSnapshot(c.Runtime, c.Process.FileSystem.Root, path)?.SubKeys ?? [])
            .Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToArray();
        var encoding = c.Name.EndsWith('A') ? CodePagesEncodingProvider.Instance.GetEncoding(0) ?? Encoding.UTF8 : Encoding.Unicode;
        var group = extended && c.Arg(9) != 0 ? ReadName(c, c.Arg(9), c.Name.EndsWith('A')) : null;
        var entries = new List<(byte[] NameBytes, byte[] DisplayBytes, uint Type, uint Status, uint Pid)>();
        foreach (var name in names)
        {
            var key = ImaginedRegistry.GetSnapshot(c.Runtime, c.Process.FileSystem.Root, path + "\\" + name);
            var typeValue = key?.Values.FirstOrDefault(v => v.Name.Equals("Type", StringComparison.OrdinalIgnoreCase));
            var type = typeValue is { Type: 4, Data.Length: 4 } ? BitConverter.ToUInt32(typeValue.Data) : ServiceTypeWin32ShareProcess;
            var status = QueryState(c.Runtime, name);
            if ((type & c.Arg32(1 + i)) == 0) continue;
            if ((c.Arg32(2 + i) & (status == ServiceStopped ? 2u : 1u)) == 0) continue;
            string Text(string value) => key?.Values.FirstOrDefault(v => v.Name.Equals(value, StringComparison.OrdinalIgnoreCase))
                is { Type: 1 or 2 } v ? Encoding.Unicode.GetString(v.Data).TrimEnd('\0') : "";
            if (group is not null && !Text("Group").Equals(group, StringComparison.OrdinalIgnoreCase)) continue;
            uint pid;
            lock (state) pid = status == ServiceStopped ? 0 : (uint)state.ProcessIds.GetValueOrDefault(name);
            entries.Add((encoding.GetBytes(name + '\0'),
                encoding.GetBytes((Text("DisplayName") is { Length: > 0 } display ? display : name) + '\0'), type, status, pid));
        }

        var start = c.Arg(7 + i) == 0 ? 0 : (int)Math.Min(c.Read<uint>(c.Arg(7 + i)), (uint)entries.Count);
        var headerSize = extended ? 56u : 48u;
        uint size = 0;
        var count = 0;
        foreach (var entry in entries.Skip(start))
        {
            var length = headerSize + (uint)(entry.NameBytes.Length + entry.DisplayBytes.Length);
            if (length > c.Arg32(4 + i) - size) break;
            size += length;
            count++;
        }
        var buffer = c.Arg(3 + i);
        if (size != 0 && !c.Memory.IsWritable(buffer, size)) return BoolResult(c, false, Win32Error.InvalidParameter);
        var text = buffer + (ulong)count * headerSize;
        for (var n = 0; n < count; n++)
        {
            var entry = entries[start + n];
            var address = buffer + (ulong)n * headerSize;
            c.WriteBytes(address, new byte[headerSize]);
            c.Write(address, text);
            c.WriteBytes(text, entry.NameBytes);
            text += (uint)entry.NameBytes.Length;
            c.Write(address + 8, text);
            c.WriteBytes(text, entry.DisplayBytes);
            text += (uint)entry.DisplayBytes.Length;
            c.Write(address + 16, entry.Type);
            c.Write(address + 20, entry.Status);
            if (extended) c.Write(address + 44, entry.Pid);
        }
        var remaining = checked((uint)entries.Skip(start + count).Sum(e => (long)headerSize + e.NameBytes.Length + e.DisplayBytes.Length));
        c.Write(c.Arg(5 + i), remaining);
        c.Write(c.Arg(6 + i), (uint)count);
        if (c.Arg(7 + i) != 0) c.Write(c.Arg(7 + i), remaining == 0 ? 0u : (uint)(start + count));
        return BoolResult(c, remaining == 0, remaining == 0 ? 0 : 234);
    }

    [VirtualApi("advapi32.dll", "QueryServiceStatus", ApiCategory.System)]
    [VirtualApi("sechost.dll", "QueryServiceStatus", ApiCategory.System)]
    private static ulong QueryServiceStatus(ApiCallContext c)
    {
        if (!TryGetService(c, c.Arg(0), out var service)) return BoolResult(c, false, 6);
        if (!c.Memory.IsWritable(c.Arg(1), 28)) return BoolResult(c, false, 87);
        WriteStatus(c, c.Arg(1), service.ServiceName, processInfo: false);
        var state = QueryState(c.Runtime, service.ServiceName);
        c.Runtime.Trace.Info($"QueryServiceStatus: name='{service.ServiceName}', state={state}", c.Process.Id, c.Thread.Id);
        return BoolResult(c, true, 0);
    }

    [VirtualApi("advapi32.dll", "QueryServiceStatusEx", ApiCategory.System)]
    [VirtualApi("sechost.dll", "QueryServiceStatusEx", ApiCategory.System)]
    private static ulong QueryServiceStatusEx(ApiCallContext c)
    {
        if (!TryGetService(c, c.Arg(0), out var service)) return BoolResult(c, false, 6);
        var length = c.Arg32(3);
        if (length < 36 || !c.Memory.IsWritable(c.Arg(2), 36))
        {
            if (c.Arg(4) != 0 && c.Memory.IsWritable(c.Arg(4), 4)) c.Write(c.Arg(4), 36u);
            return BoolResult(c, false, 122); // ERROR_INSUFFICIENT_BUFFER
        }
        WriteStatus(c, c.Arg(2), service.ServiceName, processInfo: true);
        if (c.Arg(4) != 0 && c.Memory.IsWritable(c.Arg(4), 4)) c.Write(c.Arg(4), 36u);
        return BoolResult(c, true, 0);
    }

    [VirtualApi("advapi32.dll", "StartServiceW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "StartServiceW", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "StartServiceA", ApiCategory.System)]
    [VirtualApi("sechost.dll", "StartServiceA", ApiCategory.System)]
    private static ulong StartService(ApiCallContext c)
    {
        if (!TryGetService(c, c.Arg(0), out var service)) return BoolResult(c, false, 6);
        if (QueryState(c.Runtime, service.ServiceName) == ServiceRunning) return BoolResult(c, false, 1056); // ERROR_SERVICE_ALREADY_RUNNING
        NoteServiceRunning(c.Runtime, service.ServiceName);
        c.Runtime.Trace.Info($"StartService: name='{service.ServiceName}' marked running (virtual SCM)", c.Process.Id, c.Thread.Id);
        return BoolResult(c, true, 0);
    }

    [VirtualApi("advapi32.dll", "ControlService", ApiCategory.System)]
    [VirtualApi("sechost.dll", "ControlService", ApiCategory.System)]
    private static ulong ControlService(ApiCallContext c)
    {
        if (!TryGetService(c, c.Arg(0), out var service)) return BoolResult(c, false, 6);
        if (c.Arg32(1) == 1) // SERVICE_CONTROL_STOP
        {
            NoteServiceStopped(c.Runtime, service.ServiceName);
            c.Runtime.Trace.Info($"ControlService: name='{service.ServiceName}' marked stopped (virtual SCM)", c.Process.Id, c.Thread.Id);
        }
        if (c.Arg(2) != 0) WriteStatus(c, c.Arg(2), service.ServiceName, processInfo: false);
        return BoolResult(c, true, 0);
    }
}
