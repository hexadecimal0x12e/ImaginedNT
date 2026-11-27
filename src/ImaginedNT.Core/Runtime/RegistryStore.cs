using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;

namespace ImaginedNT.Core.Runtime;

internal sealed class RegistryStore
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, ConcurrentDictionary<string, Lazy<RegistryStore>>> Stores = new();
    internal static RegistryStore Get(ImaginedRuntime runtime, string root) =>
        Stores.GetValue(runtime, _ => new(StringComparer.OrdinalIgnoreCase))
            .GetOrAdd(Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)),
                path => new Lazy<RegistryStore>(() => new(path, runtime.Options))).Value;

    private RegistryKeyData? EnvironmentKey(EnvironmentVariableTarget target, string? userSid) => target switch
    {
        EnvironmentVariableTarget.User => Find(Root(0x80000001, userSid), "Environment"),
        EnvironmentVariableTarget.Machine => Find(Root(0x80000002), @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
        _ => throw new ArgumentOutOfRangeException(nameof(target))
    };

    internal Dictionary<string, (string Value, bool Expand)> ReadEnvironment(EnvironmentVariableTarget target, string? userSid = null)
    {
        lock (Gate)
        {
            var values = new Dictionary<string, (string, bool)>(StringComparer.OrdinalIgnoreCase);
            if (EnvironmentKey(target, userSid) is not { } key) return values;
            foreach (var (name, value) in key.Values)
                if (name.Length > 0 && !name.Contains('=') && value.Type is 1 or 2 && (value.Data.Length & 1) == 0)
                    values[name] = (Encoding.Unicode.GetString(value.Data).Split('\0')[0], value.Type == 2);
            return values;
        }
    }

    internal void SetEnvironment(string name, string? value, EnvironmentVariableTarget target, string? userSid = null)
    {
        lock (Gate)
        {
            var key = EnvironmentKey(target, userSid);
            if (value is null)
            {
                if (key is not null && key.Values.ContainsKey(name)) DeleteValue(key, name);
                return;
            }
            key ??= target == EnvironmentVariableTarget.User
                ? Create(Root(0x80000001, userSid), "Environment", "", out _)
                : Create(Root(0x80000002), @"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "", out _);
            SetValue(key, name, value.Contains('%') ? 2u : 1u, Encoding.Unicode.GetBytes(value + '\0'));
        }
    }

    private readonly string _directory;
    private readonly string? _installation;
    private readonly Dictionary<uint, RegistryKeyData> _roots = new();
    private readonly Dictionary<string, RegistryHiveFile> _hives = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<RegistryKeyData, (RegistryKeyData Parent, string Name)> _mounts = new();

    internal RegistryStore(string root, RuntimeOptions? options = null)
    {
        _installation = options?.WindowsInstallationRoot;
        _directory = _installation is null ? Path.Combine(root, "registry") :
            options?.RegistryOverlayRoot ?? throw new ArgumentException("Registry overlay directory is required.");
        _roots.Add(0x80000000, OpenHive("USRCLASS.DAT"));
        _roots.Add(0x80000001, OpenHive("NTUSER.DAT"));
        _roots.Add(0x80000002, OpenHive("HKLM.hive"));
        _roots.Add(0x80000003, OpenHive("HKU.hive"));
        _roots.Add(0x80000005, OpenHive("CURRENT_CONFIG.hive"));
        foreach (var name in new[] { "SYSTEM", "SOFTWARE", "SAM", "SECURITY" })
            Root(0x80000002).SubKeys[name] = OpenHive(name, _installation is null ? null :
                Path.Combine(_installation, "Windows", "System32", "config", name));
        Root(0x80000003).SubKeys[".DEFAULT"] = OpenHive("DEFAULT", _installation is null ? null :
            Path.Combine(_installation, "Windows", "System32", "config", "DEFAULT"));
        if (_installation is not null)
        {
            if (Find(Root(0x80000002), @"SOFTWARE\Classes") is { } classes) _roots[0x80000000] = classes;
            _roots[0x80000001] = Root(0x80000003).SubKeys[".DEFAULT"];
            var config = Find(Root(0x80000002), @"SYSTEM\CurrentControlSet\Control\IDConfigDB");
            if (config is not null && config.Values.TryGetValue("CurrentConfig", out var current) &&
                current.Type == 4 && current.Data.Length == 4 && Find(Root(0x80000002),
                    $@"SYSTEM\CurrentControlSet\Hardware Profiles\{BitConverter.ToUInt32(current.Data):D4}") is { } hardware)
                _roots[0x80000005] = hardware;
        }
        EnsureTerminalServerDefaults();
        var users = Path.Combine(_directory, "Users");
        if (HostFileSystem.DirectoryExists(users))
            foreach (var item in HostFileSystem.EnumerateInfos(users))
                if (item.IsDirectory && HostFileSystem.FileExists(Path.Combine(item.FullName, "NTUSER.DAT")))
                    Root(0x80000003).SubKeys[item.Name] = OpenHive(Path.Combine("Users", item.Name, "NTUSER.DAT"));
    }

    /// <summary>
    /// The supplied SYSTEM hive is a stripped image; termsrv!CService::Advertise treats a
    /// missing "TSAdvertise" DWORD under Terminal Server as fatal and exits before it can
    /// publish session state.  Supply the value the retail image normally carries.
    /// </summary>
    private void EnsureTerminalServerDefaults()
    {
        var terminalServer = Find(Root(0x80000002), @"SYSTEM\CurrentControlSet\Control\Terminal Server");
        if (terminalServer is null) return;
        if (!terminalServer.Values.ContainsKey("TSAdvertise"))
            SetValue(terminalServer, "TSAdvertise", 4, BitConverter.GetBytes(0u));
    }


    private RegistryKeyData OpenHive(string name, string? source = null)
    {
        
        var path = Path.Combine(_directory, name);
        RegistryHiveFile hive;
        try { hive = RegistryHiveFile.Open(path); }
        catch (FileNotFoundException) { hive = source is null ? new(path, Path.GetFileName(name)) : RegistryHiveFile.Open(source, path); }
        catch (DirectoryNotFoundException) { hive = source is null ? new(path, Path.GetFileName(name)) : RegistryHiveFile.Open(source, path); }
        hive.IsSystemHive = name.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase);
        hive.IsSamHive = name.Equals("SAM", StringComparison.OrdinalIgnoreCase);
        _hives.Add(path, hive);
        return hive.Root;
    }

    internal static IReadOnlyDictionary<uint, string> RootNames { get; } = new Dictionary<uint, string>
    {
        [0x80000000] = "HKEY_CLASSES_ROOT",
        [0x80000001] = "HKEY_CURRENT_USER",
        [0x80000002] = "HKEY_LOCAL_MACHINE",
        [0x80000003] = "HKEY_USERS",
        [0x80000005] = "HKEY_CURRENT_CONFIG"
    };

    internal object Gate { get; } = new();
    internal event Action<RegistryKeyData, uint>? Changed;
    internal RegistryKeyData Root(uint handle) => _roots[handle];

    internal string? ReadProfilePath(string userSid)
    {
        lock (Gate)
        {
            var profile = Find(Root(0x80000002), @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + userSid);
            return profile is not null && profile.Values.TryGetValue("ProfileImagePath", out var value) && value.Type is 1 or 2
                ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0') : null;
        }
    }

    internal RegistryKeyData Root(uint handle, string? userSid)
    {
        if (handle != 0x80000001 || userSid is null) return Root(handle);
        lock (Gate)
        {
            var users = Root(0x80000003);
            if (_installation is not null && userSid == "S-1-5-18")
                return users.SubKeys[".DEFAULT"];
            if (!users.SubKeys.TryGetValue(userSid, out var key))
            {
                if (userSid is "." or ".." || userSid.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0)
                    throw new InvalidDataException("Invalid user SID");
                string? source = null;
                if (_installation is not null && ReadProfilePath(userSid) is { } profilePath)
                {
                    var path = profilePath
                        .Replace("%SystemDrive%", "C:", StringComparison.OrdinalIgnoreCase)
                        .Replace("%SystemRoot%", @"C:\Windows", StringComparison.OrdinalIgnoreCase);
                    if (!path.StartsWith(@"C:\", StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Unsupported user profile path: " + path);
                    source = Path.GetFullPath(Path.Combine(_installation, path[3..], "NTUSER.DAT"));
                    var relative = Path.GetRelativePath(_installation, source);
                    if (relative == ".." || relative.StartsWith("..\\") || Path.IsPathRooted(relative))
                        throw new InvalidDataException("User profile is outside the Windows installation.");
                }
                users.SubKeys.Add(userSid, key = OpenHive(Path.Combine("Users", userSid, "NTUSER.DAT"), source));
            }
            return key;
        }
    }

    internal uint LoadHive(RegistryKeyData parent, string name, string filePath, bool profile = false)
    {
        var fileName = Path.GetFileName(filePath);
        var useOverlay = profile && _installation is not null &&
            (fileName.Equals("NTUSER.DAT", StringComparison.OrdinalIgnoreCase) ||
             fileName.Equals("UsrClass.dat", StringComparison.OrdinalIgnoreCase)) &&
            name.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) &&
            name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0;
        var storage = useOverlay ? Path.Combine(_directory, "Users", name, fileName) : filePath;
        if (parent.SubKeys.TryGetValue(name, out var existing))
        {
            if (!useOverlay || !existing.Hive.FilePath.Equals(storage, StringComparison.OrdinalIgnoreCase)) return 183;
            _mounts.TryAdd(existing, (parent, name));
            return 0;
        }
        if (_hives.ContainsKey(storage)) return 32;
        RegistryHiveFile hive;
        try { hive = RegistryHiveFile.Open(storage); }
        catch (IOException ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            if (useOverlay)
                hive = RegistryHiveFile.Open(filePath, storage);
            else
            {
                if (ex is DirectoryNotFoundException) throw;
                hive = new(storage, name);
                hive.Save(overwrite: false);
            }
        }
        parent.SubKeys.Add(name, hive.Root);
        _mounts.Add(hive.Root, (parent, name));
        _hives.Add(storage, hive);
        return 0;
    }

    internal uint UnloadHive(RegistryKeyData key)
    {
        if (!_mounts.TryGetValue(key, out var mount)) return 87;
        if (key.Hive.OpenKeys != 0) return 170; // ERROR_BUSY
        if (key.LoadedSubKeys.Any(c => ContainsMount(c, key.Hive))) return 170;
        mount.Parent.SubKeys.Remove(mount.Name);
        _mounts.Remove(key);
        _hives.Remove(key.Hive.FilePath);
        MarkDeleted(key);
        return 0;
    }

    internal uint LoadAppHive(string filePath, bool writable, bool processPrivate, out RegistryKeyData? key)
    {
        key = null;
        if (_hives.TryGetValue(filePath, out var hive))
        {
            if (!hive.Application || hive.ProcessPrivate || processPrivate) return 32;
            if (writable) hive.ReadOnly = false;
        }
        else
        {
            try { hive = RegistryHiveFile.Open(filePath); }
            catch (FileNotFoundException)
            {
                hive = new(filePath, "ROOT");
                hive.Save(overwrite: false);
            }
            hive.Application = true;
            hive.ProcessPrivate = processPrivate;
            hive.ReadOnly = !writable;
            _hives.Add(filePath, hive);
        }
        key = hive.Root;
        return 0;
    }

    internal void AcquireKey(RegistryKeyData key)
    {
        lock (Gate) key.Hive.OpenKeys++;
    }

    internal void ReleaseKey(RegistryKeyData key)
    {
        lock (Gate)
        {
            if (--key.Hive.OpenKeys == 0 && key.Hive.Application)
                _hives.Remove(key.Hive.FilePath);
        }
    }

    internal static RegistryKeyData? Find(RegistryKeyData key, string path)
    {
        foreach (var name in path.Split('\\', StringSplitOptions.RemoveEmptyEntries))
        {
            if (name.Equals("CurrentControlSet", StringComparison.OrdinalIgnoreCase) &&
                key == key.Hive.Root && key.Hive.IsSystemHive &&
                key.SubKeys.TryGetValue("Select", out var select) && select.Values.TryGetValue("Current", out var current) &&
                current.Type == 4 && current.Data.Length == 4)
            {
                if (!key.SubKeys.TryGetValue($"ControlSet{BitConverter.ToUInt32(current.Data):D3}", out var controlSet)) return null;
                key = controlSet;
                continue;
            }
            if (!key.SubKeys.TryGetValue(name, out var child)) return null;
            key = child;
        }
        return key;
    }

    internal RegistryKeyData Create(RegistryKeyData key, string path, string className, out bool created,
        bool volatileKey = false, Func<RegistryKeyData, bool>? canCreate = null)
    {
        var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < parts.Length; i++)
        {
            if (Find(key, parts[i]) is { } child)
            {
                key = child;
                continue;
            }

            if (canCreate is not null && !canCreate(key))
                throw new UnauthorizedAccessException("The parent key does not grant KEY_CREATE_SUB_KEY");
            if (key.Volatile && !volatileKey)
                throw new NtFileException(NtStatus.ChildMustBeVolatile, "A volatile key requires volatile children");
            var first = new RegistryKeyData(key.Hive) { SecurityDescriptor = key.SecurityDescriptor, Volatile = volatileKey };
            var last = first;
            for (var j = i + 1; j < parts.Length; j++)
            {
                child = new(key.Hive) { SecurityDescriptor = key.SecurityDescriptor, Volatile = volatileKey };
                last.SubKeys.Add(parts[j], child);
                last = child;
            }
            last.ClassName = className;
            var name = parts[i];
            Change(key, () => key.SubKeys.Add(name, first), () => key.SubKeys.Remove(name), 1, persist: !volatileKey);
            created = true;
            return last;
        }
        created = false;
        return key;
    }

    internal void SetValue(RegistryKeyData key, string name, uint type, byte[] data)
    {
        key.Values.TryGetValue(name, out var old);
        Change(key, () => key.Values[name] = new() { Type = type, Data = data }, () =>
        {
            if (old is null) key.Values.Remove(name);
            else key.Values[name] = old;
        });
    }

    internal void SetDacl(RegistryKeyData key, byte[] descriptor, ResourceSecurity? dacl)
    {
        var previous = key.SecurityDescriptor;
        var previousDacl = key.UpdatedDacl;
        Change(key, () =>
        {
            key.SecurityDescriptor = descriptor;
            key.UpdatedDacl = dacl;
        }, () =>
        {
            key.SecurityDescriptor = previous;
            key.UpdatedDacl = previousDacl;
        }, 8);
    }

    internal void DeleteValue(RegistryKeyData key, string name)
    {
        var old = key.Values[name];
        Change(key, () => key.Values.Remove(name), () => key.Values[name] = old);
    }

    internal void DeleteKey(RegistryKeyData parent, string name)
    {
        var old = parent.SubKeys[name];
        if (ContainsMount(old, parent.Hive)) throw new UnauthorizedAccessException("Unload the mounted hive before deleting its key");
        Change(parent, () => parent.SubKeys.Remove(name), () => parent.SubKeys[name] = old, 1, persist: !old.Volatile);
        MarkDeleted(old);
    }

    internal void Clear(RegistryKeyData key)
    {
        var children = key.SubKeys;
        if (children.Values.Any(c => ContainsMount(c, key.Hive)))
            throw new UnauthorizedAccessException("Unload mounted hives before clearing their parent");
        var values = key.Values;
        Change(key, () =>
        {
            key.SubKeys = new(StringComparer.OrdinalIgnoreCase);
            key.Values = new(StringComparer.OrdinalIgnoreCase);
        }, () =>
        {
            key.SubKeys = children;
            key.Values = values;
        });
        foreach (var child in children.Values) MarkDeleted(child);
    }

    private static void MarkDeleted(RegistryKeyData key)
    {
        key.Deleted = true;
        foreach (var child in key.LoadedSubKeys) MarkDeleted(child);
    }

    private static bool ContainsMount(RegistryKeyData key, RegistryHiveFile hive) =>
        key.Hive != hive || key.LoadedSubKeys.Any(c => ContainsMount(c, hive));

    private void Change(RegistryKeyData key, Action apply, Action undo, uint filter = 4, bool persist = true)
    {
        if (key.Hive.ReadOnly) throw new UnauthorizedAccessException("The hive was loaded read-only");
        var time = key.LastWriteTime;
        apply();
        key.LastWriteTime = DateTime.UtcNow.ToFileTimeUtc();
        try { if (persist && !key.Volatile) key.Hive.Save(key); }
        catch
        {
            undo();
            key.LastWriteTime = time;
            throw;
        }
        Changed?.Invoke(key, filter);
    }

    internal void Flush(RegistryKeyData key)
    {
        if (!key.Hive.ReadOnly) key.Hive.Save();
    }
}

internal sealed class RegistryKeyData(RegistryHiveFile hive)
{
    internal RegistryHiveFile Hive { get; } = hive;
    internal byte[]? SecurityDescriptor { get; set; }
    internal ResourceSecurity? UpdatedDacl { get; set; }
    internal bool Volatile { get; init; }
    internal ushort Flags { get; set; }
    public string ClassName { get; set; } = "";
    public long LastWriteTime { get; set; } = DateTime.UtcNow.ToFileTimeUtc();
    internal int SecurityCellOffset { get; set; } = -1;
    internal byte[]? OriginalSecurityDescriptor { get; set; }
    internal int CellOffset { get; set; } = -1;
    internal string Name { get; set; } = "";
    internal int ParentOffset { get; set; } = -1;
    internal Func<Dictionary<string, RegistryKeyData>>? LoadSubKeys { get; set; }
    internal Func<Dictionary<string, RegistryValueData>>? LoadValues { get; set; }
    private Dictionary<string, RegistryKeyData>? _subKeys;
    private Dictionary<string, RegistryValueData>? _values;
    internal IEnumerable<RegistryKeyData> LoadedSubKeys => _subKeys?.Values ?? Enumerable.Empty<RegistryKeyData>();
    public Dictionary<string, RegistryKeyData> SubKeys
    {
        get => _subKeys ??= LoadSubKeys?.Invoke() ?? new(StringComparer.OrdinalIgnoreCase);
        set => _subKeys = value;
    }
    public Dictionary<string, RegistryValueData> Values
    {
        get => _values ??= LoadValues?.Invoke() ?? new(StringComparer.OrdinalIgnoreCase);
        set => _values = value;
    }
    public bool Deleted { get; set; }
}

internal sealed class RegistryValueData
{
    public RegistryValueData() { }
    public uint Type { get; set; }
    internal Func<byte[]>? LoadData { get; init; }
    private byte[]? _data;
    public byte[] Data
    {
        get => _data ??= LoadData?.Invoke() ?? [];
        set => _data = value;
    }
}
