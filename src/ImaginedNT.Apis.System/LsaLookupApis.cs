using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// The local LSA lookup service (sechost!LsaLookup*).  The guest cannot use the native lookup
/// implementation: it talks to the guest LSASS policy port with a client-side policy handle
/// that only exists in the managed account database, so every request would be rejected.
/// These implementations resolve the runtime accounts, well-known SIDs and the per-session
/// virtual accounts (Window Manager\DWM-n, Font Driver Host\UMFD-n) directly.
/// </summary>
public static class LsaLookupApis
{
    private sealed class State
    {
        public ulong NextHandle = 0x70000;
        public Dictionary<ulong, int> Handles { get; } = new();
        public HashSet<(int ProcessId, ulong Address)> Allocations { get; } = new();
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, State> States = new();

    private const int SidTypeUser = 1;
    private const int SidTypeGroup = 2;
    private const int SidTypeDomain = 3;
    private const int SidTypeAlias = 4;
    private const int SidTypeWellKnownGroup = 5;
    private const int SidTypeUnknown = 8;

    private static readonly Dictionary<string, (string Sid, int Use)> WellKnown = new(StringComparer.OrdinalIgnoreCase)
    {
        ["NT AUTHORITY\\SYSTEM"] = ("S-1-5-18", SidTypeUser),
        ["NT AUTHORITY\\LocalSystem"] = ("S-1-5-18", SidTypeUser),
        ["NT AUTHORITY\\LOCAL SERVICE"] = ("S-1-5-19", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\LocalService"] = ("S-1-5-19", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\NETWORK SERVICE"] = ("S-1-5-20", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\NetworkService"] = ("S-1-5-20", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\ANONYMOUS LOGON"] = ("S-1-5-7", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\INTERACTIVE"] = ("S-1-5-4", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\SERVICE"] = ("S-1-5-6", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\NETWORK"] = ("S-1-5-2", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\BATCH"] = ("S-1-5-3", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\SELF"] = ("S-1-5-10", SidTypeWellKnownGroup),
        ["NT AUTHORITY\\Authenticated Users"] = ("S-1-5-11", SidTypeWellKnownGroup),
        ["Everyone"] = ("S-1-1-0", SidTypeWellKnownGroup),
        ["BUILTIN\\Administrators"] = ("S-1-5-32-544", SidTypeAlias),
        ["BUILTIN\\Users"] = ("S-1-5-32-545", SidTypeAlias),
        ["BUILTIN\\Guests"] = ("S-1-5-32-546", SidTypeAlias),
        ["BUILTIN\\Backup Operators"] = ("S-1-5-32-551", SidTypeAlias),
        ["BUILTIN\\Replicator"] = ("S-1-5-32-552", SidTypeAlias),
        ["BUILTIN\\Remote Desktop Users"] = ("S-1-5-32-555", SidTypeAlias),
        ["BUILTIN\\Network Configuration Operators"] = ("S-1-5-32-556", SidTypeAlias),
        ["BUILTIN\\Performance Monitor Users"] = ("S-1-5-32-558", SidTypeAlias),
        ["BUILTIN\\Performance Log Users"] = ("S-1-5-32-559", SidTypeAlias),
        ["BUILTIN\\Distributed COM Users"] = ("S-1-5-32-562", SidTypeAlias),
        ["BUILTIN\\IIS_IUSRS"] = ("S-1-5-32-568", SidTypeAlias),
        ["BUILTIN\\Cryptographic Operators"] = ("S-1-5-32-569", SidTypeAlias),
        ["BUILTIN\\Event Log Readers"] = ("S-1-5-32-573", SidTypeAlias),
        ["BUILTIN\\Certificate Service DCOM Access"] = ("S-1-5-32-574", SidTypeAlias),
        ["BUILTIN\\Remote Management Users"] = ("S-1-5-32-580", SidTypeAlias),
        ["BUILTIN\\System Managed Accounts Group"] = ("S-1-5-32-581", SidTypeAlias),
        ["BUILTIN\\Storage Replica Administrators"] = ("S-1-5-32-582", SidTypeAlias),
        ["Window Manager"] = ("S-1-5-90-0", SidTypeDomain),
        ["Font Driver Host"] = ("S-1-5-90-1", SidTypeDomain),
    };

    [PartiallyImaginedApi("sechost.dll", "LsaLookupOpenLocalPolicy", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupOpenLocalPolicy", ApiCategory.Security)]
    private static ulong OpenLocalPolicy(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(0), 48) || !c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
        {
            var handle = ++state.NextHandle;
            state.Handles.Add(handle, c.Process.Id);
            c.Write(c.Arg(2), handle);
            return NtStatus.Success;
        }
    }

    [PartiallyImaginedApi("sechost.dll", "LsaLookupGetDomainInfo", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupGetDomainInfo", ApiCategory.Security)]
    private static ulong GetDomainInfo(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        var infoClass = c.Arg32(1);
        c.Runtime.Trace.Info($"LsaLookupGetDomainInfo: handle=0x{c.Arg(0):X}, class={infoClass}, out=0x{c.Arg(2):X}",
            c.Process.Id, c.Thread.Id);
        if (infoClass is not (5 or 12)) return NtStatus.InvalidInfoClass;
        if (!ValidateHandle(c, c.Arg(0))) return NtStatus.InvalidHandle;

        var state = States.GetValue(c.Runtime, _ => new State());
        var domain = DomainName(c);
        var domainSid = MachineDomainSid(c.Runtime);
        var nameBytes = Encoding.Unicode.GetBytes(domain);
        var sid = ParseSid(domainSid);
        var dns = infoClass == 12;
        var size = (ulong)((dns ? 72 : 24) + nameBytes.Length + sid.Length);
        if (!c.Runtime.Memory.PrepareHostAllocation(size)) return NtStatus.NoMemory;
        ulong address;
        lock (c.Runtime.Memory.Gate)
        {
            var memory = HostLocalAlloc(0x40, (nuint)size);
            if (memory == 0) return NtStatus.NoMemory;
            address = (ulong)memory;
            c.Runtime.Memory.TrackHostAllocation(c.Process.Id, 0, 0, address, RuntimeMemory.ChargeSize(size), HostMemoryKind.Local);
        }

        var header = dns ? 72UL : 24UL;
        var nameAddress = address + header;
        var sidAddress = nameAddress + (ulong)nameBytes.Length;
        c.Write(address, checked((ushort)nameBytes.Length));
        c.Write(address + 2, checked((ushort)(nameBytes.Length + 2)));
        c.Write(address + 8, nameAddress);
        c.Write(address + (dns ? 64UL : 16UL), sidAddress);
        if (dns)
        {
            // LSA_DNS_DOMAIN_INFO: Name, DnsDomainName, DnsForestName, GUID, Sid.
            c.Write(address + 16, checked((ushort)nameBytes.Length));
            c.Write(address + 18, checked((ushort)(nameBytes.Length + 2)));
            c.Write(address + 24, nameAddress);
        }
        c.WriteBytes(nameAddress, nameBytes);
        c.WriteBytes(sidAddress, sid);
        c.Write(c.Arg(2), address);
        lock (state) state.Allocations.Add((c.Process.Id, address));
        return NtStatus.Success;
    }

    [PartiallyImaginedApi("sechost.dll", "LsaLookupTranslateNames", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupTranslateNames", ApiCategory.Security)]
    private static ulong TranslateNames(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(4), 8) || !c.Memory.IsWritable(c.Arg(5), 8)) return NtStatus.AccessViolation;
        if (c.Arg(3) == 0 || c.Arg32(2) is 0 or > 0x1000) return NtStatus.InvalidParameter;
        if (!ValidateHandle(c, c.Arg(0))) return NtStatus.InvalidHandle;
        var count = (int)c.Arg32(2);
        if (!c.Memory.IsReadable(c.Arg(3), (ulong)count * 16)) return NtStatus.AccessViolation;

        var resolved = new (string? Sid, int Use, string? Name)[count];
        var someNotMapped = false;
        for (var i = 0; i < count; i++)
        {
            var item = c.Arg(3) + (ulong)(i * 16);
            var length = c.Read<ushort>(item);
            var buffer = c.Read<ulong>(item + 8);
            var name = length != 0 && buffer != 0 && c.Memory.IsReadable(buffer, length)
                ? Encoding.Unicode.GetString(c.ReadBytes(buffer, length)) : "";
            var result = ResolveName(c.Runtime, name);
            if (result.Sid is null) someNotMapped = true;
            resolved[i] = (result.Sid, result.Use, result.Sid is null ? null : name);
        }
        c.Runtime.Trace.Info($"LsaLookupTranslateNames: count={count}, results=[" +
            string.Join(", ", resolved.Select(r => $"{(r.Name is null ? "(unmapped)" : r.Name)}=>{r.Sid ?? "null"}")) + "]",
            c.Process.Id, c.Thread.Id);

        var state = States.GetValue(c.Runtime, _ => new State());
        var domains = AllocateDomains(c, state, DomainName(c), MachineDomainSid(c.Runtime));
        var names = AllocateTranslatedNames(c, state, resolved);
        c.Write(c.Arg(4), domains);
        c.Write(c.Arg(5), names);
        return someNotMapped ? 0x107u /* STATUS_SOME_NOT_MAPPED */ : NtStatus.Success;
    }

    [PartiallyImaginedApi("sechost.dll", "LsaLookupTranslateSids", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupTranslateSids", ApiCategory.Security)]
    private static ulong TranslateSids(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(3), 8) || !c.Memory.IsWritable(c.Arg(4), 8)) return NtStatus.AccessViolation;
        if (c.Arg(2) == 0 || c.Arg32(1) is 0 or > 0x1000) return NtStatus.InvalidParameter;
        if (!ValidateHandle(c, c.Arg(0))) return NtStatus.InvalidHandle;
        var count = (int)c.Arg32(1);
        if (!c.Memory.IsReadable(c.Arg(2), (ulong)count * 8)) return NtStatus.AccessViolation;

        var resolved = new (string? Name, int Use)[count];
        var someNotMapped = false;
        for (var i = 0; i < count; i++)
        {
            var pointer = c.Read<ulong>(c.Arg(2) + (ulong)(i * 8));
            var sid = pointer == 0 ? null : TryFormatSid(c, pointer);
            var result = sid is null ? (Name: (string?)null, Use: SidTypeUnknown) : ResolveSid(c.Runtime, sid);
            if (result.Name is null) someNotMapped = true;
            resolved[i] = result;
        }

        var state = States.GetValue(c.Runtime, _ => new State());
        var domains = AllocateDomains(c, state, DomainName(c), MachineDomainSid(c.Runtime));
        var names = AllocateTranslatedNames2(c, state, resolved);
        c.Write(c.Arg(3), domains);
        c.Write(c.Arg(4), names);
        return someNotMapped ? 0x107u : NtStatus.Success;
    }

    // sechost exports LsaLookupFreeMemory and LsaFreeMemory at the same RVA, so both names
    // must bind to one managed implementation.  Each policy table owns its own allocations;
    // this entry point frees whichever table contains the address.
    [PartiallyImaginedApi("sechost.dll", "LsaLookupFreeMemory", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupFreeMemory", ApiCategory.Security)]
    [PartiallyImaginedApi("sechost.dll", "LsaFreeMemory", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsapolicy-l1-1-0.dll", "LsaFreeMemory", ApiCategory.Security)]
    private static ulong FreeMemory(ApiCallContext c)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        var owned = false;
        lock (state) owned = state.Allocations.Remove((c.Process.Id, c.Arg(0)));
        if (!owned) return LsaPolicyApis.FreeMemory(c, c.Arg(0)) ? NtStatus.Success : NtStatus.InvalidParameter;
        lock (c.Runtime.Memory.Gate)
        {
            var result = HostLocalFree((nint)(long)c.Arg(0));
            if (result != 0) return NtStatus.InvalidParameter;
            c.Runtime.Memory.ForgetHostAllocation(0, c.Arg(0));
        }
        return NtStatus.Success;
    }

    [PartiallyImaginedApi("sechost.dll", "LsaLookupClose", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupClose", ApiCategory.Security)]
    private static ulong Close(ApiCallContext c)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
            return state.Handles.TryGetValue(c.Arg(0), out var pid) && pid == c.Process.Id && state.Handles.Remove(c.Arg(0))
                ? NtStatus.Success : NtStatus.InvalidHandle;
    }

    private static bool ValidateHandle(ApiCallContext c, ulong handle)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state) return state.Handles.TryGetValue(handle, out var pid) && pid == c.Process.Id;
    }

    internal static string DomainName(ApiCallContext c)
    {
        if (c.Runtime.Installation is not null && ComputerNameApis.Name(c, 0) is { Length: > 0 } computer)
            return computer;
        return c.Process.TryGetEnvironmentVariable("USERDOMAIN", out var domain) && domain.Length != 0 ? domain : "ImaginedMachine";
    }

    internal static bool IsLocalAccountDomain(ApiCallContext c, string domain) => domain is "" or "." ||
        domain.Equals("ImaginedMachine", StringComparison.OrdinalIgnoreCase) ||
        domain.Equals(DomainName(c), StringComparison.OrdinalIgnoreCase);

    internal static string MachineDomainSid(ImaginedRuntime runtime) => runtime.Security.DomainSid;

    private static (string? Sid, int Use) ResolveName(ImaginedRuntime runtime, string input)
    {
        var name = input.Trim();
        if (name.Length == 0) return (null, SidTypeUnknown);
        if (WellKnown.TryGetValue(name, out var known)) return (known.Sid, known.Use);

        var slash = name.IndexOf('\\');
        if (slash > 0)
        {
            var domain = name[..slash];
            var leaf = name[(slash + 1)..];
            if (WellKnown.TryGetValue(name, out var full)) return (full.Sid, full.Use);
            if (domain.Equals("Window Manager", StringComparison.OrdinalIgnoreCase))
                return (VirtualAccountSid("S-1-5-90-0", leaf), SidTypeUser);
            if (domain.Equals("Font Driver Host", StringComparison.OrdinalIgnoreCase))
                return (VirtualAccountSid("S-1-5-90-1", leaf), SidTypeUser);
            // Services with a per-service SID are known to the SCM as "NT SERVICE\<name>"; the
            // SID is S-1-5-80-<five SHA-1 words of the upper-case service name>.  The SCM
            // translates these names while building its service database and dereferences the
            // returned SID pointer without checking for an unmapped name.
            if (domain.Equals("NT SERVICE", StringComparison.OrdinalIgnoreCase))
                return (ServiceSid(leaf), SidTypeWellKnownGroup);
            if (domain.Equals("NT AUTHORITY", StringComparison.OrdinalIgnoreCase) &&
                WellKnown.TryGetValue("NT AUTHORITY\\" + leaf, out var nt)) return (nt.Sid, nt.Use);
            if (domain.Equals("BUILTIN", StringComparison.OrdinalIgnoreCase) &&
                WellKnown.TryGetValue("BUILTIN\\" + leaf, out var builtin)) return (builtin.Sid, builtin.Use);
            var user = runtime.Security.FindUser(leaf);
            if (user is not null) return (user.Sid, SidTypeUser);
            var group = runtime.Security.Groups.FirstOrDefault(g => g.Name.Equals(leaf, StringComparison.OrdinalIgnoreCase));
            if (group is not null) return (group.Sid, runtime.Security.IsAlias(group.Sid) ? SidTypeAlias : SidTypeGroup);
            return (null, SidTypeUnknown);
        }

        if (WellKnown.TryGetValue("NT AUTHORITY\\" + name, out var wellKnown)) return (wellKnown.Sid, wellKnown.Use);
        if (WellKnown.TryGetValue("BUILTIN\\" + name, out var alias)) return (alias.Sid, alias.Use);
        var localUser = runtime.Security.FindUser(name);
        if (localUser is not null) return (localUser.Sid, SidTypeUser);
        var localGroup = runtime.Security.Groups.FirstOrDefault(g => g.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (localGroup is not null) return (localGroup.Sid, runtime.Security.IsAlias(localGroup.Sid) ? SidTypeAlias : SidTypeGroup);
        return (null, SidTypeUnknown);
    }

    private static string VirtualAccountSid(string domainSid, string leaf)
    {
        // Session virtual accounts are "<Domain>\<Type>-<session>", e.g. Window Manager\DWM-1.
        var dash = leaf.LastIndexOf('-');
        if (dash <= 0 || !uint.TryParse(leaf[(dash + 1)..], out var session)) return domainSid + "-0";
        return $"{domainSid}-{session}";
    }

    private static string ServiceSid(string serviceName)
    {
        var hash = System.Security.Cryptography.SHA1.HashData(
            Encoding.Unicode.GetBytes(serviceName.ToUpperInvariant()));
        var words = new uint[5];
        for (var i = 0; i < 5; i++) words[i] = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(hash.AsSpan(i * 4, 4));
        return "S-1-5-80-" + string.Join('-', words);
    }

    private static (string? Name, int Use) ResolveSid(ImaginedRuntime runtime, string sid)
    {
        foreach (var pair in WellKnown)
            if (pair.Value.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase))
                return (pair.Key, pair.Value.Use);
        if (sid.StartsWith("S-1-5-90-0-", StringComparison.OrdinalIgnoreCase))
            return ("Window Manager\\DWM-" + sid[(sid.LastIndexOf('-') + 1)..], SidTypeUser);
        if (sid.StartsWith("S-1-5-90-1-", StringComparison.OrdinalIgnoreCase))
            return ("Font Driver Host\\UMFD-" + sid[(sid.LastIndexOf('-') + 1)..], SidTypeUser);
        var user = runtime.Security.Users.FirstOrDefault(u => u.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase));
        if (user is not null) return (user.Name, SidTypeUser);
        var group = runtime.Security.Groups.FirstOrDefault(g => g.Sid.Equals(sid, StringComparison.OrdinalIgnoreCase));
        if (group is not null) return (group.Name, runtime.Security.IsAlias(group.Sid) ? SidTypeAlias : SidTypeGroup);
        return (null, SidTypeUnknown);
    }

    internal static string? TryFormatSid(ApiCallContext c, ulong address)
    {
        try
        {
            var revision = c.Memory.Read<byte>(address);
            var count = c.Memory.Read<byte>(address + 1);
            var length = 8 + 4 * count;
            if (revision != 1 || count > 15 || !c.Memory.IsReadable(address, (ulong)length)) return null;
            var bytes = c.ReadBytes(address, length);
            return new SecurityIdentifier(bytes, 0).Value;
        }
        catch { return null; }
    }

    internal static byte[] ParseSid(string value)
    {
        var sid = new SecurityIdentifier(value);
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return bytes;
    }

    /// <summary>Allocate LSA_REFERENCED_DOMAIN_LIST with one machine-domain entry.</summary>
    private static ulong AllocateDomains(ApiCallContext c, State state, string domain, string domainSid)
    {
        var nameBytes = Encoding.Unicode.GetBytes(domain);
        var sidBytes = ParseSid(domainSid);
        var size = 16 + 24 + nameBytes.Length + sidBytes.Length;
        var address = Allocate(c, state, size);
        var trust = address + 16;
        var nameAddress = trust + 24;
        var sidAddress = nameAddress + (ulong)nameBytes.Length;
        c.Write(address, 1u);
        c.Write(address + 8, trust);
        c.Write(trust, (ushort)nameBytes.Length);
        c.Write(trust + 2, (ushort)(nameBytes.Length + 2));
        c.Write(trust + 8, nameAddress);
        c.Write(trust + 16, sidAddress);
        c.WriteBytes(nameAddress, nameBytes);
        c.WriteBytes(sidAddress, sidBytes);
        return address;
    }

    /// <summary>Allocate LSA_TRANSLATED_SID2[count] and the SID bytes they reference.</summary>
    private static ulong AllocateTranslatedNames(ApiCallContext c, State state,
        (string? Sid, int Use, string? Name)[] entries)
    {
        var sids = new byte[entries.Length][];
        var totalSids = 0;
        for (var i = 0; i < entries.Length; i++)
        {
            if (entries[i].Sid is null) continue;
            sids[i] = ParseSid(entries[i].Sid!);
            totalSids += sids[i].Length;
        }
        var size = entries.Length * 24 + totalSids;
        var address = Allocate(c, state, size);
        var sidAddress = address + (ulong)(entries.Length * 24);
        for (var i = 0; i < entries.Length; i++)
        {
            var entry = address + (ulong)(i * 24);
            c.Write(entry, entries[i].Use);
            if (sids[i] is null) continue;
            c.Write(entry + 8, sidAddress);
            c.WriteBytes(sidAddress, sids[i]);
            sidAddress += (ulong)sids[i].Length;
        }
        return address;
    }

    /// <summary>Allocate LSA_TRANSLATED_NAME[count] and their UTF-16 name buffers.</summary>
    private static ulong AllocateTranslatedNames2(ApiCallContext c, State state, (string? Name, int Use)[] entries)
    {
        var names = new byte[entries.Length][];
        var totalNames = 0;
        for (var i = 0; i < entries.Length; i++)
        {
            if (entries[i].Name is null) continue;
            names[i] = Encoding.Unicode.GetBytes(entries[i].Name!);
            totalNames += names[i].Length;
        }
        var size = entries.Length * 32 + totalNames;
        var address = Allocate(c, state, size);
        var nameAddress = address + (ulong)(entries.Length * 32);
        for (var i = 0; i < entries.Length; i++)
        {
            var entry = address + (ulong)(i * 32);
            c.Write(entry, entries[i].Use);
            if (names[i] is null) continue;
            c.Write(entry + 8, (ushort)names[i].Length);
            c.Write(entry + 10, (ushort)(names[i].Length + 2));
            c.Write(entry + 16, nameAddress);
            c.Write(entry + 24, -1);
            c.WriteBytes(nameAddress, names[i]);
            nameAddress += (ulong)names[i].Length;
        }
        return address;
    }

    private static ulong Allocate(ApiCallContext c, State state, int size)
    {
        if (!c.Runtime.Memory.PrepareHostAllocation((ulong)size)) throw new OutOfMemoryException();
        ulong address;
        lock (c.Runtime.Memory.Gate)
        {
            var memory = HostLocalAlloc(0x40, (nuint)size);
            if (memory == 0) throw new OutOfMemoryException();
            address = (ulong)memory;
            c.Runtime.Memory.TrackHostAllocation(c.Process.Id, 0, 0, address, RuntimeMemory.ChargeSize((ulong)size), HostMemoryKind.Local);
        }
        lock (state) state.Allocations.Add((c.Process.Id, address));
        return address;
    }

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    [DllImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    private static extern nint HostLocalFree(nint memory);

    // --- SID/name mapping maintenance ------------------------------------------------
    /// <summary>
    /// Adds/removes the per-session virtual account SID mappings ("Window Manager",
    /// "Font Driver Host").  The real implementation is an RPC into the LSA policy database;
    /// the guest LSASS answers STATUS_NOT_IMPLEMENTED here (it has no policy database), which
    /// makes winlogon's DWM session init fail and terminate the session.  The runtime resolves
    /// these virtual domains itself, so answer the mapping request locally: callers only read
    /// the first DWORD of the returned buffer (operation result) and release it through
    /// LsaLookupFreeMemory, which already understands these allocations.
    /// </summary>
    [VirtualApi("sechost.dll", "LsaLookupManageSidNameMapping", ApiCategory.Security,
        "api-ms-win-security-lsalookup-l1-1-0.dll!LsaLookupManageSidNameMapping")]
    private static ulong ManageSidNameMapping(ApiCallContext c)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        ulong buffer;
        try { buffer = Allocate(c, state, 0x40); }
        catch (OutOfMemoryException) { return NtStatus.NoMemory; }
        c.Write(buffer, 1u); // operation result: handled
        if (c.Arg(2) != 0) c.Write(c.Arg(2), buffer);
        if (c.Runtime.Options.MatchesTraceCommand(c.Process))
            c.Runtime.Trace.Info($"LsaLookupManageSidNameMapping: op={c.Arg32(0)}, mapping=0x{c.Arg(1):X}, out=0x{buffer:X}",
                c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    /// <summary>
    /// Logon for the session virtual accounts ("Window Manager\DWM-n", "Font Driver Host\UMFD-n").
    /// Winlogon/Dwminit log these accounts on to start dwm.exe and fontdrvhost.exe; the real
    /// SspiCli implementation RPCs LSASS and fails because the virtual accounts do not exist in
    /// the guest policy database, which makes winlogon terminate the session.  Create the token
    /// from the virtual SID the runtime already models, with the privileges those hosts need.
    /// </summary>
    [VirtualApi("sspicli.dll", "LogonUserExExW", ApiCategory.Security,
        "advapi32.dll!LogonUserExExW", "advapi32.dll!LogonUserExW")]
    private static ulong LogonVirtualAccount(ApiCallContext c)
    {
        const uint TokenAllAccess = 0x000F01FF;
        var output = c.Arg(6);
        if (output == 0) return 0;
        c.Write(output, 0UL);
        var user = c.Arg(0) == 0 ? "" : c.ReadUnicodeString(c.Arg(0));
        var domain = c.Arg(1) == 0 ? "" : c.ReadUnicodeString(c.Arg(1));
        var slash = user.IndexOf('\\');
        if (slash > 0)
        {
            domain = user[..slash];
            user = user[(slash + 1)..];
        }
        string? sid = null;
        if (domain.Equals("Window Manager", StringComparison.OrdinalIgnoreCase)) sid = VirtualAccountSid("S-1-5-90-0", user);
        else if (domain.Equals("Font Driver Host", StringComparison.OrdinalIgnoreCase)) sid = VirtualAccountSid("S-1-5-90-1", user);
        AccessToken token;
        if (sid is not null)
        {
            if (!c.Thread.EffectiveToken.IsSystem) return 0;
            var principal = new SecurityPrincipal($"{domain}\\{user}", sid);
            token = new AccessToken(principal, c.Runtime.Security.Groups,
                ["SeChangeNotifyPrivilege", "SeTcbPrivilege", "SeAssignPrimaryTokenPrivilege", "SeIncreaseQuotaPrivilege",
                 "SeDebugPrivilege", "SeImpersonatePrivilege", "SeCreateGlobalPrivilege", "SeLockMemoryPrivilege",
                 "SeIncreaseBasePriorityPrivilege", "SeProfileSingleProcessPrivilege", "SeSystemProfilePrivilege"])
            { SessionId = c.Process.SessionId };
            c.Runtime.Trace.Info($"virtual account logon: '{principal.Name}' SID={sid}, session={c.Process.SessionId}",
                c.Process.Id, c.Thread.Id);
        }
        else
        {
            if (!IsLocalAccountDomain(c, domain)) return 0;
            try
            {
                token = c.Runtime.Security.Logon(user, c.Arg(2) == 0 ? "" : c.ReadUnicodeString(c.Arg(2)));
                token.SessionId = c.Process.SessionId;
            }
            catch (UnauthorizedAccessException) { return 0; }
        }
        using var obj = new TokenObject(token, false);
        c.Write(output, c.Handles.Create(obj, TokenAllAccess));
        if (c.Arg(7) != 0) c.Write(c.Arg(7), 0UL);
        if (c.Arg(8) != 0) c.Write(c.Arg(8), 0UL);
        if (c.Arg(9) != 0) c.Write(c.Arg(9), 0u);
        if (c.Arg(10) != 0) c.Memory.WriteBytes(c.Arg(10), new byte[0x30]);
        return 1;
    }

    // --- LookupAccount*Local -------------------------------------------------------
    // sechost implements these by opening an LSA policy handle and issuing an RPC.  The
    // managed LsaLookup* implementation hands out virtual policy handles, which cannot be
    // marshalled into an LSA RPC (the RPC dereferences the handle value as a pointer and
    // crashes).  Resolve the account directly against the runtime account database instead.

    [VirtualApi("sechost.dll", "LookupAccountSidLocalW", ApiCategory.Security,
        "api-ms-win-security-lsalookup-l1-1-0.dll!LookupAccountSidLocalW")]
    private static ulong LookupAccountSidLocalW(ApiCallContext c) => LookupAccountSid(c, ansi: false);

    [VirtualApi("sechost.dll", "LookupAccountSidLocalA", ApiCategory.Security,
        "api-ms-win-security-lsalookup-l1-1-0.dll!LookupAccountSidLocalA")]
    private static ulong LookupAccountSidLocalA(ApiCallContext c) => LookupAccountSid(c, ansi: true);

    private static ulong LookupAccountSid(ApiCallContext c, bool ansi)
    {
        var sid = c.Arg(0) == 0 ? null : TryFormatSid(c, c.Arg(0));
        if (sid is null)
        {
            c.SetLastError(1337); // ERROR_INVALID_SID
            return 0;
        }
        var (name, use) = ResolveSid(c.Runtime, sid);
        if (name is null)
        {
            c.SetLastError(1332); // ERROR_NONE_MAPPED
            return 0;
        }
        var slash = name.IndexOf('\\');
        var leaf = slash >= 0 ? name[(slash + 1)..] : name;
        var domain = slash >= 0 ? name[..slash] : DomainName(c);
        return WriteAccountResult(c, leaf, domain, use, c.Arg(1), c.Arg(2), c.Arg(3), c.Arg(4), c.Arg(5), ansi);
    }

    [VirtualApi("sechost.dll", "LookupAccountNameLocalW", ApiCategory.Security,
        "api-ms-win-security-lsalookup-l1-1-0.dll!LookupAccountNameLocalW")]
    private static ulong LookupAccountNameLocalW(ApiCallContext c) => LookupAccountName(c, ansi: false);

    [VirtualApi("sechost.dll", "LookupAccountNameLocalA", ApiCategory.Security,
        "api-ms-win-security-lsalookup-l1-1-0.dll!LookupAccountNameLocalA")]
    private static ulong LookupAccountNameLocalA(ApiCallContext c) => LookupAccountName(c, ansi: true);

    private static ulong LookupAccountName(ApiCallContext c, bool ansi)
    {
        var name = c.Arg(0) == 0 ? "" : ansi ? c.ReadAnsiString(c.Arg(0)) : c.ReadUnicodeString(c.Arg(0));
        if (string.IsNullOrEmpty(name))
        {
            c.SetLastError(87);
            return 0;
        }
        var (sid, use) = ResolveName(c.Runtime, name);
        if (sid is null)
        {
            c.SetLastError(1332);
            return 0;
        }
        var sidBytes = ParseSid(sid);
        if (c.Arg(2) == 0) return 0;
        var cbSid = c.Arg(1) == 0 ? 0u : c.Read<uint>(c.Arg(2));
        c.Write(c.Arg(2), (uint)sidBytes.Length);
        if (c.Arg(1) == 0 || cbSid < sidBytes.Length)
        {
            c.SetLastError(122);
            return 0;
        }
        c.WriteBytes(c.Arg(1), sidBytes);
        if (c.Arg(5) != 0) c.Write(c.Arg(5), (uint)use);
        var domain = DomainName(c);
        var required = ansi ? Encoding.Default.GetByteCount(domain) + 1 : domain.Length + 1;
        var cchDomain = c.Arg(4) == 0 ? 0u : c.Read<uint>(c.Arg(4));
        if (c.Arg(4) != 0) c.Write(c.Arg(4), (uint)required);
        if (c.Arg(3) == 0 || cchDomain < required) return 1; // name is valid; buffer too small
        if (ansi) c.Memory.WriteBytes(c.Arg(3), Encoding.Default.GetBytes(domain + "\0"));
        else c.Memory.WriteBytes(c.Arg(3), Encoding.Unicode.GetBytes(domain + "\0"));
        return 1;
    }

    private static ulong WriteAccountResult(ApiCallContext c, string name, string domain, int use,
        ulong nameBuffer, ulong nameLengthPointer, ulong domainBuffer, ulong domainLengthPointer,
        ulong usePointer, bool ansi)
    {
        var nameRequired = ansi ? Encoding.Default.GetByteCount(name) + 1 : name.Length + 1;
        var domainRequired = ansi ? Encoding.Default.GetByteCount(domain) + 1 : domain.Length + 1;
        var nameCapacity = nameLengthPointer == 0 ? 0u : c.Read<uint>(nameLengthPointer);
        var domainCapacity = domainLengthPointer == 0 ? 0u : c.Read<uint>(domainLengthPointer);
        if (nameLengthPointer != 0) c.Write(nameLengthPointer, (uint)nameRequired);
        if (domainLengthPointer != 0) c.Write(domainLengthPointer, (uint)domainRequired);
        if (usePointer != 0) c.Write(usePointer, (uint)use);
        var fits = nameBuffer != 0 && domainBuffer != 0 &&
            nameCapacity >= nameRequired && domainCapacity >= domainRequired;
        if (!fits)
        {
            c.SetLastError(122); // ERROR_INSUFFICIENT_BUFFER
            return 0;
        }
        if (ansi)
        {
            c.Memory.WriteBytes(nameBuffer, Encoding.Default.GetBytes(name + "\0"));
            c.Memory.WriteBytes(domainBuffer, Encoding.Default.GetBytes(domain + "\0"));
        }
        else
        {
            c.Memory.WriteBytes(nameBuffer, Encoding.Unicode.GetBytes(name + "\0"));
            c.Memory.WriteBytes(domainBuffer, Encoding.Unicode.GetBytes(domain + "\0"));
        }
        return 1;
    }
}
