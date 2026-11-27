using System.Security.Cryptography;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Core.Security;

/// <summary>运行时独立的用户库；令牌保存登录时的组和权限快照。</summary>
public sealed class SecurityAccounts
{
    private sealed class Account(SecurityPrincipal principal)
    {
        public SecurityPrincipal Principal { get; } = principal;
        public byte[] Salt { get; } = RandomNumberGenerator.GetBytes(16);
        public byte[] Password { get; set; } = [];
        public HashSet<string> Groups { get; } = new(StringComparer.OrdinalIgnoreCase);
        public HashSet<string> Privileges { get; } = new(StringComparer.OrdinalIgnoreCase) { "SeChangeNotifyPrivilege" };
        public HashSet<string> DisabledPrivileges { get; } = new(StringComparer.OrdinalIgnoreCase);
        public bool Enabled { get; set; } = true;
    }

    private readonly object _gate;
    private readonly SamDatabase? _sam;
    private readonly Dictionary<string, HashSet<string>> _samPrivileges = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Account> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, SecurityPrincipal> _groups = new(StringComparer.OrdinalIgnoreCase);
    private readonly TraceLog _trace;
    private string _domain = $"S-1-5-21-{RandomNumberGenerator.GetInt32(1, int.MaxValue)}-{RandomNumberGenerator.GetInt32(1, int.MaxValue)}-{RandomNumberGenerator.GetInt32(1, int.MaxValue)}";
    private uint _rid = 1000;

    public SecurityAccounts(TraceLog trace) : this(trace, null) { }

    internal SecurityAccounts(TraceLog trace, SamDatabase? sam)
    {
        _trace = trace;
        _sam = sam;
        _gate = sam?.Gate ?? new object();
        _groups.Add("Everyone", new("Everyone", "S-1-1-0"));
        _groups.Add("Authenticated Users", new("Authenticated Users", "S-1-5-11"));
        _groups.Add("Users", new("Users", "S-1-5-32-545"));
        _groups.Add("Administrators", new("Administrators", "S-1-5-32-544"));
        var system = new Account(new("SYSTEM", "S-1-5-18"));
        system.Groups.Add("Administrators");
        system.Privileges.UnionWith(["SeAuditPrivilege", "SeCreateGlobalPrivilege", "SeCreatePagefilePrivilege",
            "SeCreatePermanentPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege", "SeIncreaseBasePriorityPrivilege",
            "SeLockMemoryPrivilege", "SeProfileSingleProcessPrivilege", "SeTcbPrivilege"]);
        system.DisabledPrivileges.UnionWith(["SeAssignPrimaryTokenPrivilege", "SeBackupPrivilege", "SeCreateTokenPrivilege",
            "SeIncreaseQuotaPrivilege", "SeLoadDriverPrivilege", "SeManageVolumePrivilege", "SeRestorePrivilege",
            "SeSecurityPrivilege", "SeShutdownPrivilege", "SeSystemEnvironmentPrivilege", "SeSystemtimePrivilege",
            "SeTakeOwnershipPrivilege", "SeUndockPrivilege"]);
        system.Privileges.UnionWith(system.DisabledPrivileges);
        _users.Add("SYSTEM", system);
    }

    public IReadOnlyList<SecurityPrincipal> Users
    {
        get
        {
            lock (_gate) return _users.Values.Select(u => u.Principal)
                .Concat(_sam?.Users.Select(u => u.Principal) ?? []).ToArray();
        }
    }
    public IReadOnlyList<SecurityPrincipal> Groups
    {
        get
        {
            lock (_gate) return (_sam is null ? _groups.Values.AsEnumerable() :
                _groups.Values.Where(p => p.Sid is "S-1-1-0" or "S-1-5-11").Concat(_sam.Principals)).ToArray();
        }
    }
    internal string DomainSid { get { lock (_gate) return _sam?.DomainSid ?? _domain; } }
    internal bool IsAlias(string sid)
    {
        lock (_gate) return _sam?.IsAlias(sid) ?? sid.StartsWith("S-1-5-32-", StringComparison.Ordinal);
    }

    internal uint[] AliasMembership(string domain, HashSet<string> sids)
    {
        lock (_gate) return _sam?.AliasMembership(domain, sids) ?? [];
    }

    internal (string Name, string Comment, string[] Members)? GetAliasInformation(string sid)
    {
        lock (_gate)
        {
            if (_sam is not null) return _sam.GetAliasInformation(sid);
            var group = _groups.Values.FirstOrDefault(g => g.Sid == sid);
            if (group is null || !IsAlias(sid)) return null;
            return (group.Name, "", _users.Values.Where(u => u.Groups.Contains(group.Name)).Select(u => u.Principal.Sid).ToArray());
        }
    }

    internal void SetAliasMembership(string alias, string memberSid, bool member)
    {
        lock (_gate)
        {
            if (_sam is not null)
            {
                _sam.SetAliasMembership(alias, memberSid, member);
                return;
            }
            var group = _groups.Values.FirstOrDefault(g => g.Sid == alias)
                ?? throw new ArgumentException("Unknown local alias.", nameof(alias));
            var user = _users.Values.FirstOrDefault(u => u.Principal.Sid == memberSid)
                ?? throw new NotSupportedException("Alias member is not a local user.");
            if (member) user.Groups.Add(group.Name);
            else user.Groups.Remove(group.Name);
        }
    }
    public AccessToken SystemToken => CreateToken("SYSTEM");

    public SecurityPrincipal? FindUser(string name)
    {
        lock (_gate) return _sam?.FindUser(name)?.Principal ?? FindAccount(name)?.Principal;
    }

    internal uint AccountFlags(string user)
    {
        lock (_gate) return _sam?.FindUser(user)?.Flags ??
            (RequireUser(user).Enabled ? SamDatabase.NormalAccount : SamDatabase.NormalAccount | SamDatabase.Disabled);
    }

    internal uint PrimaryGroupId(string user)
    {
        lock (_gate) return _sam?.FindUser(user)?.PrimaryGroupId ?? 513;
    }

    internal IReadOnlyList<SecurityPrincipal> GroupMembership(string user)
    {
        lock (_gate) return _sam is null ? RequireUser(user).Groups.Select(g => _groups[g]).ToArray()
            : _sam.Membership(RequireSamUser(user));
    }

    private Account? FindAccount(string name) => _users.GetValueOrDefault(name) ??
        _users.Values.FirstOrDefault(u => u.Principal.Sid.Equals(name, StringComparison.OrdinalIgnoreCase));

    private static void ValidateName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) || name != name.Trim() || name.Length > 64 || name is "*" or "." or ".." ||
            name.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) || name.Any(c => char.IsControl(c) || "\\/[]:;|=,+*?<>@\"".Contains(c)))
            throw new ArgumentException("invalid account name", nameof(name));
    }

    public SecurityPrincipal CreateUser(string name, string password = "") => CreateUser(name, password, enabled: true);

    internal SecurityPrincipal CreateUser(string name, string password, bool enabled)
    {
        ValidateName(name);
        lock (_gate)
        {
            if (_users.ContainsKey(name) || _groups.ContainsKey(name)) throw new ArgumentException("account already exists", nameof(name));
            if (_sam is not null)
            {
                var principal = _sam.CreateUser(name, password, enabled);
                _trace.Emit(TraceKind.Security, $"created SAM user '{name}' SID={principal.Sid}");
                return principal;
            }
            var u = new Account(new(name, $"{_domain}-{_rid}")) { Enabled = enabled };
            u.Password = Hash(password, u.Salt);
            u.Groups.Add("Users");
            _rid = checked(_rid + 1);
            _users.Add(name, u);
            _trace.Emit(TraceKind.Security, $"created user '{name}' SID={u.Principal.Sid}");
            return u.Principal;
        }
    }

    public SecurityPrincipal CreateGroup(string name)
    {
        ValidateName(name);
        lock (_gate)
        {
            if (_groups.ContainsKey(name) || _users.ContainsKey(name)) throw new ArgumentException("account already exists", nameof(name));
            var group = _sam?.CreateGroup(name) ?? new SecurityPrincipal(name, $"{_domain}-{_rid}");
            if (_sam is null)
            {
                _rid = checked(_rid + 1);
                _groups.Add(name, group);
            }
            _trace.Emit(TraceKind.Security, $"created group '{name}' SID={group.Sid}");
            return group;
        }
    }

    public bool DeleteUser(string user)
    {
        lock (_gate)
        {
            if (_sam is not null && _sam.FindUser(user) is { } account)
            {
                _sam.Delete(account);
                _samPrivileges.Remove(account.Principal.Sid);
                _trace.Emit(TraceKind.Security, $"deleted SAM user '{account.Principal.Name}'");
                return true;
            }
            var u = FindAccount(user);
            if (u is null) return false;
            if (u.Principal.Sid == "S-1-5-18") throw new InvalidOperationException("SYSTEM cannot be deleted");
            _users.Remove(u.Principal.Name);
            _trace.Emit(TraceKind.Security, $"deleted user '{u.Principal.Name}'");
            return true;
        }
    }

    public void SetGroupMembership(string user, string group, bool member = true)
    {
        lock (_gate)
        {
            if (_sam is not null && FindAccount(user) is null)
            {
                var account = RequireSamUser(user);
                _sam.SetMembership(account, group, member);
                _trace.Emit(TraceKind.Security, $"SAM group membership: '{account.Principal.Name}' '{group}' member={member}");
                return;
            }
            var u = RequireUser(user);
            var g = _groups.GetValueOrDefault(group) ?? _groups.Values.FirstOrDefault(p => p.Sid.Equals(group, StringComparison.OrdinalIgnoreCase))
                ?? throw new ArgumentException("unknown group", nameof(group));
            if (member) u.Groups.Add(g.Name);
            else u.Groups.Remove(g.Name);
            _trace.Emit(TraceKind.Security, $"group membership: '{u.Principal.Name}' '{g.Name}' member={member}");
        }
    }

    public void SetPrivilege(string user, string privilege, bool granted = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(privilege);
        lock (_gate)
        {
            if (_sam is not null && FindAccount(user) is null)
            {
                var principal = RequireSamUser(user).Principal;
                if (!_samPrivileges.TryGetValue(principal.Sid, out var privileges))
                    _samPrivileges.Add(principal.Sid, privileges = new(StringComparer.OrdinalIgnoreCase) { "SeChangeNotifyPrivilege" });
                if (granted) privileges.Add(privilege);
                else privileges.Remove(privilege);
            }
            else
            {
                var u = RequireUser(user);
                if (granted) u.Privileges.Add(privilege);
                else u.Privileges.Remove(privilege);
            }
            _trace.Emit(TraceKind.Security, $"user privilege: '{user}' {privilege} granted={granted}");
        }
    }

    public void SetEnabled(string user, bool enabled)
    {
        lock (_gate)
        {
            if (_sam is not null && FindAccount(user) is null) _sam.SetEnabled(RequireSamUser(user), enabled);
            else
            {
                var u = RequireUser(user);
                if (u.Principal.Sid == "S-1-5-18") throw new InvalidOperationException("SYSTEM cannot be disabled");
                u.Enabled = enabled;
            }
            _trace.Emit(TraceKind.Security, $"user '{user}' enabled={enabled}");
        }
    }

    public void SetPassword(string user, string password)
    {
        lock (_gate)
        {
            if (_sam is not null && FindAccount(user) is null) _sam.SetPassword(RequireSamUser(user), password);
            else
            {
                var u = RequireUser(user);
                if (u.Principal.Sid == "S-1-5-18") throw new InvalidOperationException("SYSTEM cannot log on with a password");
                u.Password = Hash(password, u.Salt);
            }
            _trace.Emit(TraceKind.Security, $"password changed for '{user}'");
        }
    }

    private Account RequireUser(string name) => FindAccount(name) ?? throw new ArgumentException("unknown user", nameof(name));
    private SamDatabase.User RequireSamUser(string name) =>
        _sam?.FindUser(name) ?? throw new ArgumentException("unknown SAM user", nameof(name));
    private static byte[] Hash(string password, byte[] salt) => Rfc2898DeriveBytes.Pbkdf2(password, salt, 100_000, HashAlgorithmName.SHA256, 32);

    public AccessToken Logon(string user, string password = "") => Logon(user, password, []);

    internal AccessToken Logon(string user, string password, IReadOnlyList<SecurityPrincipal> localGroups)
    {
        lock (_gate)
        {
            if (_sam is not null)
            {
                if (_sam.FindUser(user) is { } account && _sam.VerifyPassword(account, password))
                {
                    var token = CreateSamToken(account, localGroups);
                    _trace.Emit(TraceKind.Security, $"SAM user logged on: '{account.Principal.Name}'");
                    return token;
                }
                _trace.Emit(TraceKind.Security, $"SAM logon denied for '{user}'");
                throw new UnauthorizedAccessException("invalid user or password");
            }
            var u = FindAccount(user);
            if (u is null || !u.Enabled || u.Principal.Sid == "S-1-5-18" || !CryptographicOperations.FixedTimeEquals(Hash(password, u.Salt), u.Password))
            {
                _trace.Emit(TraceKind.Security, $"logon denied for '{user}'");
                throw new UnauthorizedAccessException("invalid user or password");
            }
            _trace.Emit(TraceKind.Security, $"user logged on: '{u.Principal.Name}'");
            return CreateToken(u, localGroups);
        }
    }

    // 宿主和系统组件使用；来宾必须通过 Logon 验证凭据。
    public AccessToken CreateToken(string user)
    {
        lock (_gate)
        {
            if (_sam is not null && FindAccount(user) is null)
            {
                var account = RequireSamUser(user);
                if ((account.Flags & SamDatabase.Disabled) != 0) throw new UnauthorizedAccessException("account is disabled");
                return CreateSamToken(account, []);
            }
            var u = RequireUser(user);
            if (!u.Enabled) throw new UnauthorizedAccessException("account is disabled");
            return CreateToken(u, []);
        }
    }

    private AccessToken CreateSamToken(SamDatabase.User user, IReadOnlyList<SecurityPrincipal> localGroups) =>
        new(user.Principal, _sam!.Membership(user).Concat([_groups["Everyone"], _groups["Authenticated Users"]])
            .Concat(localGroups).DistinctBy(g => g.Sid),
            _samPrivileges.TryGetValue(user.Principal.Sid, out var privileges) ? privileges : ["SeChangeNotifyPrivilege"]);

    private AccessToken CreateToken(Account account, IReadOnlyList<SecurityPrincipal> localGroups)
    {
        var token = new AccessToken(account.Principal, account.Groups.Select(g => _groups[g])
            .Concat([_groups["Everyone"], _groups["Authenticated Users"]]).Concat(localGroups).DistinctBy(g => g.Sid),
            account.Privileges);
        foreach (var privilege in account.DisabledPrivileges) token.SetPrivilegeAttributes(privilege, 0);
        return token;
    }
}
