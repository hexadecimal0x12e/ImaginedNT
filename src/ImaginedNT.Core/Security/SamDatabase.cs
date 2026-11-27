using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Core.Security;

internal sealed class SamDatabase(RegistryStore registry)
{
    internal const uint Disabled = 1;
    internal const uint NormalAccount = 0x10;
    private const uint PasswordNotRequired = 4;
    private const uint PasswordNeverExpires = 0x200;
    private const uint PasswordExpired = 0x20000;
    private const uint CannotLogOn = Disabled | 0x400 | 0x1000 | PasswordExpired;
    private const int UserHeader = 0xCC;
    private const int AliasHeader = 0x34;
    private const int GroupHeader = 0x44;
    private const int NextRid = 0x48;
    private const int AccountControl = 0x38;
    private const int PasswordLastSet = 0x18;
    private const int AccountExpires = 0x20;
    private const int PrimaryGroup = 0x34;
    private const string Builtin = "S-1-5-32";

    internal sealed record User(SecurityPrincipal Principal, uint Rid, RegistryKeyData Key)
    {
        internal byte[] Fixed => Data(Key, "F", 0x50);
        internal byte[] Variable => Data(Key, "V", UserHeader);
        internal uint Flags => Read(Fixed, AccountControl);
        internal uint PrimaryGroupId => Read(Fixed, PrimaryGroup);
    }

    private sealed record Alias(SecurityPrincipal Principal, uint Rid, RegistryKeyData Container, RegistryKeyData Key);

    internal object Gate => registry.Gate;
    private RegistryKeyData Machine => registry.Root(0x80000002);
    private RegistryKeyData Account => Key(Machine, @"SAM\SAM\Domains\Account");
    private RegistryKeyData UsersKey => Key(Account, "Users");
    private RegistryKeyData UserNames => Key(UsersKey, "Names");
    private RegistryKeyData AccountGroups => Key(Account, "Groups");
    private RegistryKeyData AccountAliases => Key(Account, "Aliases");
    private RegistryKeyData BuiltinAliases => Key(Machine, @"SAM\SAM\Domains\Builtin\Aliases");

    internal string DomainSid => new SecurityIdentifier(Data(Key(Machine, @"SECURITY\Policy\PolAcDmS"), "", 24), 0).Value;

    internal IEnumerable<User> Users
    {
        get
        {
            var domain = DomainSid;
            foreach (var (name, index) in UserNames.SubKeys)
            {
                var rid = IndexRid(index);
                yield return new(new(name, $"{domain}-{rid}"), rid, Key(UsersKey, RidKey(rid)));
            }
        }
    }

    internal User? FindUser(string name) => Users.FirstOrDefault(u =>
        u.Principal.Name.Equals(name, StringComparison.OrdinalIgnoreCase) ||
        u.Principal.Sid.Equals(name, StringComparison.OrdinalIgnoreCase));

    private IEnumerable<Alias> Aliases
    {
        get
        {
            foreach (var (domain, aliases) in new[] { (Builtin, BuiltinAliases), (DomainSid, AccountAliases) })
            foreach (var (name, index) in Key(aliases, "Names").SubKeys)
            {
                var rid = IndexRid(index);
                yield return new(new(name, $"{domain}-{rid}"), rid, aliases, Key(aliases, RidKey(rid)));
            }
        }
    }

    private IEnumerable<SecurityPrincipal> Groups
    {
        get
        {
            var domain = DomainSid;
            foreach (var (name, index) in Key(Account, @"Groups\Names").SubKeys)
                yield return new(name, $"{domain}-{IndexRid(index)}");
        }
    }

    internal IEnumerable<SecurityPrincipal> Principals => Groups.Concat(Aliases.Select(a => a.Principal));
    internal bool IsAlias(string sid) => Aliases.Any(a => a.Principal.Sid == sid);

    internal (string Name, string Comment, string[] Members)? GetAliasInformation(string sid)
    {
        var alias = Aliases.FirstOrDefault(a => a.Principal.Sid == sid);
        if (alias is null) return null;
        var data = Data(alias.Key, "C", AliasHeader);
        return (alias.Principal.Name, Encoding.Unicode.GetString(Field(data, AliasHeader, 2)), Members(data).Order(StringComparer.OrdinalIgnoreCase).ToArray());
    }

    internal uint[] AliasMembership(string domain, HashSet<string> sids) => Aliases
        .Where(a => a.Principal.Sid == $"{domain}-{a.Rid}" && Members(Data(a.Key, "C", AliasHeader)).Overlaps(sids))
        .Select(a => a.Rid).ToArray();

    internal IReadOnlyList<SecurityPrincipal> Membership(User user)
    {
        var primary = $"{DomainSid}-{user.PrimaryGroupId}";
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            user.Principal.Sid, primary, "S-1-1-0", "S-1-5-11", "S-1-5-4"
        };
        var groupData = Field(user.Variable, UserHeader, 12);
        if (groupData.Length % 8 != 0) throw new InvalidDataException("Invalid SAM user group record.");
        for (var offset = 0; offset < groupData.Length; offset += 8)
            if ((Read(groupData, offset + 4) & 4) != 0) identities.Add($"{DomainSid}-{Read(groupData, offset)}");
        var groups = Groups.Where(g => identities.Contains(g.Sid)).ToList();
        var aliases = Aliases.Select(a => (a.Principal, Members(Data(a.Key, "C", AliasHeader)))).ToArray();
        int count;
        do
        {
            count = groups.Count;
            foreach (var (alias, members) in aliases)
                if (members.Any(identities.Contains) && identities.Add(alias.Sid)) groups.Add(alias);
        } while (count != groups.Count);
        return groups;
    }

    internal bool VerifyPassword(User user, string password)
    {
        if (password.Length > 256 || password.Contains('\0')) return false;
        var fixedData = user.Fixed;
        var expiry = BitConverter.ToInt64(fixedData, AccountExpires);
        var flags = Read(fixedData, AccountControl);
        var now = DateTime.UtcNow.ToFileTimeUtc();
        if ((flags & (CannotLogOn | NormalAccount)) != NormalAccount ||
            (expiry != 0 && expiry <= now))
            return false;

        var v = user.Variable;
        var record = Field(v, UserHeader, 14);
        if (IsEmptyPasswordRecord(record))
            return password.Length == 0 && IsEmptyPasswordRecord(Field(v, UserHeader, 13));
        var lastSet = BitConverter.ToInt64(fixedData, PasswordLastSet);
        var maxAge = BitConverter.ToInt64(Data(Account, "F", 0x68), 0x18);
        if ((flags & PasswordNeverExpires) == 0 && maxAge < 0 && (lastSet <= 0 || lastSet - now <= maxAge))
            return false;
        if (record.Length < 40 || BitConverter.ToUInt16(record[2..]) != 2 || Read(record, 4) != 16)
            throw new InvalidDataException("Unsupported SAM password record.");

        var candidate = EncryptPassword(user.Rid, password, record.Slice(8, 16));
        return CryptographicOperations.FixedTimeEquals(candidate.AsSpan(0, 16), record.Slice(24, 16));
    }

    internal SecurityPrincipal CreateUser(string name, string password, bool enabled)
    {
        EnsureAvailable(name);
        var (rid, domain) = AllocateRid();
        var template = Users.FirstOrDefault(u => u.Rid >= 1000) ?? Users.First();
        var oldSid = SidBytes(template.Principal.Sid);
        var principal = new SecurityPrincipal(name, $"{DomainSid}-{rid}");
        var newSid = SidBytes(principal.Sid);
        var descriptor = Field(template.Variable, UserHeader, 0).ToArray();
        for (var i = 0; i <= descriptor.Length - oldSid.Length; i += 4)
            if (descriptor.AsSpan(i, oldSid.Length).SequenceEqual(oldSid)) newSid.CopyTo(descriptor, i);

        var f = new byte[0x50];
        Write(f, 0, Read(template.Fixed, 0));
        BitConverter.TryWriteBytes(f.AsSpan(AccountExpires), long.MaxValue);
        Write(f, 0x30, rid);
        Write(f, PrimaryGroup, 513);
        Write(f, AccountControl, NormalAccount | (enabled ? 0u : Disabled));
        BitConverter.TryWriteBytes(f.AsSpan(PasswordLastSet), DateTime.UtcNow.ToFileTimeUtc());

        var v = template.Variable;
        var fields = new byte[17][];
        for (var i = 0; i < fields.Length; i++) fields[i] = [];
        fields[0] = descriptor;
        fields[1] = Encoding.Unicode.GetBytes(name);
        fields[12] = new byte[8];
        Write(fields[12], 0, 513);
        Write(fields[12], 4, 7);
        fields[13] = EmptyPasswordRecord();
        fields[14] = PasswordRecord(rid, password);
        fields[15] = EmptyPasswordRecord();
        fields[16] = EmptyPasswordRecord();
        var user = NewKey(UsersKey);
        user.Values["F"] = Binary(f);
        user.Values["V"] = Binary(ReplaceFields(v, UserHeader, fields.Length, i => fields[i]));
        var edit = new Edit(Account);
        edit.Value(Account, "F", Binary(domain));
        edit.Key(UsersKey, RidKey(rid), user);
        edit.Key(UserNames, name, Index(UserNames, rid));
        ChangeGroupRecord(edit, Key(AccountGroups, RidKey(513)), rid, true);
        edit.Save();
        return principal;
    }

    internal void SetEnabled(User user, bool enabled)
    {
        var data = (byte[])user.Fixed.Clone();
        Write(data, AccountControl, enabled ? user.Flags & ~Disabled : user.Flags | Disabled);
        registry.SetValue(user.Key, "F", 3, data);
    }

    internal void SetPassword(User user, string password)
    {
        var record = PasswordRecord(user.Rid, password);
        var v = user.Variable;
        var f = (byte[])user.Fixed.Clone();
        Write(f, AccountControl, user.Flags & ~(PasswordExpired | PasswordNotRequired));
        BitConverter.TryWriteBytes(f.AsSpan(PasswordLastSet), DateTime.UtcNow.ToFileTimeUtc());
        var edit = new Edit(Account);
        edit.Value(user.Key, "F", Binary(f));
        edit.Value(user.Key, "V", Binary(ReplaceFields(v, UserHeader, 17,
            i => i == 14 ? record : i == 13 ? EmptyPasswordRecord() : Field(v, UserHeader, i).ToArray())));
        edit.Value(user.Key, "SupplementalCredentials", null);
        edit.Value(user.Key, "ForcePasswordReset", null);
        edit.Save();
    }

    internal void Delete(User user)
    {
        if (user.Rid < 1000) throw new InvalidOperationException("Built-in SAM accounts cannot be deleted.");
        var edit = new Edit(Account);
        foreach (var alias in Aliases)
            ChangeAliasRecord(edit, user, alias, false);
        foreach (var group in AccountGroups.SubKeys.Values)
            if (group.Values.ContainsKey("C")) ChangeGroupRecord(edit, group, user.Rid, false);
        var domain = DomainSid;
        var rid = RidKey(user.Rid);
        foreach (var container in new[] { AccountAliases, BuiltinAliases })
        {
            var index = Key(container, "Members");
            var domainIndex = index.SubKeys.GetValueOrDefault(domain);
            UpdateMemberIndex(edit, index, domain, domainIndex, rid, []);
        }
        edit.Key(UsersKey, RidKey(user.Rid), null);
        edit.Key(UserNames, user.Principal.Name, null);
        edit.Save();
        user.Key.Deleted = true;
    }

    internal SecurityPrincipal CreateGroup(string name)
    {
        EnsureAvailable(name);
        var (rid, domain) = AllocateRid();
        var aliases = AccountAliases;
        var names = Key(aliases, "Names");
        var template = Data(Key(BuiltinAliases, "00000223"), "C", AliasHeader);
        var c = ReplaceFields(template, AliasHeader, 4, i => i switch
        {
            0 => Field(template, AliasHeader, 0).ToArray(),
            1 => Encoding.Unicode.GetBytes(name),
            _ => []
        }, start: 4);
        Write(c, 0, rid);
        Write(c, 48, 0);
        var group = NewKey(aliases);
        group.Values["C"] = Binary(c);
        var edit = new Edit(Account);
        edit.Value(Account, "F", Binary(domain));
        edit.Key(aliases, RidKey(rid), group);
        edit.Key(names, name, Index(names, rid));
        edit.Save();
        return new(name, $"{DomainSid}-{rid}");
    }

    internal void SetMembership(User user, string group, bool member)
        => SetAliasMembership(group, user.Principal.Sid, member);

    internal void SetAliasMembership(string group, string memberSid, bool member)
    {
        var alias = Aliases.FirstOrDefault(a => a.Principal.Name.Equals(group, StringComparison.OrdinalIgnoreCase) ||
            a.Principal.Sid.Equals(group, StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException("Unknown local alias.", nameof(group));
        var edit = new Edit(Account);
        if (!ChangeAliasRecord(edit, memberSid, alias, member)) return;
        var index = Key(alias.Container, "Members");
        var split = memberSid.LastIndexOf('-');
        var domain = memberSid[..split];
        var domainIndex = index.SubKeys.GetValueOrDefault(domain);
        var rid = RidKey(uint.Parse(memberSid[(split + 1)..], System.Globalization.CultureInfo.InvariantCulture));
        var memberships = domainIndex?.SubKeys.GetValueOrDefault(rid)?.Values.GetValueOrDefault("")?.Data ?? [];
        if (memberships.Length % 4 != 0) throw new InvalidDataException("Invalid SAM alias index.");
        var rids = Enumerable.Range(0, memberships.Length / 4).Select(i => Read(memberships, i * 4)).ToHashSet();
        if (member) rids.Add(alias.Rid);
        else rids.Remove(alias.Rid);
        UpdateMemberIndex(edit, index, domain, domainIndex, rid, rids);
        edit.Save();
    }

    private static void ChangeGroupRecord(Edit edit, RegistryKeyData group, uint rid, bool member)
    {
        // Group C starts with a fixed header followed by four offset/length entries.
        var c = Data(group, "C", GroupHeader);
        var data = Field(c, GroupHeader, 3, start: 20);
        var count = checked((int)Read(c, 64));
        if (count > data.Length / 4) throw new InvalidDataException("Invalid SAM group member list.");
        var rids = new List<uint>(count);
        for (var i = 0; i < count; i++) rids.Add(Read(data, i * 4));
        if (member ? rids.Contains(rid) : !rids.Remove(rid)) return;
        if (data.Length != count * 20 || data[(count * 4)..].IndexOfAnyExcept((byte)0) >= 0)
            throw new InvalidDataException("Unsupported SAM group member record.");
        if (member) rids.Add(rid);
        rids.Sort();
        var members = new byte[rids.Count * 20];
        for (var i = 0; i < rids.Count; i++) Write(members, i * 4, rids[i]);
        var updated = ReplaceFields(c, GroupHeader, 4, i => i == 3 ? members :
            Field(c, GroupHeader, i, start: 20).ToArray(), start: 20);
        Write(updated, 12, (uint)(updated.Length - GroupHeader));
        Write(updated, 64, (uint)rids.Count);
        edit.Value(group, "C", Binary(updated));
    }

    private static bool ChangeAliasRecord(Edit edit, User user, Alias alias, bool member)
        => ChangeAliasRecord(edit, user.Principal.Sid, alias, member);

    private static bool ChangeAliasRecord(Edit edit, string memberSid, Alias alias, bool member)
    {
        var c = Data(alias.Key, "C", AliasHeader);
        var members = Members(c);
        if (member ? !members.Add(memberSid) : !members.Remove(memberSid)) return false;
        var updated = ReplaceFields(c, AliasHeader, 4, i => i == 3
            ? members.SelectMany(SidBytes).ToArray() : Field(c, AliasHeader, i).ToArray(), start: 4);
        Write(updated, 48, (uint)members.Count);
        edit.Value(alias.Key, "C", Binary(updated));

        return true;
    }

    private static void UpdateMemberIndex(Edit edit, RegistryKeyData index, string domain,
        RegistryKeyData? domainIndex, string rid, HashSet<uint> rids)
    {
        if (rids.Count == 0)
        {
            if (domainIndex?.SubKeys.ContainsKey(rid) != true) return;
            if (domainIndex.SubKeys.Count == 1)
            {
                edit.Key(index, domain, null);
                edit.Value(index, "", new() { Type = (uint)index.SubKeys.Count - 1 });
            }
            else
            {
                edit.Key(domainIndex, rid, null);
                edit.Value(domainIndex, "", new() { Type = (uint)domainIndex.SubKeys.Count - 1 });
            }
            return;
        }
        if (domainIndex is null)
        {
            domainIndex = NewKey(index);
            edit.Key(index, domain, domainIndex);
            edit.Value(index, "", new() { Type = (uint)index.SubKeys.Count + 1 });
        }
        if (!domainIndex.SubKeys.TryGetValue(rid, out var entry))
        {
            entry = NewKey(domainIndex);
            edit.Key(domainIndex, rid, entry);
            edit.Value(domainIndex, "", new() { Type = (uint)domainIndex.SubKeys.Count + 1 });
        }
        edit.Value(entry, "", new() { Type = (uint)rids.Count, Data = rids.Order().SelectMany(value => BitConverter.GetBytes(value)).ToArray() });
    }

    private (uint Rid, byte[] Domain) AllocateRid()
    {
        var data = (byte[])Data(Account, "F", 0x68).Clone();
        var rid = Read(data, NextRid);
        if (rid < 1000) throw new InvalidDataException("Invalid SAM next RID.");
        while (PrincipalExists(rid)) rid = checked(rid + 1);
        Write(data, NextRid, checked(rid + 1));
        return (rid, data);
    }

    private bool PrincipalExists(uint rid) => UsersKey.SubKeys.ContainsKey(RidKey(rid)) ||
        AccountAliases.SubKeys.ContainsKey(RidKey(rid)) || Key(Account, "Groups").SubKeys.ContainsKey(RidKey(rid));

    private void EnsureAvailable(string name)
    {
        if (UserNames.SubKeys.ContainsKey(name) || Principals.Any(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException("Account already exists.", nameof(name));
    }

    private byte[] PasswordRecord(uint rid, string password)
    {
        var minimum = BitConverter.ToUInt16(Data(Account, "F", 0x68), 0x50);
        if (password.Length < minimum || password.Length > 256 || password.Contains('\0'))
            throw new ArgumentException("Invalid SAM password length or characters.", nameof(password));
        var salt = RandomNumberGenerator.GetBytes(16);
        var record = new byte[56];
        Write(record, 0, 0x20002);
        Write(record, 4, 16);
        salt.CopyTo(record, 8);
        EncryptPassword(rid, password, salt).CopyTo(record, 24);
        return record;
    }

    private static byte[] EmptyPasswordRecord()
    {
        var record = new byte[24];
        Write(record, 0, 0x20002);
        return record;
    }

    private static bool IsEmptyPasswordRecord(ReadOnlySpan<byte> record) => record.IsEmpty ||
        (record.Length == 24 && BitConverter.ToUInt16(record[2..]) == 2 && Read(record, 4) == 0);

    private unsafe byte[] EncryptPassword(uint rid, string password, ReadOnlySpan<byte> salt)
    {
        var key = ReadSamKey();
        Span<byte> digest = stackalloc byte[16];
        Span<byte> wrapped = stackalloc byte[16];
        try
        {
            fixed (char* text = password)
            fixed (byte* d = digest, w = wrapped)
            {
                var size = checked((ushort)(password.Length * 2));
                var unicode = new UnicodeString { Length = size, MaximumLength = size, Buffer = text };
                if (CalculateNtOwf(&unicode, d) != 0 || EncryptNtOwfWithRid(d, &rid, w) != 0)
                    throw new CryptographicException("SAM password transform failed.");
            }
            using var aes = Aes.Create();
            aes.Key = key;
            return aes.EncryptCbc(wrapped, salt, PaddingMode.PKCS7);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(digest);
            CryptographicOperations.ZeroMemory(wrapped);
        }
    }

    private byte[] ReadSamKey()
    {
        var record = Data(Account, "F", 0x98).AsSpan(0x68);
        if (Read(record, 0) != 2) throw new InvalidDataException("Unsupported SAM domain key revision.");
        var length = checked((int)Read(record, 12));
        if (length < 16 || length % 16 != 0 || length > record.Length - 32)
            throw new InvalidDataException("Invalid SAM domain key record.");

        var lsa = Key(Machine, @"SYSTEM\CurrentControlSet\Control\Lsa");
        var raw = Convert.FromHexString(string.Concat(new[] { "JD", "Skew1", "GBG", "Data" }
            .Select(name => Key(lsa, name).ClassName.TrimEnd('\0'))));
        if (raw.Length != 16) throw new InvalidDataException("Invalid guest SYSTEM boot key.");
        ReadOnlySpan<byte> order = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];
        var bootKey = new byte[16];
        for (var i = 0; i < bootKey.Length; i++) bootKey[i] = raw[order[i]];
        CryptographicOperations.ZeroMemory(raw);
        try
        {
            using var aes = Aes.Create();
            aes.Key = bootKey;
            var data = aes.DecryptCbc(record.Slice(32, length), record.Slice(16, 16), PaddingMode.None);
            try { return data[..16]; }
            finally { CryptographicOperations.ZeroMemory(data); }
        }
        finally { CryptographicOperations.ZeroMemory(bootKey); }
    }

    private static HashSet<string> Members(byte[] record)
    {
        var data = Field(record, AliasHeader, 3);
        var count = Read(record, 48);
        var members = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0u; i < count; i++)
        {
            if (data.Length < 8 || data[0] != 1 || data[1] > 15 || data.Length < 8 + data[1] * 4)
                throw new InvalidDataException("Invalid SAM alias member SID.");
            var length = 8 + data[1] * 4;
            members.Add(new SecurityIdentifier(data[..length].ToArray(), 0).Value);
            data = data[length..];
        }
        if (!data.IsEmpty) throw new InvalidDataException("Invalid SAM alias member list.");
        return members;
    }

    private static ReadOnlySpan<byte> Field(byte[] record, int header, int index, int start = -1)
    {
        var entry = (start < 0 ? header % 12 : start) + index * 12;
        var offset = Read(record, entry);
        var length = Read(record, entry + 4);
        if (offset > record.Length - header || length > record.Length - header - offset)
            throw new InvalidDataException("Invalid SAM variable record.");
        return record.AsSpan(header + (int)offset, (int)length);
    }

    private static byte[] ReplaceFields(byte[] original, int header, int count, Func<int, byte[]> field, int start = 0)
    {
        var fields = Enumerable.Range(0, count).Select(field).ToArray();
        var record = new byte[header + fields.Sum(f => (f.Length + 3) & ~3)];
        original.AsSpan(0, header).CopyTo(record);
        var offset = 0;
        for (var i = 0; i < fields.Length; i++)
        {
            Write(record, start + i * 12, (uint)offset);
            Write(record, start + i * 12 + 4, (uint)fields[i].Length);
            fields[i].CopyTo(record, header + offset);
            offset += (fields[i].Length + 3) & ~3;
        }
        return record;
    }

    private static RegistryKeyData Key(RegistryKeyData key, string path) =>
        RegistryStore.Find(key, path) ?? throw new InvalidDataException($"Missing SAM registry key: {path}");
    private static byte[] Data(RegistryKeyData key, string name, int size) =>
        key.Values.GetValueOrDefault(name)?.Data is { } data && data.Length >= size
            ? data : throw new InvalidDataException($"Invalid SAM value: {name}");
    private static uint IndexRid(RegistryKeyData key) =>
        key.Values.GetValueOrDefault("") is { Type: > 0, Data.Length: 0 } value
            ? value.Type : throw new InvalidDataException("Invalid SAM RID index.");
    private static string RidKey(uint rid) => rid.ToString("X8", CultureInfo.InvariantCulture);
    private static RegistryKeyData NewKey(RegistryKeyData parent) => new(parent.Hive) { SecurityDescriptor = parent.SecurityDescriptor };
    private static RegistryKeyData Index(RegistryKeyData parent, uint rid)
    {
        var key = NewKey(parent);
        key.Values[""] = new() { Type = rid };
        return key;
    }
    private static RegistryValueData Binary(byte[] data) => new() { Type = 3, Data = data };
    private static uint Read(ReadOnlySpan<byte> data, int offset) => BitConverter.ToUInt32(data[offset..]);
    private static void Write(Span<byte> data, int offset, uint value) => BitConverter.TryWriteBytes(data[offset..], value);
    private static byte[] SidBytes(string value)
    {
        var sid = new SecurityIdentifier(value);
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return bytes;
    }

    private sealed class Edit(RegistryKeyData anchor)
    {
        private readonly List<(Action Apply, Action Undo)> _changes = [];
        private readonly HashSet<RegistryKeyData> _keys = [];

        internal void Key(RegistryKeyData parent, string name, RegistryKeyData? value)
        {
            _keys.Add(parent);
            Set(parent.SubKeys, name, value);
        }
        internal void Value(RegistryKeyData key, string name, RegistryValueData? value)
        {
            _keys.Add(key);
            Set(key.Values, name, value);
        }

        private void Set<T>(Dictionary<string, T> entries, string name, T? next) where T : class
        {
            var previous = entries.GetValueOrDefault(name);
            void Put(T? value)
            {
                if (value is null) entries.Remove(name);
                else entries[name] = value;
            }
            _changes.Add((() => Put(next), () => Put(previous)));
        }

        internal void Save()
        {
            var applied = 0;
            try
            {
                foreach (var change in _changes)
                {
                    change.Apply();
                    applied++;
                }
                anchor.Hive.SaveChanges(_keys);
            }
            catch
            {
                while (applied > 0) _changes[--applied].Undo();
                throw;
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct UnicodeString
    {
        internal ushort Length;
        internal ushort MaximumLength;
        internal char* Buffer;
    }

    [DllImport("advapi32.dll", EntryPoint = "SystemFunction007")]
    private static extern unsafe int CalculateNtOwf(UnicodeString* password, byte* digest);

    [DllImport("advapi32.dll", EntryPoint = "SystemFunction024")]
    private static extern unsafe int EncryptNtOwfWithRid(byte* digest, uint* rid, byte* encrypted);
}
