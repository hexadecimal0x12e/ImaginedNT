using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;
using System.Text;

namespace ImaginedNT.Core.Runtime;

public static class AccountApis
{
    private static bool CanManage(ApiCallContext c) => c.Thread.EffectiveToken.IsSystem || c.Thread.EffectiveToken.Match("S-1-5-32-544") >= 0;
    private static string Read(ApiCallContext c, ulong pointer) => pointer == 0 ? "" : c.ReadUnicodeString(pointer);
    private static bool LocalServer(ApiCallContext c)
    {
        return LsaLookupApis.IsLocalAccountDomain(c, Read(c, c.Arg(0)).TrimStart('\\'));
    }

    [VirtualApi("netapi32.dll", "NetUserGetInfo", ApiCategory.Security)]
    private static ulong NetUserGetInfo(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        var size = UserInfoSize(c.Arg32(2));
        if (size == 0) return 124;
        var output = c.Arg(3);
        if (!c.Memory.IsWritable(output, 8)) return Win32Error.InvalidParameter;
        c.Write(output, 0UL);
        var user = c.Runtime.Security.FindUser(Read(c, c.Arg(1)));
        if (user is null || user.Sid == "S-1-5-18") return 2221;
        return WriteUsers(c, [user], size, output);
    }

    [VirtualApi("netapi32.dll", "NetUserEnum", ApiCategory.Security)]
    private static ulong NetUserEnum(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        var size = UserInfoSize(c.Arg32(1));
        if (size == 0) return 124;
        var filter = c.Arg32(2);
        if ((filter & ~2u) != 0) return Win32Error.NotSupported;
        var output = c.Arg(3);
        var read = c.Arg(5);
        var total = c.Arg(6);
        var resume = c.Arg(7);
        if (!c.Memory.IsWritable(output, 8) || !c.Memory.IsWritable(read, 4) || !c.Memory.IsWritable(total, 4) ||
            (resume != 0 && (!c.Memory.IsReadable(resume, 4) || !c.Memory.IsWritable(resume, 4))))
            return Win32Error.InvalidParameter;
        c.Write(output, 0UL);
        c.Write(read, 0u);
        var security = c.Runtime.Security;
        var users = security.Users.Where(u => u.Sid != "S-1-5-18" &&
            (filter == 0 || (security.AccountFlags(u.Sid) & 0x10) != 0))
            .OrderBy(u => u.Name, StringComparer.OrdinalIgnoreCase).ToArray();
        c.Write(total, (uint)users.Length);
        var start = resume == 0 ? 0u : c.Read<uint>(resume);
        if (start >= users.Length) return 0;
        var page = new List<SecurityPrincipal>();
        var remaining = c.Arg32(4);
        for (var i = (int)start; i < users.Length; i++)
        {
            var required = (uint)(size + Encoding.Unicode.GetByteCount(users[i].Name) + 2);
            if (required > remaining) break;
            remaining -= required;
            page.Add(users[i]);
        }
        if (page.Count == 0) return 2123; // NERR_BufTooSmall
        var error = WriteUsers(c, page, size, output);
        if (error != 0) return error;
        c.Write(read, (uint)page.Count);
        var next = start + (uint)page.Count;
        if (resume != 0) c.Write(resume, next < users.Length ? next : 0u);
        return next < users.Length ? 234u : 0u; // ERROR_MORE_DATA
    }

    private static int UserInfoSize(uint level) => level switch { 0 => 8, 1 => 56, 20 => 32, _ => 0 };

    private static uint WriteUsers(ApiCallContext c, IReadOnlyList<SecurityPrincipal> users, int size, ulong output)
    {
        var security = c.Runtime.Security;
        uint[] flags = size == 8 ? [] : users.Select(user =>
        {
            var account = security.AccountFlags(user.Sid);
            return ((account & 1) << 1) | ((account & 4) << 3) | ((account & 0x10) << 5) |
                ((account & 0x200) << 7) | ((account & 0x400) >> 6);
        }).ToArray();
        var names = users.Select(u => Encoding.Unicode.GetBytes(u.Name + '\0')).ToArray();
        var headers = size * users.Count;
        var block = NetApis.AllocateBlock(c, headers + names.Sum(n => n.Length));
        if (block == 0) return 8;
        var text = block + (ulong)headers;
        for (var i = 0; i < users.Count; i++)
        {
            var entry = block + (ulong)(size * i);
            c.Write(entry, text);
            c.WriteBytes(text, names[i]);
            text += (ulong)names[i].Length;
            if (size == 56)
            {
                c.Write(entry + 20, security.GroupMembership(users[i].Sid).Any(g => g.Sid == "S-1-5-32-544") ? 2u : 1u);
                c.Write(entry + 40, flags[i]);
            }
            else if (size == 32)
            {
                c.Write(entry + 24, flags[i]);
                c.Write(entry + 28, uint.Parse(users[i].Sid.AsSpan(users[i].Sid.LastIndexOf('-') + 1)));
            }
        }
        c.Write(output, block);
        return 0;
    }

    [VirtualApi("netapi32.dll", "NetUserAdd", ApiCategory.Security)]
    private static ulong NetUserAdd(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        if (!CanManage(c)) return Win32Error.AccessDenied;
        if (c.Arg32(1) != 1) return 124;
        if (c.Arg(2) == 0) return Win32Error.InvalidParameter;
        if (c.Arg(3) != 0) c.Write(c.Arg(3), 0u);
        var name = Read(c, c.Read<ulong>(c.Arg(2)));
        if (c.Runtime.Security.FindUser(name) is not null) return 2224;
        if (c.Read<uint>(c.Arg(2) + 20) != 1)
        {
            if (c.Arg(3) != 0) c.Write(c.Arg(3), 4u);
            return Win32Error.InvalidParameter;
        }
        try
        {
            c.Runtime.Security.CreateUser(name, Read(c, c.Read<ulong>(c.Arg(2) + 8)),
                enabled: (c.Read<uint>(c.Arg(2) + 40) & 2) == 0);
            return 0;
        }
        catch (ArgumentException)
        {
            if (c.Arg(3) != 0) c.Write(c.Arg(3), 1u);
            return Win32Error.InvalidParameter;
        }
    }

    [VirtualApi("netapi32.dll", "NetUserDel", ApiCategory.Security)]
    private static ulong NetUserDel(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        if (!CanManage(c)) return Win32Error.AccessDenied;
        try { return c.Runtime.Security.DeleteUser(Read(c, c.Arg(1))) ? 0UL : 2221UL; }
        catch (InvalidOperationException) { return Win32Error.AccessDenied; }
    }

    [VirtualApi("netapi32.dll", "NetUserSetInfo", ApiCategory.Security)]
    private static ulong NetUserSetInfo(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        if (!CanManage(c)) return Win32Error.AccessDenied;
        if (c.Arg(3) == 0) return Win32Error.InvalidParameter;
        if (c.Arg32(2) is not (1003 or 1008)) return 124;
        var name = Read(c, c.Arg(1));
        if (c.Runtime.Security.FindUser(name) is null) return 2221;
        if (c.Arg(4) != 0) c.Write(c.Arg(4), 0u);
        try
        {
            if (c.Arg32(2) == 1003) c.Runtime.Security.SetPassword(name, Read(c, c.Read<ulong>(c.Arg(3))));
            else c.Runtime.Security.SetEnabled(name, (c.Read<uint>(c.Arg(3)) & 2) == 0);
            return 0;
        }
        catch (InvalidOperationException) { return Win32Error.AccessDenied; }
    }

    [VirtualApi("netapi32.dll", "NetLocalGroupAdd", ApiCategory.Security)]
    private static ulong NetLocalGroupAdd(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        if (!CanManage(c)) return Win32Error.AccessDenied;
        if (c.Arg32(1) > 1) return 124;
        if (c.Arg(2) == 0) return Win32Error.InvalidParameter;
        if (c.Arg(3) != 0) c.Write(c.Arg(3), 0u);
        try { c.Runtime.Security.CreateGroup(Read(c, c.Read<ulong>(c.Arg(2)))); return 0; }
        catch (ArgumentException) { return 2223; }
    }

    [VirtualApi("netapi32.dll", "NetLocalGroupAddMembers", ApiCategory.Security)]
    [VirtualApi("netapi32.dll", "NetLocalGroupDelMembers", ApiCategory.Security)]
    private static ulong NetLocalGroupMembers(ApiCallContext c)
    {
        if (!LocalServer(c)) return Win32Error.NotSupported;
        if (!CanManage(c)) return Win32Error.AccessDenied;
        if (c.Arg32(2) != 3) return 124;
        if (c.Arg(3) == 0 && c.Arg32(4) != 0) return Win32Error.InvalidParameter;
        var group = Read(c, c.Arg(1));
        if (!c.Runtime.Security.Groups.Any(g => g.Name.Equals(group, StringComparison.OrdinalIgnoreCase))) return 2220;
        var users = new List<string>();
        for (uint i = 0; i < c.Arg32(4); i++)
        {
            var name = Read(c, c.Read<ulong>(c.Arg(3) + i * 8UL));
            var parts = name.Split('\\', 2);
            if (parts.Length == 2 && !LsaLookupApis.IsLocalAccountDomain(c, parts[0])) return 1387;
            name = parts[^1];
            if (c.Runtime.Security.FindUser(name) is null) return 1387;
            users.Add(name);
        }
        foreach (var user in users) c.Runtime.Security.SetGroupMembership(user, group, c.Name == "NetLocalGroupAddMembers");
        return 0;
    }
}
