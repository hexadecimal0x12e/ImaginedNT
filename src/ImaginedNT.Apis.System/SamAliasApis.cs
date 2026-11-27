using System.Security.Principal;
using System.Text;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static partial class SamLibApis
{
    private const uint StatusNoSuchAlias = 0xC0000151;

    [VirtualApi("samlib.dll", "SamAddMemberToAlias", ApiCategory.Security)]
    [VirtualApi("samlib.dll", "SamRemoveMemberFromAlias", ApiCategory.Security)]
    [VirtualApi("samlib.dll", "SamAddMultipleMembersToAlias", ApiCategory.Security)]
    [VirtualApi("samlib.dll", "SamRemoveMultipleMembersFromAlias", ApiCategory.Security)]
    private static ulong ChangeAliasMembers(ApiCallContext c)
    {
        var add = c.Name.StartsWith("SamAdd", StringComparison.Ordinal);
        var status = GetAlias(c, add ? 1u : 2u, out var alias);
        if (status != NtStatus.Success) return status;
        if (!c.Process.FileSystem.AllowWrites ||
            !c.Thread.EffectiveToken.IsSystem && c.Thread.EffectiveToken.Match("S-1-5-32-544") < 0)
            return NtStatus.AccessDenied;
        if (!TryGetHandle(c, c.Arg(0), Kind.Alias, out var sid)) return NtStatus.InvalidHandle;
        var multiple = c.Name.Contains("Multiple", StringComparison.Ordinal);
        var count = multiple ? c.Arg32(2) : 1;
        if (count > 1024 || multiple && count != 0 && !c.Memory.IsReadable(c.Arg(1), count * 8UL))
            return NtStatus.InvalidParameter;
        var members = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0u; i < count; i++)
        {
            var member = LsaLookupApis.TryFormatSid(c, multiple ? c.Read<ulong>(c.Arg(1) + i * 8UL) : c.Arg(1));
            if (member is null) return NtStatus.InvalidParameter;
            if (!multiple && alias.Members.Contains(member, StringComparer.OrdinalIgnoreCase) == add)
                return add ? 0xC0000153u : 0xC0000152u;
            members.Add(member);
        }
        try
        {
            foreach (var member in members) c.Runtime.Security.SetAliasMembership(sid, member, add);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            c.Runtime.Trace.Error($"{c.Name}: alias membership update failed: {ex}", c.Process.Id, c.Thread.Id);
            return ex switch
            {
                UnauthorizedAccessException => NtStatus.AccessDenied,
                ArgumentException => NtStatus.InvalidParameter,
                NotSupportedException => NtStatus.NotSupported,
                _ => 0xC000014Cu
            };
        }
        Trace(c, $"{c.Name}(sid={sid}, count={members.Count}) -> STATUS_SUCCESS");
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamOpenAlias", ApiCategory.Security)]
    private static ulong SamOpenAlias(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(3), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(3), 0UL);
        if (!TryGetHandle(c, c.Arg(0), Kind.Domain, out var domain)) return NtStatus.InvalidHandle;
        var sid = $"{domain}-{c.Arg32(2)}";
        if (c.Runtime.Security.GetAliasInformation(sid) is null) return StatusNoSuchAlias;
        var access = c.Arg32(1);
        if ((access & 0x12000000) != 0) access = (access & ~0x12000000u) | 0xF001F;
        if ((access & 0x80000000) != 0) access = (access & ~0x80000000u) | 0x20004;
        if ((access & 0x40000000) != 0) access = (access & ~0x40000000u) | 0x20013;
        if ((access & 0x20000000) != 0) access = (access & ~0x20000000u) | 0x20008;
        if ((access & ~0xF001Fu) != 0) return NtStatus.AccessDenied;
        var handle = NewHandle(c, Kind.Alias, sid, access);
        try { c.Write(c.Arg(3), handle); }
        catch
        {
            lock (StateFor(c)) StateFor(c).Handles.Remove(handle);
            throw;
        }
        Trace(c, $"SamOpenAlias(sid={sid}, access=0x{access:X}) -> handle=0x{handle:X}");
        return NtStatus.Success;
    }

    private static uint GetAlias(ApiCallContext c, uint access,
        out (string Name, string Comment, string[] Members) alias)
    {
        alias = default;
        var state = StateFor(c);
        string sid;
        lock (state)
        {
            if (!state.Handles.TryGetValue(c.Arg(0), out var entry) ||
                entry.ProcessId != c.Process.Id || entry.Kind != Kind.Alias) return NtStatus.InvalidHandle;
            if ((entry.Access & access) != access) return NtStatus.AccessDenied;
            sid = entry.User;
        }
        if (c.Runtime.Security.GetAliasInformation(sid) is not { } info) return StatusNoSuchAlias;
        alias = info;
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamGetMembersInAlias", ApiCategory.Security)]
    private static ulong SamGetMembersInAlias(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(1), 8) || !c.Memory.IsWritable(c.Arg(2), 4)) return NtStatus.AccessViolation;
        c.Write(c.Arg(1), 0UL);
        c.Write(c.Arg(2), 0u);
        var status = GetAlias(c, 4, out var alias);
        if (status != NtStatus.Success) return status;
        if (alias.Members.Length == 0) return NtStatus.Success;
        var sids = alias.Members.Select(s => new SecurityIdentifier(s)).ToArray();
        var block = AllocateBlock(c, checked(sids.Length * 8 + sids.Sum(s => s.BinaryLength)));
        if (block == 0) return NtStatus.NoMemory;
        try
        {
            var text = block + (ulong)sids.Length * 8;
            for (var i = 0; i < sids.Length; i++)
            {
                var bytes = new byte[sids[i].BinaryLength];
                sids[i].GetBinaryForm(bytes, 0);
                c.Write(block + (ulong)i * 8, text);
                c.WriteBytes(text, bytes);
                text += (ulong)bytes.Length;
            }
            c.Write(c.Arg(1), block);
            c.Write(c.Arg(2), (uint)sids.Length);
        }
        catch { FreeBlock(c, block); throw; }
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamQueryInformationAlias", ApiCategory.Security)]
    private static ulong SamQueryInformationAlias(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(2), 0UL);
        var status = GetAlias(c, 8, out var alias);
        if (status != NtStatus.Success) return status;
        var info = c.Arg32(1);
        if (info is not (1 or 2 or 3)) return StatusInvalidInfoClass;
        var name = info == 3 ? alias.Comment : alias.Name;
        var header = info == 1 ? 40 : 16;
        var block = AllocateBlock(c, checked(header + Encoding.Unicode.GetByteCount(name) + 2 +
            (info == 1 ? Encoding.Unicode.GetByteCount(alias.Comment) + 2 : 0)));
        if (block == 0) return NtStatus.NoMemory;
        try
        {
            var end = AppendString(c, block + (ulong)header, name);
            WriteUnicodeString(c, block, block + (ulong)header, Encoding.Unicode.GetByteCount(name));
            if (info == 1)
            {
                c.Write(block + 16, (uint)alias.Members.Length);
                AppendString(c, end, alias.Comment);
                WriteUnicodeString(c, block + 24, end, Encoding.Unicode.GetByteCount(alias.Comment));
            }
            c.Write(c.Arg(2), block);
        }
        catch { FreeBlock(c, block); throw; }
        return NtStatus.Success;
    }
}
