using System.Security.Principal;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static class NtAccessCheckApis
{
    private const uint MaximumAllowed = 0x02000000;

    [VirtualApi("ntdll.dll", "NtAccessCheck", ApiCategory.Security, "ntdll!ZwAccessCheck")]
    private static ulong AccessCheck(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || c.Arg(1) == 0 || c.Arg(3) == 0 || c.Arg(5) == 0 || c.Arg(6) == 0 || c.Arg(7) == 0)
            return NtStatus.InvalidParameter;
        if (!c.Memory.IsReadable(c.Arg(0), 20) || !c.Memory.IsReadable(c.Arg(3), 16) ||
            !c.Memory.IsReadable(c.Arg(5), 4) || !c.Memory.IsWritable(c.Arg(6), 4) || !c.Memory.IsWritable(c.Arg(7), 4))
            return NtStatus.AccessViolation;

        AccessToken? token = ResolveToken(c);
        if (token is null) return NtStatus.InvalidHandle;
        var descriptor = c.Arg(0);
        if (c.Read<byte>(descriptor) != 1) return NtStatus.InvalidSecurityDescriptor;
        var control = c.Read<ushort>(descriptor + 2);
        var selfRelative = (control & 0x8000) != 0;
        if (!selfRelative && !c.Memory.IsReadable(descriptor, 40)) return NtStatus.AccessViolation;
        ulong acl = 0;
        if ((control & 4) != 0)
        {
            if (selfRelative)
            {
                var offset = c.Read<uint>(descriptor + 16);
                if (offset != 0) acl = descriptor + offset;
            }
            else acl = c.Read<ulong>(descriptor + 32);
        }
        var desired = c.Arg32(2);
        var maximum = (desired & MaximumAllowed) != 0;
        var explicitAccess = MapGeneric(desired & ~MaximumAllowed, c, c.Arg(3));
        uint allowed = 0, denied = 0;
        var daclAces = new List<string>();

        if (acl == 0)
        {
            allowed = uint.MaxValue;
        }
        else
        {
            if (!c.Memory.IsReadable(acl, 8)) return NtStatus.AccessViolation;
            var aclSize = c.Read<ushort>(acl + 2);
            if (aclSize < 8 || !c.Memory.IsReadable(acl, aclSize)) return NtStatus.InvalidSecurityDescriptor;
            uint offset = 8;
            for (var i = 0; i < c.Read<ushort>(acl + 4); i++)
            {
                if (offset + 8 > aclSize) return NtStatus.InvalidSecurityDescriptor;
                var ace = acl + offset;
                var type = c.Read<byte>(ace);
                var flags = c.Read<byte>(ace + 1);
                var size = c.Read<ushort>(ace + 2);
                if (size < 16 || offset + size > aclSize) return NtStatus.InvalidSecurityDescriptor;
                if (type is 0 or 1 && (flags & 8) == 0)
                {
                    var sid = ace + 8;
                    if (!c.Memory.IsReadable(sid, 8)) return NtStatus.AccessViolation;
                    var sidSize = 8u + 4u * c.Read<byte>(sid + 1);
                    if (sidSize > size - 8 || !c.Memory.IsReadable(sid, sidSize)) return NtStatus.InvalidSecurityDescriptor;
                    var sidValue = new SecurityIdentifier(c.ReadBytes(sid, checked((int)sidSize)), 0).Value;
                    if (MatchesToken(c, token, sidValue))
                    {
                        var mask = MapGeneric(c.Read<uint>(ace + 4), c, c.Arg(3));
                        daclAces.Add($"{type}:{sidValue}:0x{mask:X}");
                        if (type == 1) denied |= mask & ~allowed;
                        else allowed |= mask & ~(allowed | denied);
                    }
                }
                else if (type is 5 or 6) return NtStatus.NotSupported;
                offset += size;
            }
        }

        var granted = maximum ? allowed | explicitAccess : explicitAccess & allowed;
        var accessStatus = (explicitAccess & ~allowed) == 0 && (!maximum || granted != 0)
            ? NtStatus.Success : NtStatus.AccessDenied;

        var privilegeLength = c.Read<uint>(c.Arg(5));
        c.Write(c.Arg(5), 4u);
        if (c.Arg(4) != 0 && privilegeLength < 4) return NtStatus.BufferTooSmall;
        if (c.Arg(4) != 0)
        {
            if (!c.Memory.IsWritable(c.Arg(4), 4)) return NtStatus.AccessViolation;
            c.Write(c.Arg(4), 0u);
        }
        c.Write(c.Arg(6), granted);
        c.Write(c.Arg(7), accessStatus);
        if (accessStatus != NtStatus.Success)
            c.Runtime.Trace.Emit(TraceKind.Security,
                $"NtAccessCheck user={token.User.Sid}, desired=0x{desired:X}, owner={ReadOwnerSid(c, descriptor, selfRelative)}, granted=0x{granted:X}, dacl=[{string.Join(';', daclAces)}], status=0x{accessStatus:X8}",
                c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    private static AccessToken? ResolveToken(ApiCallContext c)
    {
        var handle = unchecked((long)c.Arg(1));
        if (handle == -4) return c.Process.Token;
        if (handle == -5) return c.Thread.ImpersonationToken;
        if (handle == -6) return c.Thread.EffectiveToken;
        if (c.Handles.TryGet(c.Arg(1), 8u, out var obj) == NtStatus.Success && obj is TokenObject token) return token.Token;
        return null;
    }

    private static bool MatchesToken(ApiCallContext c, AccessToken token, string? sid)
    {
        if (sid is null) return false;
        if (sid is "S-1-1-0" or "S-1-5-11") return token.User.Sid != "S-1-5-7";
        return token.Match(sid) >= 0;
    }

    private static uint MapGeneric(uint access, ApiCallContext c, ulong mapping)
    {
        if ((access & 0x80000000) != 0) access = (access & ~0x80000000u) | c.Read<uint>(mapping);
        if ((access & 0x40000000) != 0) access = (access & ~0x40000000u) | c.Read<uint>(mapping + 4);
        if ((access & 0x20000000) != 0) access = (access & ~0x20000000u) | c.Read<uint>(mapping + 8);
        if ((access & 0x10000000) != 0) access = (access & ~0x10000000u) | c.Read<uint>(mapping + 12);
        return access;
    }

    private static string? ReadOwnerSid(ApiCallContext c, ulong descriptor, bool selfRelative)
    {
        var owner = selfRelative ? c.Read<uint>(descriptor + 4) : c.Read<ulong>(descriptor + 8);
        if (owner == 0) return null;
        var sid = selfRelative ? descriptor + owner : owner;
        if (!c.Memory.IsReadable(sid, 8)) return null;
        var size = 8 + c.Read<byte>(sid + 1) * 4;
        return size <= 68 && c.Memory.IsReadable(sid, checked((ulong)size))
            ? new SecurityIdentifier(c.ReadBytes(sid, checked((int)size)), 0).Value
            : null;
    }
}
