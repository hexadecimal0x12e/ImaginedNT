using System.Security.Principal;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static class AccessCheckApis
{
    [VirtualApi("ntdll.dll", "NtAccessCheckAndAuditAlarm", ApiCategory.Security, "ntdll!ZwAccessCheckAndAuditAlarm")]
    private static ulong AccessCheckAndAuditAlarm(ApiCallContext c)
    {
        if (c.Arg(4) == 0 || c.Arg(6) == 0 || c.Arg(8) == 0 || c.Arg(9) == 0 || c.Arg(10) == 0 ||
            !c.Memory.IsReadable(c.Arg(4), 20) || !c.Memory.IsReadable(c.Arg(6), 16) ||
            !c.Memory.IsWritable(c.Arg(8), 4) || !c.Memory.IsWritable(c.Arg(9), 4) || !c.Memory.IsWritable(c.Arg(10), 1))
            return NtStatus.InvalidParameter;

        var token = c.Thread.EffectiveToken ?? c.Process.Token;
        var control = c.Read<ushort>(c.Arg(4) + 2);
        var relative = (control & 0x8000) != 0;
        if (!relative && !c.Memory.IsReadable(c.Arg(4), 40)) return NtStatus.AccessViolation;
        var present = (control & 4) != 0;
        var daclOffset = relative ? c.Read<uint>(c.Arg(4) + 16) : c.Read<ulong>(c.Arg(4) + 32);
        uint allowed = !present || daclOffset == 0 ? uint.MaxValue : 0, denied = 0;
        if (daclOffset != 0)
        {
            var acl = relative ? c.Arg(4) + daclOffset : daclOffset;
            if (!c.Memory.IsReadable(acl, 8)) return NtStatus.AccessViolation;
            var aclSize = c.Read<ushort>(acl + 2);
            if (aclSize < 8 || !c.Memory.IsReadable(acl, aclSize)) return NtStatus.InvalidSecurityDescriptor;
            uint offset = 8;
            for (var i = 0; i < c.Read<ushort>(acl + 4); i++)
            {
                if (offset + 8 > aclSize) return NtStatus.InvalidSecurityDescriptor;
                var ace = acl + offset;
                var type = c.Read<byte>(ace);
                var size = c.Read<ushort>(ace + 2);
                if (size < 16 || offset + size > aclSize) return NtStatus.InvalidSecurityDescriptor;
                if (type is 0 or 1 && (c.Read<byte>(ace + 1) & 8) == 0)
                {
                    var sid = ace + 8;
                    if (!c.Memory.IsReadable(sid, 8)) return NtStatus.AccessViolation;
                    var sidSize = 8u + 4u * c.Read<byte>(sid + 1);
                    if (sidSize > size - 8 || !c.Memory.IsReadable(sid, sidSize)) return NtStatus.InvalidSecurityDescriptor;
                    if (Matches(token, new SecurityIdentifier(c.ReadBytes(sid, checked((int)sidSize)), 0).Value))
                    {
                        var mask = MapGeneric(c.Read<uint>(ace + 4), c.Arg(6), c);
                        if (type == 1) denied |= mask & ~allowed;
                        else allowed |= mask & ~(allowed | denied);
                    }
                }
                else if (type is not (0 or 1)) return NtStatus.NotSupported;
                offset += size;
            }
        }

        var desired = c.Arg32(5);
        var maximum = (desired & 0x02000000) != 0;
        desired = MapGeneric(desired & ~0x02000000u, c.Arg(6), c);
        allowed &= ~denied;
        var granted = maximum ? allowed : desired & allowed;
        var success = (desired & ~allowed) == 0 && (!maximum || granted != 0);
        c.Write(c.Arg(8), granted);
        c.Write(c.Arg(9), success ? NtStatus.Success : NtStatus.AccessDenied);
        c.Write(c.Arg(10), (byte)0);
        c.Runtime.Trace.Emit(ImaginedNT.Core.Diagnostics.TraceKind.Security,
            $"NtAccessCheckAndAuditAlarm user={token.User.Sid}, object={ReadUnicodeString(c, c.Arg(3))}, " +
            $"desired=0x{desired:X}, granted=0x{granted:X}, status={(success ? "success" : "denied")}",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("advapi32.dll", "AccessCheck", ApiCategory.Security)]
    [VirtualApi("kernelbase.dll", "AccessCheck", ApiCategory.Security)]
    private static ulong Check(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || c.Arg(1) == 0 || c.Arg(3) == 0 || c.Arg(5) == 0 || c.Arg(6) == 0 || c.Arg(7) == 0 ||
            !c.Memory.IsReadable(c.Arg(0), 20) || !c.Memory.IsReadable(c.Arg(3), 16) ||
            !c.Memory.IsWritable(c.Arg(5), 4) || !c.Memory.IsWritable(c.Arg(6), 4) || !c.Memory.IsWritable(c.Arg(7), 4))
            return Fail(c, Win32Error.InvalidParameter);

        var token = ResolveToken(c);
        if (token is null)
            return Fail(c, Win32Error.InvalidHandle);

        var descriptor = c.Arg(0);
        var control = c.Read<ushort>(descriptor + 2);
        var relative = (control & 0x8000) != 0;
        if (!relative && !c.Memory.IsReadable(descriptor, 40)) return Fail(c, Win32Error.InvalidParameter);
        var daclPresent = (control & 4) != 0;
        var daclOffset = relative ? c.Read<uint>(descriptor + 16) : c.Read<ulong>(descriptor + 32);
        var desired = c.Arg32(2);
        var maximum = (desired & 0x02000000) != 0;
        desired = MapGeneric(desired & ~0x02000000u, c.Arg(3), c);
        uint allowed = 0, denied = 0;

        if (!daclPresent || daclOffset == 0) allowed = uint.MaxValue;
        else
        {
            var acl = relative ? descriptor + daclOffset : daclOffset;
            if (!c.Memory.IsReadable(acl, 8)) return Fail(c, Win32Error.InvalidParameter);
            var aclSize = c.Read<ushort>(acl + 2);
            if (aclSize < 8 || !c.Memory.IsReadable(acl, aclSize)) return Fail(c, Win32Error.InvalidParameter);
            uint offset = 8;
            for (var i = 0; i < c.Read<ushort>(acl + 4); i++)
            {
                if (offset + 8 > aclSize) return Fail(c, Win32Error.InvalidParameter);
                var ace = acl + offset;
                var type = c.Read<byte>(ace);
                var flags = c.Read<byte>(ace + 1);
                var size = c.Read<ushort>(ace + 2);
                if (size < 16 || offset + size > aclSize) return Fail(c, Win32Error.InvalidParameter);
                if (type is 0 or 1 && (flags & 8) == 0)
                {
                    var sid = ace + 8;
                    if (!c.Memory.IsReadable(sid, 8)) return Fail(c, Win32Error.InvalidParameter);
                    var sidSize = 8u + 4u * c.Read<byte>(sid + 1);
                    if (sidSize > size - 8 || !c.Memory.IsReadable(sid, sidSize)) return Fail(c, Win32Error.InvalidParameter);
                    var principal = new SecurityIdentifier(c.ReadBytes(sid, checked((int)sidSize)), 0).Value;
                    if (Matches(token, principal))
                    {
                        var mask = MapGeneric(c.Read<uint>(ace + 4), c.Arg(3), c);
                        if (type == 1) denied |= mask & ~allowed;
                        else allowed |= mask & ~(allowed | denied);
                    }
                }
                else if (type is not (0 or 1)) return Fail(c, Win32Error.NotSupported);
                offset += size;
            }
        }

        allowed &= ~denied;
        var granted = maximum ? allowed : desired & allowed;
        var accessStatus = (desired & ~allowed) == 0 && (!maximum || granted != 0);
        if (c.Arg(4) != 0)
        {
            if (c.Read<uint>(c.Arg(5)) < 8) return Fail(c, 122);
            if (!c.Memory.IsWritable(c.Arg(4), 8)) return Fail(c, Win32Error.InvalidParameter);
            c.Write(c.Arg(4), 0u);
            c.Write(c.Arg(4) + 4, 0u);
        }
        if (!accessStatus) granted = 0;
        c.Write(c.Arg(6), granted);
        c.Write(c.Arg(7), accessStatus ? 1u : 0u);
        c.Runtime.Trace.Emit(ImaginedNT.Core.Diagnostics.TraceKind.Security,
            $"AccessCheck user={token.User.Sid}, desired=0x{desired:X}, granted=0x{granted:X}, status={(accessStatus ? "success" : "denied")}",
            c.Process.Id, c.Thread.Id);
        return 1;
    }

    private static AccessToken? ResolveToken(ApiCallContext c)
    {
        var handle = unchecked((long)c.Arg(1));
        if (handle == -4) return c.Process.Token;
        if (handle == -5) return c.Thread.ImpersonationToken;
        if (handle == -6) return c.Thread.EffectiveToken;
        return c.Handles.TryGet(c.Arg(1), 8, out var obj) == NtStatus.Success && obj is TokenObject token
            ? token.Token : null;
    }

    private static string ReadUnicodeString(ApiCallContext c, ulong address)
    {
        if (address == 0 || !c.Memory.IsReadable(address, 16)) return "";
        var length = c.Read<ushort>(address);
        var buffer = c.Read<ulong>(address + 8);
        return length == 0 || (length & 1) != 0 || !c.Memory.IsReadable(buffer, length)
            ? "" : System.Text.Encoding.Unicode.GetString(c.ReadBytes(buffer, length));
    }

    private static bool Matches(AccessToken token, string sid) => sid == "S-1-1-0" || sid == "S-1-5-11"
        ? token.User.Sid != "S-1-5-7" : token.Match(sid) >= 0;

    private static uint MapGeneric(uint access, ulong mapping, ApiCallContext c)
    {
        if ((access & 0x80000000) != 0) access = (access & ~0x80000000u) | c.Read<uint>(mapping);
        if ((access & 0x40000000) != 0) access = (access & ~0x40000000u) | c.Read<uint>(mapping + 4);
        if ((access & 0x20000000) != 0) access = (access & ~0x20000000u) | c.Read<uint>(mapping + 8);
        if ((access & 0x10000000) != 0) access = (access & ~0x10000000u) | c.Read<uint>(mapping + 12);
        return access;
    }

    private static ulong Fail(ApiCallContext c, int error)
    {
        c.SetLastError(error);
        return 0;
    }
}
