using System.Security.AccessControl;
using System.Security.Principal;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;
using AccessRule = ImaginedNT.Core.Security.AccessRule;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ObjectSecurityApis
{
    [VirtualApi("advapi32.dll", "SetSecurityInfo", ApiCategory.Security)]
    [VirtualApi("kernelbase.dll", "SetSecurityInfo", ApiCategory.Security)]
    [VirtualApi("ntmarta.dll", "SetSecurityInfo", ApiCategory.Security)]
    private static ulong SetSecurityInfo(ApiCallContext c)
    {
        var info = c.Arg32(2);
        if (c.Arg32(1) != 4 || info == 0 || (info & ~0x97u) != 0) return Win32Error.InvalidParameter;
        if (!c.Handles.TryGet(c.Arg(0), out var obj) || obj is null) return Win32Error.InvalidHandle;
        var required = ((info & 3) != 0 ? 0x80000u : 0) |
            ((info & 4) != 0 || (info & 0x80) != 0 && !c.Thread.EffectiveToken.IsSystem ? 0x40000u : 0);
        var status = c.Handles.TryGet(c.Arg(0), required, out obj);
        if (status != NtStatus.Success) return (ulong)Win32FromStatus(status);
        if (obj is null) return Win32Error.InvalidHandle;
        try
        {
            var descriptor = obj.NativeSecurityDescriptor is { } bytes
                ? new RawSecurityDescriptor(bytes, 0)
                : new RawSecurityDescriptor(ControlFlags.SelfRelative, null, null, null, null);
            if ((info & 1) != 0) descriptor.Owner = c.Arg(3) == 0 ? null : new SecurityIdentifier(ReadSid(c, c.Arg(3)));
            if ((info & 2) != 0) descriptor.Group = c.Arg(4) == 0 ? null : new SecurityIdentifier(ReadSid(c, c.Arg(4)));
            if ((info & 4) != 0) descriptor.DiscretionaryAcl = ReadAcl(c, c.Arg(5));
            if ((info & (0x10 | 0x80)) != 0) descriptor.SystemAcl = ReadAcl(c, c.Arg(6));
            var control = descriptor.ControlFlags | ControlFlags.SelfRelative;
            if ((info & 4) != 0) control = c.Arg(5) == 0 ? control & ~ControlFlags.DiscretionaryAclPresent : control | ControlFlags.DiscretionaryAclPresent;
            if ((info & (0x10 | 0x80)) != 0) control = c.Arg(6) == 0 ? control & ~ControlFlags.SystemAclPresent : control | ControlFlags.SystemAclPresent;
            descriptor = new RawSecurityDescriptor(control, descriptor.Owner, descriptor.Group,
                descriptor.SystemAcl, descriptor.DiscretionaryAcl);
            var result = new byte[descriptor.BinaryLength];
            descriptor.GetBinaryForm(result, 0);
            obj.NativeSecurityDescriptor = result;
            return Win32Error.Success;
        }
        catch (ArgumentException) { return (ulong)Win32FromStatus(NtStatus.InvalidSecurityDescriptor); }
    }

    private static RawAcl? ReadAcl(ApiCallContext c, ulong address)
    {
        if (address == 0) return null;
        if (!c.Memory.IsReadable(address, 8)) throw new ArgumentException("ACL");
        var size = c.Read<ushort>(address + 2);
        if (size < 8 || !c.Memory.IsReadable(address, size)) throw new ArgumentException("ACL");
        return new RawAcl(c.ReadBytes(address, size), 0);
    }

    [VirtualApi("ntdll.dll", "NtSetSecurityObject", ApiCategory.Security, "ntdll!ZwSetSecurityObject")]
    private static ulong SetSecurity(ApiCallContext c)
    {
        var info = c.Arg32(1);
        if (info == 0 || (info & ~0x17u) != 0) return NtStatus.NotSupported;
        var status = c.Handles.TryGet(c.Arg(0), ((info & 4) != 0 ? 0x40000u : 0) | ((info & 0x13) != 0 ? 0x80000u : 0), out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is null) return NtStatus.InvalidHandle;
        if (!c.Memory.IsReadable(c.Arg(2), 20)) return NtStatus.AccessViolation;
        if (c.Read<byte>(c.Arg(2)) != 1) return NtStatus.InvalidParameter;
        var control = c.Read<ushort>(c.Arg(2) + 2);
        var relative = (control & 0x8000) != 0;
        if (!relative && !c.Memory.IsReadable(c.Arg(2), 40)) return NtStatus.AccessViolation;
        ulong Part(uint offset, uint absoluteOffset)
        {
            if (!relative) return c.Read<ulong>(c.Arg(2) + absoluteOffset);
            var p = c.Read<uint>(c.Arg(2) + offset);
            return p == 0 ? 0 : c.Arg(2) + p;
        }
        try
        {
            if (obj.ObjectType == ObjectType.RegistryKey && info == 4)
                return ImaginedRegistry.SetKeyDacl(c, obj, (control & 4) != 0 ? ReadAcl(c, Part(16, 32)) : null,
                    (ControlFlags)control);
            var owner = (info & 1) != 0 ? ReadSid(c, Part(4, 8)) : null;
            var group = (info & 2) != 0 ? ReadSid(c, Part(8, 16)) : null;
            if (!c.Thread.EffectiveToken.IsSystem && (owner is not null && c.Thread.EffectiveToken.Match(owner) < 0 ||
                group is not null && c.Thread.EffectiveToken.Match(group) < 0))
            {
                c.Runtime.Trace.Warn($"NtSetSecurityObject owner/group rejected: user={c.Thread.EffectiveToken.User.Sid}, " +
                    $"owner='{owner}', group='{group}', info=0x{info:X}, object={obj.TypeName} '{obj.FullPath ?? obj.Name}', caller=0x{c.ReturnAddress:X16}",
                    c.Process.Id, c.Thread.Id);
                return NtStatus.InvalidOwner;
            }
            ResourceSecurity? security = null;
            if ((info & 4) != 0 && (control & 4) != 0 && Part(16, 32) is var acl && acl != 0)
            {
                if (!c.Memory.IsReadable(acl, 8)) return NtStatus.AccessViolation;
                var size = c.Read<ushort>(acl + 2);
                if (size < 8 || !c.Memory.IsReadable(acl, size)) return NtStatus.InvalidParameter;
                var rules = new List<AccessRule>();
                var offset = 8u;
                for (var i = 0; i < c.Read<ushort>(acl + 4); i++)
                {
                    if (offset + 8 > size) return NtStatus.InvalidParameter;
                    var ace = acl + offset;
                    var length = c.Read<ushort>(ace + 2);
                    if (length < 16 || offset + length > size) return NtStatus.InvalidParameter;
                    if (c.Read<byte>(ace) > 1) return NtStatus.NotSupported;
                    {
                        var sidLength = 8 + 4 * c.Read<byte>(ace + 9);
                        if (sidLength > length - 8) return NtStatus.InvalidParameter;
                        var mask = c.Read<uint>(ace + 4);
                        if (obj is DirectoryObject)
                            mask = DirectoryObject.MapAccess(mask);
                        else if ((mask & 0xF0000000) != 0)
                        {
                            if (obj is not EventObject) return NtStatus.NotSupported;
                            mask = (mask & 0x0FFFFFFF) | ((mask & 0x10000000) != 0 ? 0x1F0003u : 0) |
                                ((mask & 0x80000000) != 0 ? 0x20001u : 0) | ((mask & 0x40000000) != 0 ? 0x20002u : 0) |
                                ((mask & 0x20000000) != 0 ? 0x120000u : 0);
                        }
                        rules.Add(new(ReadSid(c, ace + 8), mask, c.Read<byte>(ace) == 0, c.Read<byte>(ace + 1)));
                    }
                    offset += length;
                }
                security = new(rules);
            }
            if ((info & 0x10) != 0)
            {
                if (obj is not DirectoryObject) return NtStatus.NotSupported;
                if (!c.Thread.EffectiveToken.IsSystem && !c.Thread.EffectiveToken.HasPrivilege("SeRelabelPrivilege"))
                    return NtStatus.PrivilegeNotHeld;
                var sacl = (control & 0x10) != 0 ? ReadAcl(c, Part(12, 24)) : null;
                if (sacl is not { Count: 1 } || sacl[0] is not CustomAce label || (byte)label.AceType != 0x11 ||
                    label.GetOpaque() is not { Length: 16 } data)
                    return NtStatus.InvalidParameter;
                var sid = new SecurityIdentifier(data, 4).Value;
                var policy = BitConverter.ToUInt32(data);
                if ((policy & ~7u) != 0 || !sid.StartsWith("S-1-16-", StringComparison.Ordinal) ||
                    !uint.TryParse(sid.AsSpan(7), out var level)) return NtStatus.InvalidParameter;
                obj.IntegrityLevel = level;
                obj.IntegrityPolicy = policy;
            }
            if ((info & 1) != 0) obj.OwnerSid = owner;
            if ((info & 2) != 0) obj.GroupSid = group;
            if ((info & 4) != 0) obj.Security = security;
            return NtStatus.Success;
        }
        catch (ArgumentException) { return NtStatus.InvalidParameter; }
    }

    private static string ReadSid(ApiCallContext c, ulong address)
    {
        if (address == 0 || !c.Memory.IsReadable(address, 8) || c.Read<byte>(address) != 1) throw new ArgumentException("SID");
        var size = 8 + 4 * c.Read<byte>(address + 1);
        if (size > 68 || !c.Memory.IsReadable(address, (uint)size)) throw new ArgumentException("SID");
        return new SecurityIdentifier(c.ReadBytes(address, size), 0).Value;
    }

    [VirtualApi("ntdll.dll", "NtQuerySecurityObject", ApiCategory.Security, "ntdll!ZwQuerySecurityObject")]
    private static ulong QuerySecurity(ApiCallContext c)
    {
        var info = c.Arg32(1);
        if (info == 0 || (info & ~0x97u) != 0) return NtStatus.NotSupported;
        if (!c.Memory.IsWritable(c.Arg(4), 4)) return NtStatus.AccessViolation;
        var status = c.Handles.TryGet(c.Arg(0), 0x20000, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is null) return NtStatus.InvalidHandle;
        RawSecurityDescriptor? native = null;
        if (obj.NativeSecurityDescriptor is { } nativeBytes)
        {
            try { native = new RawSecurityDescriptor(nativeBytes, 0); }
            catch (ArgumentException) { return NtStatus.InvalidSecurityDescriptor; }
        }
        var owner = obj.OwnerSid ?? native?.Owner?.Value;
        var group = obj.GroupSid ?? native?.Group?.Value;
        if (((info & 1) != 0 && owner is null) || ((info & 2) != 0 && group is null))
            return NtStatus.NotSupported;
        RawAcl? acl = null;
        if ((info & 4) != 0 && obj.Security is { } security)
        {
            acl = new RawAcl(2, security.Rules.Count);
            foreach (var rule in security.Rules)
            {
                var sid = rule.Principal == "*" ? "S-1-1-0" : rule.Principal.StartsWith("S-", StringComparison.OrdinalIgnoreCase)
                    ? rule.Principal : c.Runtime.Security.Users.Concat(c.Runtime.Security.Groups)
                        .FirstOrDefault(p => p.Name.Equals(rule.Principal, StringComparison.OrdinalIgnoreCase))?.Sid;
                if (sid is null) return NtStatus.NotSupported;
                acl.InsertAce(acl.Count, new CommonAce((AceFlags)rule.Flags, rule.Allowed ? AceQualifier.AccessAllowed : AceQualifier.AccessDenied,
                    unchecked((int)rule.Access), new SecurityIdentifier(sid), false, null));
            }
        }
        else if ((info & 4) != 0) acl = native?.DiscretionaryAcl;
        RawAcl? sacl = null;
        if ((info & 0x80) != 0 && native?.SystemAcl is { } sourceAcl)
        {
            sacl = new RawAcl(2, sourceAcl.Count);
            foreach (GenericAce ace in sourceAcl)
                if ((byte)ace.AceType == 0x15) sacl.InsertAce(sacl.Count, ace);
        }
        else if ((info & 0x80) != 0) sacl = new RawAcl(2, 0);
        else if ((info & 0x10) != 0)
        {
            var sid = new SecurityIdentifier($"S-1-16-{obj.IntegrityLevel}");
            var label = new byte[4 + sid.BinaryLength];
            BitConverter.TryWriteBytes(label.AsSpan(0, 4), obj.IntegrityPolicy);
            sid.GetBinaryForm(label, 4);
            sacl = new RawAcl(2, 1);
            sacl.InsertAce(0, new CustomAce((AceType)((info & 0x80) != 0 ? 0x15 : 0x11), AceFlags.None, label));
        }
        var flags = ControlFlags.SelfRelative;
        if ((info & 4) != 0) flags |= ControlFlags.DiscretionaryAclPresent;
        if (sacl is not null) flags |= ControlFlags.SystemAclPresent;
        var descriptor = new RawSecurityDescriptor(flags,
            (info & 1) != 0 ? new SecurityIdentifier(owner!) : null,
            (info & 2) != 0 ? new SecurityIdentifier(group!) : null, sacl, acl);
        c.Write(c.Arg(4), (uint)descriptor.BinaryLength);
        if (c.Arg32(3) < descriptor.BinaryLength || c.Arg(2) == 0) return NtStatus.BufferTooSmall;
        if (!c.Memory.IsWritable(c.Arg(2), (ulong)descriptor.BinaryLength)) return NtStatus.AccessViolation;
        var bytes = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes, 0);
        c.WriteBytes(c.Arg(2), bytes);
        return NtStatus.Success;
    }
}
