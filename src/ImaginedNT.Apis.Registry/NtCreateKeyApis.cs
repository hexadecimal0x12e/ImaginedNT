using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static partial class ImaginedRegistry
{
    private static ulong NtCreateRegistryKey(ApiCallContext c, RegistryKeyObject parent, string path,
        uint access, ulong securityDescriptor, bool inherit)
    {
        if ((c.Arg32(5) & ~1u) != 0) return NtStatus.NotSupported;
        if (c.Arg(6) != 0 && !c.Memory.IsWritable(c.Arg(6), 4)) return NtStatus.AccessViolation;
        var className = "";
        if (c.Arg(4) != 0)
        {
            var length = c.Read<ushort>(c.Arg(4));
            var buffer = c.Read<ulong>(c.Arg(4) + 8);
            if ((length & 1) != 0 || length > 510) return NtStatus.InvalidParameter;
            if (length != 0 && !c.Memory.IsReadable(buffer, length)) return NtStatus.AccessViolation;
            if (length != 0) className = Encoding.Unicode.GetString(c.ReadBytes(buffer, length));
        }

        var error = RegistryOperation(c, () =>
        {
            // 先读取并校验安全描述符，避免失败后留下新建的键。
            var descriptor = securityDescriptor == 0 ? null : ReadCreateKeyDescriptor(c, securityDescriptor);
            ResourceSecurity? permissions = null;
            if (descriptor?.DiscretionaryAcl is { } acl)
            {
                var rules = new List<ImaginedNT.Core.Security.AccessRule>();
                foreach (var entry in acl)
                {
                    if (entry is not CommonAce ace || ace.IsCallback ||
                        ace.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))
                        return Win32Error.NotSupported;
                    var mask = unchecked((uint)ace.AccessMask);
                    if (NormalizeAccess(ref mask) != 0) return Win32Error.InvalidParameter;
                    ace.AccessMask = unchecked((int)mask);
                    rules.Add(new(ace.SecurityIdentifier.Value, mask, ace.AceQualifier == AceQualifier.AccessAllowed, (byte)ace.AceFlags));
                }
                permissions = new(rules);
            }
            lock (parent.Store.Gate)
            {
                if (parent.Key.Deleted) return KeyDeleted;
                if (RegistryKeyPolicy.IsHidden(parent.Path + "\\" + path)) return Win32Error.FileNotFound;
                var key = RegistryStore.Find(parent.Key, path);
                var created = false;
                if (key is null)
                {
                    var token = c.Thread.EffectiveToken;
                    if (!c.Process.FileSystem.AllowWrites || parent.Key.Hive.ReadOnly ||
                        !CanAccessKey(c, parent, CreateSubKey) || !CanCreateSubKey(parent.Key, token))
                        return Win32Error.AccessDenied;
                    key = parent.Store.Create(parent.Key, path, className, out created,
                        volatileKey: (c.Arg32(5) & 1) != 0, canCreate: p => CanCreateSubKey(p, token));
                    if (created && descriptor is not null)
                    {
                        var bytes = new byte[descriptor.BinaryLength];
                        descriptor.GetBinaryForm(bytes, 0);
                        parent.Store.SetDacl(key, bytes, permissions);
                    }
                }
                if (key.Hive.ReadOnly && (access & (SetValue | CreateSubKey | Delete | 0x000C0020)) != 0)
                    return Win32Error.AccessDenied;
                var handle = NewHandle(c, parent, key, path, access, inherit);
                if (handle == 0) return Win32Error.AccessDenied;
                try
                {
                    c.Write(c.Arg(0), handle);
                    c.WriteUInt32IfNotNull(c.Arg(6), created ? 1u : 2u);
                }
                catch { c.Handles.Close(handle); throw; }
                if (c.Runtime.Options.MatchesTraceCommand(c.Process))
                    c.Runtime.Trace.Info($"registry create: path='{parent.Path}\\{path}', created={created}, access=0x{access:X8}",
                        c.Process.Id, c.Thread.Id);
                return 0;
            }
        });
        return error switch
        {
            KeyDeleted => 0xC000017Cu,
            Win32Error.NotSupported => NtStatus.NotSupported,
            _ => NtStatus.FromWin32((int)error)
        };
    }

    private static RawSecurityDescriptor ReadCreateKeyDescriptor(ApiCallContext c, ulong address)
    {
        if (c.Read<byte>(address) != 1) throw new ArgumentException("Invalid security descriptor revision");
        var control = (ControlFlags)c.Read<ushort>(address + 2);
        ulong Part(uint relativeOffset, uint absoluteOffset)
        {
            if ((control & ControlFlags.SelfRelative) == 0) return c.Read<ulong>(address + absoluteOffset);
            var offset = c.Read<uint>(address + relativeOffset);
            return offset == 0 ? 0 : address + offset;
        }
        SecurityIdentifier? Sid(ulong p) => p == 0 ? null : new(c.ReadBytes(p, 8 + 4 * c.Read<byte>(p + 1)), 0);
        RawAcl? Acl(ulong p)
        {
            if (p == 0) return null;
            var length = c.Read<ushort>(p + 2);
            if (length < 8) throw new ArgumentException("Invalid security descriptor ACL");
            return new(c.ReadBytes(p, length), 0);
        }
        return new(control | ControlFlags.SelfRelative, Sid(Part(4, 8)), Sid(Part(8, 16)),
            (control & ControlFlags.SystemAclPresent) != 0 ? Acl(Part(12, 24)) : null,
            (control & ControlFlags.DiscretionaryAclPresent) != 0 ? Acl(Part(16, 32)) : null);
    }
}
