using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;

namespace ImaginedNT.Core.Runtime;

public static class DirectoryObjectApis
{
    [VirtualApi("ntdll.dll", "NtOpenDirectoryObject", ApiCategory.Object, "ntdll!ZwOpenDirectoryObject")]
    [VirtualApi("ntdll.dll", "NtCreateDirectoryObject", ApiCategory.Object, "ntdll!ZwCreateDirectoryObject")]
    private static ulong Directory(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var a = c.ReadObjectAttributes(c.Arg(2));
        if (a.Length != 48 || string.IsNullOrEmpty(a.Name)) return NtStatus.InvalidParameter;
        if (a.RootDirectory != 0)
        {
            var status = c.Handles.TryGet(a.RootDirectory, 2, out var root);
            if (status != NtStatus.Success) return status;
            if (root is not DirectoryObject) return NtStatus.ObjectTypeMismatch;
        }
        var access = c.Arg32(1);
        if ((access & (NtAccess.GenericAll | NtAccess.MaximumAllowed)) != 0) access = 0xF000F;
        if ((access & NtAccess.GenericRead) != 0) access = (access & ~NtAccess.GenericRead) | 0x20003;
        if ((access & NtAccess.GenericWrite) != 0) access = (access & ~NtAccess.GenericWrite) | 0x2000C;
        if ((access & NtAccess.GenericExecute) != 0) access = (access & ~NtAccess.GenericExecute) | 0x20002;
        if ((access & ~0xF000Fu) != 0) return NtStatus.AccessDenied;
        var obj = c.ObjectManager.Open(a.FullPath!);
        if (c.Name == "NtCreateDirectoryObject")
        {
            if (a.SecurityDescriptor != 0) return NtStatus.NotSupported;
            if (!c.Thread.EffectiveToken.IsSystem) return NtStatus.AccessDenied;
            if (obj is not null && (a.Attributes & 0x80) == 0) return NtStatus.ObjectNameCollision;
            obj ??= c.ObjectManager.EnsureDirectory(a.FullPath!);
        }
        if (obj is null) return NtStatus.ObjectNameNotFound;
        if (obj is not DirectoryObject) return NtStatus.ObjectTypeMismatch;
        if (obj.Security is { } security && !security.Allows(c.Thread.EffectiveToken, access)) return NtStatus.AccessDenied;
        c.Write(c.Arg(0), c.Handles.Create(obj, access, inheritable: (a.Attributes & 2) != 0));
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQueryDirectoryObject", ApiCategory.Object, "ntdll!ZwQueryDirectoryObject")]
    private static ulong QueryDirectory(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not DirectoryObject directory) return NtStatus.ObjectTypeMismatch;
        if (!c.Memory.IsReadable(c.Arg(5), 4) || !c.Memory.IsWritable(c.Arg(5), 4) ||
            c.Arg(6) != 0 && !c.Memory.IsWritable(c.Arg(6), 4)) return NtStatus.AccessViolation;
        var start = c.ArgBool(4) ? 0 : c.Read<uint>(c.Arg(5));
        var entries = c.ObjectManager.Enumerate().Where(e => e.Path != "\\" &&
            ObjectManager.GetParent(e.Path).Equals(directory.FullPath, StringComparison.OrdinalIgnoreCase))
            .OrderBy(e => e.Path, StringComparer.OrdinalIgnoreCase).ToArray();
        if (start >= entries.Length)
        {
            if (c.Arg(6) != 0) c.Write(c.Arg(6), 0u);
            if (c.ArgBool(4)) c.Write(c.Arg(5), 0u);
            return 0x8000001A;
        }
        var strings = new List<(byte[] Name, byte[] Type)>();
        uint required = 32, nextRequired = 32;
        for (var i = (int)start; i < entries.Length; i++)
        {
            var name = Encoding.Unicode.GetBytes(ObjectManager.GetName(entries[i].Path) + '\0');
            var type = Encoding.Unicode.GetBytes(entries[i].Object.TypeName + '\0');
            if (name.Length > ushort.MaxValue || type.Length > ushort.MaxValue) return NtStatus.ObjectNameTooLong;
            nextRequired = checked(required + 32 + (uint)name.Length + (uint)type.Length);
            if (nextRequired > c.Arg32(2)) break;
            strings.Add((name, type));
            required = nextRequired;
            if (c.ArgBool(3)) break;
        }
        if (c.Arg(6) != 0) c.Write(c.Arg(6), strings.Count == 0 ? nextRequired : required);
        if (strings.Count == 0) return c.ArgBool(3) ? NtStatus.BufferTooSmall : NtStatus.MoreEntries;
        if (!c.Memory.IsWritable(c.Arg(1), required)) return NtStatus.AccessViolation;
        c.WriteBytes(c.Arg(1), new byte[(strings.Count + 1) * 32]);
        var text = c.Arg(1) + (ulong)(strings.Count + 1) * 32;
        for (var i = 0; i < strings.Count; i++)
        {
            var entry = c.Arg(1) + (ulong)i * 32;
            foreach (var bytes in new[] { strings[i].Name, strings[i].Type })
            {
                c.Write(entry, (ushort)(bytes.Length - 2));
                c.Write(entry + 2, (ushort)bytes.Length);
                c.Write(entry + 8, text);
                c.WriteBytes(text, bytes);
                text += (ulong)bytes.Length;
                entry += 16;
            }
        }
        c.Write(c.Arg(5), start + (uint)strings.Count);
        return c.ArgBool(3) || start + strings.Count == entries.Length ? NtStatus.Success : NtStatus.MoreEntries;
    }
}
