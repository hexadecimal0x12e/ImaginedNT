using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static partial class ImaginedRegistry
{
    private const uint QueryValue = 0x0001;
    private const uint SetValue = 0x0002;
    private const uint CreateSubKey = 0x0004;
    private const uint EnumerateSubKeys = 0x0008;
    private const uint Delete = 0x00010000;
    private const uint KeyRead = 0x00020019;
    private const uint KeyAllAccess = 0x000F003F;
    private const uint MoreData = 234;
    private const uint NoMoreItems = 259;
    private const uint KeyDeleted = 1018;
    private static readonly Lazy<Encoding> Ansi = new(() =>
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        return Encoding.GetEncoding((int)GetACP());
    });

    [DllImport("kernel32.dll")]
    private static extern uint GetACP();

    private sealed class RegistryKeyObject : NtObject
    {
        public RegistryStore Store { get; }
        public RegistryKeyData Key { get; }
        public string Path { get; }
        internal List<RegistryNotification> Notifications { get; } = new();
        private readonly bool _tracked;

        internal RegistryKeyObject(RegistryStore store, RegistryKeyData key, string path, bool tracked = true)
        {
            Store = store;
            Key = key;
            Path = path;
            _tracked = tracked;
            if (tracked) store.AcquireKey(key);
        }

        public override ObjectType ObjectType => ObjectType.RegistryKey;
        public override string? Info => Path;
        public override byte[]? NativeSecurityDescriptor
        {
            get => Key.SecurityDescriptor;
            set => Key.SecurityDescriptor = value;
        }
        protected override void OnDispose()
        {
            lock (Store.Gate)
                foreach (var notification in Notifications.ToArray()) notification.Complete(0x10B);
            if (_tracked) Store.ReleaseKey(Key);
        }
    }

    private static RegistryStore GetStore(ImaginedRuntime runtime, string sandboxRoot) =>
        RegistryStore.Get(runtime, sandboxRoot);

    public static RegistryKeySnapshot? GetSnapshot(ImaginedRuntime runtime, string sandboxRoot, string path)
    {
        if (RegistryKeyPolicy.IsHidden(path)) return null;
        var parts = path.Split('\\', 2, StringSplitOptions.RemoveEmptyEntries);
        var root = RegistryStore.RootNames.FirstOrDefault(p =>
            string.Equals(p.Value, parts.FirstOrDefault(), StringComparison.OrdinalIgnoreCase));
        if (root.Value is null) return null;
        var store = GetStore(runtime, sandboxRoot);
        lock (store.Gate)
        {
            var key = RegistryStore.Find(store.Root(root.Key, runtime.PrimaryProcess?.Token.User.Sid), parts.Length > 1 ? parts[1] : "");
            if (key is null) return null;
            return new(path, key.SubKeys.Keys.Order(StringComparer.OrdinalIgnoreCase).ToArray(),
                key.Values.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
                    .Select(p => new RegistryValueSnapshot(p.Key, p.Value.Type, p.Value.Data.ToArray())).ToArray());
        }
    }

    private static bool IsRoot(ulong handle) =>
        (handle == (uint)handle || handle == unchecked((ulong)(long)(int)handle)) &&
        RegistryStore.RootNames.ContainsKey((uint)handle);

    private static ulong RegistryOperation(ApiCallContext ctx, Func<ulong> action)
    {
        try { return action(); }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException or
            NtFileException or ArgumentException or NotSupportedException or OverflowException)
        {
            ctx.Runtime.Trace.Error($"{ctx.Name}: registry operation failed: {ex}", ctx.Process.Id, ctx.Thread.Id);
            return ex switch
            {
                UnauthorizedAccessException => Win32Error.AccessDenied,
                NtFileException e => (uint)Win32FromStatus(e.Status),
                FileNotFoundException => Win32Error.FileNotFound,
                DirectoryNotFoundException => Win32Error.PathNotFound,
                InvalidDataException => 1009, // ERROR_BADDB
                ArgumentException or OverflowException => Win32Error.InvalidParameter,
                NotSupportedException => Win32Error.NotSupported,
                IOException e when (e.HResult & 0xFFFF) is 32 or 80 or 183 => (uint)(e.HResult & 0xFFFF),
                _ => 1016 // ERROR_REGISTRY_IO_FAILED
            };
        }
    }

    private static ulong WithKey(ApiCallContext ctx, uint access, Func<RegistryKeyObject, uint> action) =>
        RegistryOperation(ctx, () =>
        {
            RegistryKeyObject key;
            if (IsRoot(ctx.Arg(0)))
            {
                var store = GetStore(ctx.Runtime, ctx.Process.FileSystem.Root);
                key = new(store, store.Root(ctx.Arg32(0), ctx.Thread.EffectiveToken.User.Sid),
                    RegistryStore.RootNames[ctx.Arg32(0)], tracked: false);
            }
            else
            {
                var status = ctx.Handles.TryGet(ctx.Arg(0), access, out var obj);
                if (status == NtStatus.AccessDenied) return Win32Error.AccessDenied;
                if (status != NtStatus.Success || obj is not RegistryKeyObject k) return Win32Error.InvalidHandle;
                key = k;
            }

            lock (key.Store.Gate)
            {
                if (key.Key.Deleted) return KeyDeleted;
                if (!CanAccessKey(ctx, key, access)) return Win32Error.AccessDenied;
                if ((access & (SetValue | CreateSubKey | Delete)) != 0 &&
                    (!ctx.Process.FileSystem.AllowWrites || key.Key.Hive.ReadOnly))
                    return Win32Error.AccessDenied;
                return action(key);
            }
        });

    private static bool CanAccessKey(ApiCallContext ctx, RegistryKeyObject key, uint access)
    {
        var token = ctx.Thread.EffectiveToken;
        if (key.Key.Hive.IsSamHive) return token.IsSystem;
        if (key.Key.Hive.Application) return true;
        if (token.IsSystem || token.Match("Administrators") >= 0) return true;
        if (key.Path.StartsWith("HKEY_USERS", StringComparison.OrdinalIgnoreCase)) return false;
        return (access & (SetValue | CreateSubKey | Delete | 0x000C0000)) == 0 ||
            key.Path.StartsWith("HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase);
    }

    private static bool CanCreateSubKey(RegistryKeyData key, AccessToken token)
    {
        if (key.Hive.IsSamHive && !token.IsSystem) return false;
        if (key.UpdatedDacl is { } dacl) return dacl.Allows(token, CreateSubKey);
        if (key.SecurityDescriptor is not { } bytes ||
            new RawSecurityDescriptor(bytes, 0).DiscretionaryAcl is not { } acl) return true;
        var allowed = false;
        foreach (var entry in acl)
        {
            if (entry is not CommonAce ace || (ace.AceFlags & AceFlags.InheritOnly) != 0 ||
                token.Match(ace.SecurityIdentifier.Value) < 0 ||
                (unchecked((uint)ace.AccessMask) & (NtAccess.GenericAll | NtAccess.GenericWrite | CreateSubKey)) == 0)
                continue;
            if (ace.AceQualifier == AceQualifier.AccessDenied) return false;
            if (ace.AceQualifier == AceQualifier.AccessAllowed && !ace.IsCallback) allowed = true;
        }
        return allowed;
    }

    private static uint NormalizeAccess(ref uint access)
    {
        if ((access & 0x0300) == 0x0300) return Win32Error.InvalidParameter;
        if ((access & 0x0200) != 0) return Win32Error.NotSupported;
        access &= ~0x0100u; // This runtime has a single 64-bit registry view.
        if ((access & 0x12000000) != 0) access = (access & ~0x12000000u) | KeyAllAccess;
        if ((access & 0x80000000) != 0) access = (access & ~0x80000000u) | KeyRead;
        if ((access & 0x40000000) != 0) access = (access & ~0x40000000u) | 0x00020006;
        if ((access & 0x20000000) != 0) access = (access & ~0x20000000u) | KeyRead;
        return (access & ~KeyAllAccess) == 0 ? 0u : Win32Error.InvalidParameter;
    }

    private static bool Unicode(ApiCallContext ctx) => ctx.Name.EndsWith('W');
    private static Encoding TextEncoding(ApiCallContext ctx) => Unicode(ctx) ? Encoding.Unicode : Ansi.Value;

    private static string ReadString(ApiCallContext ctx, ulong address)
    {
        if (address == 0) return "";
        if (Unicode(ctx)) return ctx.ReadUnicodeString(address);
        var bytes = new List<byte>();
        for (var i = 0; i < 32768; i++)
        {
            var b = ctx.Read<byte>(address + (ulong)i);
            if (b == 0) break;
            bytes.Add(b);
        }
        return Ansi.Value.GetString(bytes.ToArray());
    }

    private static string ReadPath(ApiCallContext ctx, int index) => ReadString(ctx, ctx.Arg(index));
    private static bool ValidPath(string path) => !path.StartsWith('\\') && !path.Contains('\0') &&
        path.Split('\\', StringSplitOptions.RemoveEmptyEntries).All(p => p.Length <= 255);

    private static ulong NewHandle(ApiCallContext ctx, RegistryKeyObject parent, RegistryKeyData key,
        string path, uint access, bool inherit = false)
    {
        if (key.Hive.IsSamHive && !ctx.Thread.EffectiveToken.IsSystem) return 0;
        if (key.UpdatedDacl is { } dacl && !dacl.Allows(ctx.Thread.EffectiveToken, access)) return 0;
        var suffix = string.Join("\\", path.Split('\\', StringSplitOptions.RemoveEmptyEntries));
        using var obj = new RegistryKeyObject(parent.Store, key,
            suffix.Length == 0 ? parent.Path : parent.Path + "\\" + suffix);
        return ctx.Handles.Create(obj, access, name: obj.Path, inheritable: inherit);
    }

    public static uint SetKeyDacl(ApiCallContext ctx, NtObject obj, RawAcl? acl, ControlFlags control)
    {
        if (obj is not RegistryKeyObject key) return NtStatus.ObjectTypeMismatch;
        if (!ctx.Process.FileSystem.AllowWrites) return NtStatus.AccessDenied;
        ResourceSecurity? permissions = null;
        if (acl is not null)
        {
            var rules = new List<ImaginedNT.Core.Security.AccessRule>(acl.Count);
            foreach (var entry in acl)
            {
                if (entry is not CommonAce ace || ace.IsCallback ||
                    ace.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))
                    return NtStatus.NotSupported;
                var mask = unchecked((uint)ace.AccessMask);
                if (NormalizeAccess(ref mask) != 0) return NtStatus.InvalidParameter;
                ace.AccessMask = unchecked((int)mask);
                rules.Add(new(ace.SecurityIdentifier.Value, mask, ace.AceQualifier == AceQualifier.AccessAllowed, (byte)ace.AceFlags));
            }
            permissions = new(rules);
        }

        var error = RegistryOperation(ctx, () =>
        {
            lock (key.Store.Gate)
            {
                if (key.Key.Deleted) return KeyDeleted;
                var previous = key.NativeSecurityDescriptor is { } bytes ? new RawSecurityDescriptor(bytes, 0) : null;
                const ControlFlags daclFlags = ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclDefaulted |
                    ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclAutoInherited |
                    ControlFlags.DiscretionaryAclAutoInheritRequired;
                var flags = ((previous?.ControlFlags ?? 0) & ~daclFlags) | (control & daclFlags) | ControlFlags.SelfRelative;
                var descriptor = new RawSecurityDescriptor(flags, previous?.Owner, previous?.Group, previous?.SystemAcl, acl);
                var data = new byte[descriptor.BinaryLength];
                descriptor.GetBinaryForm(data, 0);
                key.Store.SetDacl(key.Key, data, permissions);
                return 0;
            }
        });
        return error == KeyDeleted ? 0xC000017Cu : NtStatus.FromWin32((int)error);
    }

    [VirtualApi("advapi32.dll", "RegOpenKeyExW", ApiCategory.Registry, "kernelbase!RegOpenKeyExW")]
    [VirtualApi("advapi32.dll", "RegOpenKeyExA", ApiCategory.Registry, "kernelbase!RegOpenKeyExA")]
    [VirtualApi("advapi32.dll", "RegOpenKeyW", ApiCategory.Registry, "kernelbase!RegOpenKeyW")]
    [VirtualApi("advapi32.dll", "RegOpenKeyA", ApiCategory.Registry, "kernelbase!RegOpenKeyA")]
    private static ulong RegOpenKey(ApiCallContext ctx)
    {
        var extended = ctx.Name.Contains("Ex", StringComparison.Ordinal);
        var result = ctx.Arg(extended ? 4 : 2);
        if (result == 0) return Win32Error.InvalidParameter;
        ctx.Write(result, 0UL);
        if (extended && ctx.Arg32(2) != 0) return Win32Error.NotSupported;
        var access = extended ? ctx.Arg32(3) : KeyAllAccess;
        var error = NormalizeAccess(ref access);
        if (error != 0) return error;
        var path = ReadPath(ctx, 1);
        if (!ValidPath(path)) return Win32Error.InvalidParameter;
        return WithKey(ctx, 0, key =>
        {
            if (!CanAccessKey(ctx, key, access)) return Win32Error.AccessDenied;
            var target = RegistryStore.Find(key.Key, path);
            if (target is null) return Win32Error.FileNotFound;
            // WinRT activatable classes backed by packages this image cannot provide are hidden so
            // the guest takes its documented fallback instead of failing inside the package graph.
            if (RegistryKeyPolicy.IsHidden(key.Path + "\\" + path.TrimStart('\\'))) return Win32Error.FileNotFound;
            if (ctx.Process.ImagePath.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                path.Contains("Svchost", StringComparison.OrdinalIgnoreCase))
                ctx.Runtime.Trace.Info($"svchost key open: request='{path}', values={target.Values.Count} " +
                    $"[{string.Join(",", target.Values.Keys.Take(8))}], subkeys={target.SubKeys.Count}", ctx.Process.Id, ctx.Thread.Id);
            if (target.Hive.ReadOnly && (access & (SetValue | CreateSubKey | Delete | 0x000C0020)) != 0)
                return Win32Error.AccessDenied;
            var handle = NewHandle(ctx, key, target, path, access);
            if (handle == 0) return Win32Error.AccessDenied;
            ctx.Write(result, handle);
            return 0;
        });
    }

    [VirtualApi("advapi32.dll", "RegCreateKeyExW", ApiCategory.Registry, "kernelbase!RegCreateKeyExW")]
    [VirtualApi("advapi32.dll", "RegCreateKeyExA", ApiCategory.Registry, "kernelbase!RegCreateKeyExA")]
    [VirtualApi("advapi32.dll", "RegCreateKeyW", ApiCategory.Registry, "kernelbase!RegCreateKeyW")]
    [VirtualApi("advapi32.dll", "RegCreateKeyA", ApiCategory.Registry, "kernelbase!RegCreateKeyA")]
    private static ulong RegCreateKey(ApiCallContext ctx)
    {
        var extended = ctx.Name.Contains("Ex", StringComparison.Ordinal);
        var result = ctx.Arg(extended ? 7 : 2);
        if (result == 0) return Win32Error.InvalidParameter;
        ctx.Write(result, 0UL);
        if (extended && ctx.Arg32(2) != 0) return Win32Error.InvalidParameter;
        var options = extended ? ctx.Arg32(4) : 0;
        if ((options & ~1u) != 0) return Win32Error.NotSupported;
        var access = extended ? ctx.Arg32(5) : KeyAllAccess;
        var error = NormalizeAccess(ref access);
        if (error != 0) return error;
        var path = ReadPath(ctx, 1);
        if (!ValidPath(path)) return Win32Error.InvalidParameter;
        var className = extended ? ReadPath(ctx, 3) : "";
        if (className.Length > 255) return Win32Error.InvalidParameter;
        return WithKey(ctx, 0, key =>
        {
            var token = ctx.Thread.EffectiveToken;
            if (!ctx.Process.FileSystem.AllowWrites || key.Key.Hive.ReadOnly ||
                !CanAccessKey(ctx, key, CreateSubKey) || !CanCreateSubKey(key.Key, token))
                return Win32Error.AccessDenied;
            var target = key.Store.Create(key.Key, path, className, out var created, volatileKey: (options & 1) != 0,
                canCreate: parent => CanCreateSubKey(parent, token));
            if (target.Hive.ReadOnly && (access & (SetValue | CreateSubKey | Delete | 0x000C0020)) != 0)
                return Win32Error.AccessDenied;
            var inherit = extended && ctx.Arg(6) != 0 && ctx.Read<int>(ctx.Arg(6) + 16) != 0;
            var handle = NewHandle(ctx, key, target, path, access, inherit);
            if (handle == 0) return Win32Error.AccessDenied;
            ctx.Write(result, handle);
            if (extended) ctx.WriteUInt32IfNotNull(ctx.Arg(8), created ? 1u : 2u);
            return 0;
        });
    }

    [VirtualApi("advapi32.dll", "RegCloseKey", ApiCategory.Registry, "kernelbase!RegCloseKey")]
    private static ulong RegCloseKey(ApiCallContext ctx)
    {
        if (IsRoot(ctx.Arg(0))) return 0;
        if (!ctx.Handles.TryGet(ctx.Arg(0), out var obj) || obj is not RegistryKeyObject)
            return Win32Error.InvalidHandle;
        return ctx.Handles.Close(ctx.Arg(0)) == NtStatus.Success ? 0UL : Win32Error.InvalidHandle;
    }

    private static bool IsStringType(uint type) => type is 1 or 2 or 7;

    private static byte[] ValueBytes(ApiCallContext ctx, RegistryValueData value) =>
        !Unicode(ctx) && IsStringType(value.Type)
            ? Ansi.Value.GetBytes(Encoding.Unicode.GetString(value.Data)) : value.Data;

    private static uint WriteValue(ApiCallContext ctx, RegistryValueData value, ulong type, ulong data, ulong size)
    {
        if (data != 0 && size == 0) return Win32Error.InvalidParameter;
        var bytes = ValueBytes(ctx, value);
        var capacity = size == 0 ? 0 : ctx.Read<uint>(size);
        ctx.WriteUInt32IfNotNull(type, value.Type);
        ctx.WriteUInt32IfNotNull(size, (uint)bytes.Length);
        if (data == 0) return 0;
        if (capacity < bytes.Length) return MoreData;
        ctx.WriteBytes(data, bytes);
        return 0;
    }

    [VirtualApi("advapi32.dll", "RegSetValueExW", ApiCategory.Registry, "kernelbase!RegSetValueExW")]
    [VirtualApi("advapi32.dll", "RegSetValueExA", ApiCategory.Registry, "kernelbase!RegSetValueExA")]
    [VirtualApi("advapi32.dll", "RegSetKeyValueW", ApiCategory.Registry, "kernelbase!RegSetKeyValueW")]
    [VirtualApi("advapi32.dll", "RegSetKeyValueA", ApiCategory.Registry, "kernelbase!RegSetKeyValueA")]
    private static ulong RegSetValueEx(ApiCallContext ctx)
    {
        var subkey = ctx.Name.Contains("KeyValue", StringComparison.Ordinal);
        if ((!subkey && ctx.Arg32(2) != 0) || ctx.Arg32(5) > int.MaxValue || (ctx.Arg(4) == 0 && ctx.Arg32(5) != 0))
            return Win32Error.InvalidParameter;
        var path = subkey ? ReadPath(ctx, 1) : "";
        if (!ValidPath(path)) return Win32Error.InvalidParameter;
        var name = ReadPath(ctx, subkey ? 2 : 1);
        if (name.Length > 16383) return Win32Error.InvalidParameter;
        var type = ctx.Arg32(3);
        byte[] bytes = ctx.Arg32(5) == 0 ? [] : ctx.ReadBytes(ctx.Arg(4), (int)ctx.Arg32(5));
        if (IsStringType(type))
        {
            if (Unicode(ctx) && (bytes.Length & 1) != 0) return Win32Error.InvalidParameter;
            if (!Unicode(ctx)) bytes = Encoding.Unicode.GetBytes(Ansi.Value.GetString(bytes));
        }
        return WithKey(ctx, SetValue, key =>
        {
            var target = key.Store.Create(key.Key, path, "", out _,
                canCreate: parent => !parent.Hive.IsSamHive || ctx.Thread.EffectiveToken.IsSystem);
            if (target.Hive.IsSamHive && !ctx.Thread.EffectiveToken.IsSystem) return Win32Error.AccessDenied;
            key.Store.SetValue(target, name, type, bytes);
            return 0;
        });
    }

    [VirtualApi("advapi32.dll", "RegQueryValueExW", ApiCategory.Registry, "kernelbase!RegQueryValueExW")]
    [VirtualApi("advapi32.dll", "RegQueryValueExA", ApiCategory.Registry, "kernelbase!RegQueryValueExA")]
    private static ulong RegQueryValueEx(ApiCallContext ctx)
    {
        if (ctx.Arg(2) != 0 || (ctx.Arg(4) != 0 && ctx.Arg(5) == 0)) return Win32Error.InvalidParameter;
        var name = ReadPath(ctx, 1);
        return WithKey(ctx, QueryValue, key =>
        {
            if (!key.Key.Values.TryGetValue(name, out var value))
            {
                if (key.Path.Contains(@"\Services\RpcSs", StringComparison.OrdinalIgnoreCase) ||
                    key.Path.Contains(@"\Services\RpcEptMapper", StringComparison.OrdinalIgnoreCase) ||
                    key.Path.Contains(@"\Services\LSM", StringComparison.OrdinalIgnoreCase))
                    ctx.Runtime.Trace.Info($"service registry value missing: pid={ctx.Process.Id}, key={key.Path}, name={name}", ctx.Process.Id, ctx.Thread.Id);
                return Win32Error.FileNotFound;
            }
            if (ctx.Process.ImagePath.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                key.Path.Contains("Svchost", StringComparison.OrdinalIgnoreCase))
            {
                var preview = value.Type is 1 or 2 or 7
                    ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0').Replace('\0', '|')
                    : $"len={value.Data.Length}";
                if (preview.Length > 240) preview = preview[..240] + "…";
                ctx.Runtime.Trace.Info($"svchost group query: key={key.Path}, name={name}, type={value.Type}, len={value.Data.Length}, data={preview}",
                    ctx.Process.Id, ctx.Thread.Id);
            }
            if (key.Path.Contains(@"\Services\RpcSs", StringComparison.OrdinalIgnoreCase) ||
                key.Path.Contains(@"\Services\RpcEptMapper", StringComparison.OrdinalIgnoreCase) ||
                key.Path.Contains(@"\Services\LSM", StringComparison.OrdinalIgnoreCase))
            {
                var data = value.Type is 1 or 2 ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0') :
                    value.Data.Length >= 4 ? BitConverter.ToUInt32(value.Data, 0).ToString() : Convert.ToHexString(value.Data);
                ctx.Runtime.Trace.Info($"service registry value: pid={ctx.Process.Id}, key={key.Path}, name={name}, type={value.Type}, data={data}",
                    ctx.Process.Id, ctx.Thread.Id);
            }
            return WriteValue(ctx, value, ctx.Arg(3), ctx.Arg(4), ctx.Arg(5));
        });
    }

    [VirtualApi("advapi32.dll", "RegGetValueW", ApiCategory.Registry, "kernelbase!RegGetValueW")]
    [VirtualApi("advapi32.dll", "RegGetValueA", ApiCategory.Registry, "kernelbase!RegGetValueA")]
    private static ulong RegGetValue(ApiCallContext ctx)
    {
        var flags = ctx.Arg32(3);
        if (ctx.Arg(5) != 0 && ctx.Arg(6) == 0) return Win32Error.InvalidParameter;
        var capacity = ctx.Arg(6) == 0 ? 0 : ctx.Read<uint>(ctx.Arg(6));
        var path = ReadPath(ctx, 1);
        var name = ReadPath(ctx, 2);
        var result = WithKey(ctx, QueryValue, key =>
        {
            if (!ValidPath(path) || (flags & ~0x3003FFFFu) != 0 || (flags & 0x00030000) == 0x00030000 ||
                ((flags & 0xFFFF) == 4 && (flags & 0x10000000) == 0))
                return Win32Error.InvalidParameter;
            if ((flags & 0x00020000) != 0) return Win32Error.NotSupported;
            var target = RegistryStore.Find(key.Key, path);
            if (target?.Hive.IsSamHive == true && !ctx.Thread.EffectiveToken.IsSystem) return Win32Error.AccessDenied;
            if (target is null || !target.Values.TryGetValue(name, out var value))
            {
                if (key.Path.Contains(@"\Services\RpcSs", StringComparison.OrdinalIgnoreCase) ||
                    key.Path.Contains(@"\Services\RpcEptMapper", StringComparison.OrdinalIgnoreCase) ||
                    key.Path.Contains(@"\Services\LSM", StringComparison.OrdinalIgnoreCase))
                    ctx.Runtime.Trace.Info($"service registry value missing: pid={ctx.Process.Id}, key={key.Path}\\{path}, name={name}", ctx.Process.Id, ctx.Thread.Id);
                return Win32Error.FileNotFound;
            }
            if (ctx.Process.ImagePath.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                path.Contains("Svchost", StringComparison.OrdinalIgnoreCase))
            {
                var preview = value.Type is 1 or 2 or 7
                    ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0').Replace('\0', '|')
                    : $"len={value.Data.Length}";
                if (preview.Length > 300) preview = preview[..300] + "…";
                ctx.Runtime.Trace.Info($"svchost group get: path='{path}', name={name}, type={value.Type}, len={value.Data.Length}, data={preview}",
                    ctx.Process.Id, ctx.Thread.Id);
            }
            if (IsStringType(value.Type))
            {
                var text = Encoding.Unicode.GetString(value.Data);
                var type = value.Type;
                if (type == 2 && (flags & 0x10000000) == 0)
                {
                    text = text.Split('\0')[0];
                    text = ctx.Process.ExpandEnvironmentVariables(text);
                    type = 1;
                }
                var terminator = type == 7 ? "\0\0" : "\0";
                while (!text.EndsWith(terminator, StringComparison.Ordinal)) text += '\0';
                value = new() { Type = type, Data = Encoding.Unicode.GetBytes(text) };
            }
            var typeFlag = value.Type switch
            {
                0 => 1u,
                1 => 2u,
                2 => 4u,
                3 => 8u,
                4 => 16u,
                7 => 32u,
                11 => 64u,
                _ => 0u
            };
            var types = flags & 0xFFFF;
            ctx.WriteUInt32IfNotNull(ctx.Arg(4), value.Type);
            if (types is not 0 and not 0xFFFF && (types & typeFlag) == 0) return 1630; // ERROR_UNSUPPORTED_TYPE
            if (value.Type == 3 && ((types == 0x18 && value.Data.Length != 4) || (types == 0x48 && value.Data.Length != 8)))
                return 1629; // ERROR_DATATYPE_MISMATCH
            return WriteValue(ctx, value, ctx.Arg(4), ctx.Arg(5), ctx.Arg(6));
        });
        if (result != 0 && (flags & 0x20000000) != 0 && ctx.Arg(5) != 0)
        {
            var zeros = new byte[4096];
            for (ulong i = 0; i < capacity; i += (ulong)zeros.Length)
                ctx.WriteBytes(ctx.Arg(5) + i, zeros.AsSpan(0, (int)Math.Min((ulong)zeros.Length, capacity - i)));
        }
        return result;
    }

    [VirtualApi("advapi32.dll", "RegDeleteValueW", ApiCategory.Registry, "kernelbase!RegDeleteValueW")]
    [VirtualApi("advapi32.dll", "RegDeleteValueA", ApiCategory.Registry, "kernelbase!RegDeleteValueA")]
    [VirtualApi("advapi32.dll", "RegDeleteKeyValueW", ApiCategory.Registry, "kernelbase!RegDeleteKeyValueW")]
    [VirtualApi("advapi32.dll", "RegDeleteKeyValueA", ApiCategory.Registry, "kernelbase!RegDeleteKeyValueA")]
    private static ulong RegDeleteValue(ApiCallContext ctx)
    {
        var subkey = ctx.Name.Contains("KeyValue", StringComparison.Ordinal);
        var path = subkey ? ReadPath(ctx, 1) : "";
        var name = ReadPath(ctx, subkey ? 2 : 1);
        if (!ValidPath(path)) return Win32Error.InvalidParameter;
        return WithKey(ctx, SetValue, key =>
        {
            var target = RegistryStore.Find(key.Key, path);
            if (target?.Hive.IsSamHive == true && !ctx.Thread.EffectiveToken.IsSystem) return Win32Error.AccessDenied;
            if (target is null || !target.Values.ContainsKey(name)) return Win32Error.FileNotFound;
            key.Store.DeleteValue(target, name);
            return 0;
        });
    }

    [VirtualApi("advapi32.dll", "RegDeleteKeyW", ApiCategory.Registry, "kernelbase!RegDeleteKeyW")]
    [VirtualApi("advapi32.dll", "RegDeleteKeyA", ApiCategory.Registry, "kernelbase!RegDeleteKeyA")]
    [VirtualApi("advapi32.dll", "RegDeleteKeyExW", ApiCategory.Registry, "kernelbase!RegDeleteKeyExW")]
    [VirtualApi("advapi32.dll", "RegDeleteKeyExA", ApiCategory.Registry, "kernelbase!RegDeleteKeyExA")]
    [VirtualApi("advapi32.dll", "RegDeleteTreeW", ApiCategory.Registry, "kernelbase!RegDeleteTreeW")]
    [VirtualApi("advapi32.dll", "RegDeleteTreeA", ApiCategory.Registry, "kernelbase!RegDeleteTreeA")]
    private static ulong RegDeleteKey(ApiCallContext ctx)
    {
        var recursive = ctx.Name.Contains("Tree", StringComparison.Ordinal);
        if (ctx.Name.Contains("Ex", StringComparison.Ordinal))
        {
            var view = ctx.Arg32(2);
            if ((view & ~0x0300u) != 0 || ctx.Arg32(3) != 0) return Win32Error.InvalidParameter;
            var error = NormalizeAccess(ref view);
            if (error != 0) return error;
        }
        var path = ReadPath(ctx, 1);
        if (!ValidPath(path)) return Win32Error.InvalidParameter;
        return WithKey(ctx, recursive ? Delete | EnumerateSubKeys | QueryValue | SetValue : CreateSubKey, key =>
        {
            var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0)
            {
                if (!recursive) return Win32Error.InvalidParameter;
                key.Store.Clear(key.Key);
                return 0;
            }
            var parent = RegistryStore.Find(key.Key, string.Join("\\", parts[..^1]));
            if (parent is null || !parent.SubKeys.TryGetValue(parts[^1], out var child)) return Win32Error.FileNotFound;
            if (child.Hive.IsSamHive && !ctx.Thread.EffectiveToken.IsSystem) return Win32Error.AccessDenied;
            if (!recursive && child.SubKeys.Count != 0) return Win32Error.AccessDenied;
            key.Store.DeleteKey(parent, parts[^1]);
            return 0;
        });
    }

    private static uint StringLength(ApiCallContext ctx, string value) =>
        (uint)(Unicode(ctx) ? value.Length : Ansi.Value.GetByteCount(value));

    private static uint WriteString(ApiCallContext ctx, string value, ulong buffer, ulong size)
    {
        if (size == 0) return buffer == 0 ? 0u : Win32Error.InvalidParameter;
        var capacity = ctx.Read<uint>(size);
        var length = StringLength(ctx, value);
        ctx.Write(size, length);
        if (buffer == 0) return 0;
        if (capacity <= length) return MoreData;
        ctx.WriteBytes(buffer, TextEncoding(ctx).GetBytes(value + '\0'));
        return 0;
    }

    [VirtualApi("advapi32.dll", "RegEnumKeyExW", ApiCategory.Registry, "kernelbase!RegEnumKeyExW")]
    [VirtualApi("advapi32.dll", "RegEnumKeyExA", ApiCategory.Registry, "kernelbase!RegEnumKeyExA")]
    private static ulong RegEnumKeyEx(ApiCallContext ctx)
    {
        if (ctx.Arg(2) == 0 || ctx.Arg(3) == 0 || ctx.Arg(4) != 0 || (ctx.Arg(5) != 0 && ctx.Arg(6) == 0))
            return Win32Error.InvalidParameter;
        return WithKey(ctx, EnumerateSubKeys, key =>
        {
            var children = key.Key.SubKeys.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).ToArray();
            if (ctx.Arg32(1) >= children.Length) return NoMoreItems;
            var child = children[(int)ctx.Arg32(1)];
            var error = WriteString(ctx, child.Key, ctx.Arg(2), ctx.Arg(3));
            if (error != 0) return error;
            error = WriteString(ctx, child.Value.ClassName, ctx.Arg(5), ctx.Arg(6));
            if (error != 0) return error;
            if (ctx.Arg(7) != 0) ctx.Write(ctx.Arg(7), child.Value.LastWriteTime);
            return 0;
        });
    }

    [VirtualApi("advapi32.dll", "RegEnumValueW", ApiCategory.Registry, "kernelbase!RegEnumValueW")]
    [VirtualApi("advapi32.dll", "RegEnumValueA", ApiCategory.Registry, "kernelbase!RegEnumValueA")]
    private static ulong RegEnumValue(ApiCallContext ctx)
    {
        if (ctx.Arg(2) == 0 || ctx.Arg(3) == 0 || ctx.Arg(4) != 0 || (ctx.Arg(6) != 0 && ctx.Arg(7) == 0))
            return Win32Error.InvalidParameter;
        return WithKey(ctx, QueryValue, key =>
        {
            var values = key.Key.Values.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).ToArray();
            if (ctx.Process.ImagePath.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
                key.Path.Contains(@"\Svchost", StringComparison.OrdinalIgnoreCase))
            {
                var index = (int)ctx.Arg32(1);
                var entry = index < values.Length ? values[index] : default;
                var preview = "(no more)";
                if (index < values.Length)
                {
                    var data = ValueBytes(ctx, entry.Value);
                    preview = entry.Value.Type is 1 or 2 or 7
                        ? Encoding.Unicode.GetString(data).TrimEnd('\0').Replace('\0', '|')
                        : $"len={data.Length}";
                    if (preview.Length > 200) preview = preview[..200] + "…";
                }
                ctx.Runtime.Trace.Info($"svchost group value: key={key.Path}, index={index}/{values.Length}, " +
                    $"name={(index < values.Length ? entry.Key : "")}, type={(index < values.Length ? entry.Value.Type : 0)}, data={preview}",
                    ctx.Process.Id, ctx.Thread.Id);
            }
            if (ctx.Arg32(1) >= values.Length) return NoMoreItems;
            var value = values[(int)ctx.Arg32(1)];
            var error = WriteString(ctx, value.Key, ctx.Arg(2), ctx.Arg(3));
            if (error != 0) return error;
            return WriteValue(ctx, value.Value, ctx.Arg(5), ctx.Arg(6), ctx.Arg(7));
        });
    }

    [VirtualApi("advapi32.dll", "RegQueryInfoKeyW", ApiCategory.Registry, "kernelbase!RegQueryInfoKeyW")]
    [VirtualApi("advapi32.dll", "RegQueryInfoKeyA", ApiCategory.Registry, "kernelbase!RegQueryInfoKeyA")]
    private static ulong RegQueryInfoKey(ApiCallContext ctx)
    {
        if (ctx.Arg(3) != 0 || (ctx.Arg(1) != 0 && ctx.Arg(2) == 0)) return Win32Error.InvalidParameter;
        return WithKey(ctx, QueryValue, key =>
        {
            ctx.WriteUInt32IfNotNull(ctx.Arg(4), (uint)key.Key.SubKeys.Count);
            ctx.WriteUInt32IfNotNull(ctx.Arg(5), key.Key.SubKeys.Keys.Select(n => StringLength(ctx, n)).DefaultIfEmpty().Max());
            ctx.WriteUInt32IfNotNull(ctx.Arg(6), key.Key.SubKeys.Values.Select(k => StringLength(ctx, k.ClassName)).DefaultIfEmpty().Max());
            ctx.WriteUInt32IfNotNull(ctx.Arg(7), (uint)key.Key.Values.Count);
            ctx.WriteUInt32IfNotNull(ctx.Arg(8), key.Key.Values.Keys.Select(n => StringLength(ctx, n)).DefaultIfEmpty().Max());
            ctx.WriteUInt32IfNotNull(ctx.Arg(9), key.Key.Values.Values.Select(v => (uint)ValueBytes(ctx, v).Length).DefaultIfEmpty().Max());
            ctx.WriteUInt32IfNotNull(ctx.Arg(10), 0);
            if (ctx.Arg(11) != 0) ctx.Write(ctx.Arg(11), key.Key.LastWriteTime);
            return WriteString(ctx, key.Key.ClassName, ctx.Arg(1), ctx.Arg(2));
        });
    }

    [VirtualApi("advapi32.dll", "RegFlushKey", ApiCategory.Registry, "kernelbase!RegFlushKey")]
    private static ulong RegFlushKey(ApiCallContext ctx) => WithKey(ctx, QueryValue, key =>
    {
        if (ctx.Process.FileSystem.AllowWrites) key.Store.Flush(key.Key);
        return 0;
    });

    private static uint MapHiveFile(ApiCallContext ctx, string path, bool writable, out string host)
    {
        host = "";
        if (path.Length == 0) return Win32Error.InvalidParameter;
        var fs = ctx.Process.FileSystem;
        var status = fs.TryResolveAccess(path, ctx.Process.CurrentDirectory, FileOperation.Read, out var read);
        if (status != NtStatus.Success) return (uint)Win32FromStatus(status);
        if (read.Discard) return Win32Error.NotSupported;
        if (writable || !HostFileSystem.FileExists(read.Path))
        {
            status = fs.TryResolveAccess(path, ctx.Process.CurrentDirectory, FileOperation.Write, out var write);
            if (status != NtStatus.Success) return (uint)Win32FromStatus(status);
            if (write.Discard || !string.Equals(read.Path, write.Path, StringComparison.OrdinalIgnoreCase))
                return Win32Error.NotSupported;
        }
        host = Path.GetFullPath(read.Path);
        if (!HostFileSystem.DirectoryExists(Path.GetDirectoryName(host)!)) return Win32Error.PathNotFound;
        return 0;
    }

    private static bool CanLoadHive(ApiCallContext ctx) => ctx.Thread.EffectiveToken.IsSystem ||
        (ctx.Thread.EffectiveToken.HasPrivilege("SeBackupPrivilege") &&
         ctx.Thread.EffectiveToken.HasPrivilege("SeRestorePrivilege"));

    [VirtualApi("advapi32.dll", "RegLoadKeyW", ApiCategory.Registry, "kernelbase!RegLoadKeyW")]
    [VirtualApi("advapi32.dll", "RegLoadKeyA", ApiCategory.Registry, "kernelbase!RegLoadKeyA")]
    private static ulong RegLoadKey(ApiCallContext ctx)
    {
        if (!IsRoot(ctx.Arg(0)) || ctx.Arg32(0) is not (0x80000002 or 0x80000003)) return Win32Error.InvalidHandle;
        var path = ReadPath(ctx, 1);
        if (path.Length == 0 || !ValidPath(path)) return Win32Error.InvalidParameter;
        if (!CanLoadHive(ctx)) return Win32Error.PrivilegeNotHeld;
        return WithKey(ctx, CreateSubKey, key =>
        {
            var parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return Win32Error.InvalidParameter;
            var parent = RegistryStore.Find(key.Key, string.Join("\\", parts[..^1]));
            if (parent is null) return Win32Error.FileNotFound;
            var error = MapHiveFile(ctx, ReadPath(ctx, 2), writable: true, out var file);
            if (error != 0) return error;
            error = key.Store.LoadHive(parent, parts[^1], file);
            if (error == 0) ctx.Runtime.Trace.Info($"loaded registry hive '{file}' at {key.Path}\\{path}", ctx.Process.Id, ctx.Thread.Id);
            return error;
        });
    }

    [VirtualApi("advapi32.dll", "RegUnLoadKeyW", ApiCategory.Registry, "kernelbase!RegUnLoadKeyW")]
    [VirtualApi("advapi32.dll", "RegUnLoadKeyA", ApiCategory.Registry, "kernelbase!RegUnLoadKeyA")]
    private static ulong RegUnLoadKey(ApiCallContext ctx)
    {
        if (!IsRoot(ctx.Arg(0)) || ctx.Arg32(0) is not (0x80000002 or 0x80000003)) return Win32Error.InvalidHandle;
        var path = ReadPath(ctx, 1);
        if (path.Length == 0 || !ValidPath(path)) return Win32Error.InvalidParameter;
        if (!CanLoadHive(ctx)) return Win32Error.PrivilegeNotHeld;
        return WithKey(ctx, CreateSubKey, key =>
        {
            var target = RegistryStore.Find(key.Key, path);
            if (target is null) return Win32Error.FileNotFound;
            var error = key.Store.UnloadHive(target);
            if (error == 0) ctx.Runtime.Trace.Info($"unloaded registry hive at {key.Path}\\{path}", ctx.Process.Id, ctx.Thread.Id);
            return error;
        });
    }

    [VirtualApi("advapi32.dll", "RegLoadAppKeyW", ApiCategory.Registry, "kernelbase!RegLoadAppKeyW")]
    [VirtualApi("advapi32.dll", "RegLoadAppKeyA", ApiCategory.Registry, "kernelbase!RegLoadAppKeyA")]
    private static ulong RegLoadAppKey(ApiCallContext ctx)
    {
        if (ctx.Arg(1) == 0) return Win32Error.InvalidParameter;
        ctx.Write(ctx.Arg(1), 0UL);
        if (ctx.Arg32(4) != 0 || (ctx.Arg32(3) & ~1u) != 0) return Win32Error.InvalidParameter;
        var access = ctx.Arg32(2);
        var error = NormalizeAccess(ref access);
        if (error != 0) return error;
        return RegistryOperation(ctx, () =>
        {
            var writable = (access & (SetValue | CreateSubKey | Delete | 0x000C0020)) != 0;
            var status = MapHiveFile(ctx, ReadPath(ctx, 0), writable, out var file);
            if (status != 0) return status;
            var store = GetStore(ctx.Runtime, ctx.Process.FileSystem.Root);
            lock (store.Gate)
            {
                status = store.LoadAppHive(file, writable, ctx.Arg32(3) != 0, out var key);
                if (status != 0) return status;
                using var obj = new RegistryKeyObject(store, key!, file);
                ctx.Write(ctx.Arg(1), ctx.Handles.Create(obj, access, name: file));
                ctx.Runtime.Trace.Info($"loaded application registry hive '{file}'", ctx.Process.Id, ctx.Thread.Id);
                return 0;
            }
        });
    }
}
