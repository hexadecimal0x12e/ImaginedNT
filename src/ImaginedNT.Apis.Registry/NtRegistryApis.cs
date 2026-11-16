using System.Text;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static partial class ImaginedRegistry
{
    [VirtualApi("ntdll.dll", "NtEnumerateKey", ApiCategory.Registry, "ntdll!ZwEnumerateKey")]
    private static ulong NtEnumerateKey(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), EnumerateSubKeys, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not RegistryKeyObject key) return NtStatus.ObjectTypeMismatch;
        lock (key.Store.Gate)
        {
            if (key.Key.Deleted) return 0xC000017C;
            var entry = key.Key.SubKeys.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).Skip((int)Math.Min(c.Arg32(1), int.MaxValue)).FirstOrDefault();
            return entry.Value is null ? 0x8000001Au : WriteKeyInformation(c, entry.Value, entry.Key,
                c.Arg32(2), c.Arg(3), c.Arg32(4), c.Arg(5));
        }
    }

    [VirtualApi("ntdll.dll", "NtQueryKey", ApiCategory.Registry, "ntdll!ZwQueryKey")]
    private static ulong NtQueryKey(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), QueryValue, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not RegistryKeyObject key) return NtStatus.ObjectTypeMismatch;
        lock (key.Store.Gate)
        {
            if (key.Key.Deleted) return 0xC000017C;
            var path = key.Path.Replace("HKEY_LOCAL_MACHINE", @"\Registry\Machine", StringComparison.OrdinalIgnoreCase)
                .Replace("HKEY_USERS", @"\Registry\User", StringComparison.OrdinalIgnoreCase)
                .Replace("HKEY_CURRENT_USER", @"\Registry\User\" +
                    (c.Thread.EffectiveToken.IsSystem ? ".DEFAULT" : c.Thread.EffectiveToken.User.Sid), StringComparison.OrdinalIgnoreCase);
            return WriteKeyInformation(c, key.Key, c.Arg32(1) == 3 ? path : path.Split('\\')[^1],
                c.Arg32(1), c.Arg(2), c.Arg32(3), c.Arg(4));
        }
    }

    private static ulong WriteKeyInformation(ApiCallContext c, RegistryKeyData key, string name, uint info,
        ulong buffer, uint capacity, ulong resultLength)
    {
        if (!c.Memory.IsWritable(resultLength, 4)) return NtStatus.AccessViolation;
        var header = info switch { 0 => 16, 1 => 24, 2 => 44, 3 or 5 or 6 or 7 => 4, _ => 0 };
        if (header == 0) return NtStatus.InvalidInfoClass;
        var text = info is 0 or 1 or 3 ? Encoding.Unicode.GetBytes(name) : Array.Empty<byte>();
        var className = info is 1 or 2 ? Encoding.Unicode.GetBytes(key.ClassName) : Array.Empty<byte>();
        var bytes = new byte[header + text.Length + className.Length];
        c.Write(resultLength, (uint)bytes.Length);
        if (capacity < header || buffer == 0) return NtStatus.BufferTooSmall;
        if (info <= 2)
        {
            BitConverter.TryWriteBytes(bytes.AsSpan(), key.LastWriteTime);
            if (info == 0) BitConverter.TryWriteBytes(bytes.AsSpan(12), (uint)text.Length);
            if (info is 1 or 2)
            {
                BitConverter.TryWriteBytes(bytes.AsSpan(12), className.Length == 0 ? uint.MaxValue : (uint)(header + text.Length));
                BitConverter.TryWriteBytes(bytes.AsSpan(16), (uint)className.Length);
            }
            if (info == 1) BitConverter.TryWriteBytes(bytes.AsSpan(20), (uint)text.Length);
            if (info == 2)
            {
                uint[] counts = [(uint)key.SubKeys.Count, (uint)key.SubKeys.Keys.Select(n => n.Length * 2).DefaultIfEmpty().Max(),
                    (uint)key.SubKeys.Values.Select(k => k.ClassName.Length * 2).DefaultIfEmpty().Max(), (uint)key.Values.Count,
                    (uint)key.Values.Keys.Select(n => n.Length * 2).DefaultIfEmpty().Max(),
                    (uint)key.Values.Values.Select(v => v.Data.Length).DefaultIfEmpty().Max()];
                for (var i = 0; i < counts.Length; i++) BitConverter.TryWriteBytes(bytes.AsSpan(20 + i * 4), counts[i]);
            }
        }
        if (info == 3) BitConverter.TryWriteBytes(bytes.AsSpan(), (uint)text.Length);
        text.CopyTo(bytes, header);
        className.CopyTo(bytes, header + text.Length);
        var length = (int)Math.Min(capacity, (uint)bytes.Length);
        if (!c.Memory.IsWritable(buffer, (uint)length)) return NtStatus.AccessViolation;
        c.WriteBytes(buffer, bytes.AsSpan(0, length));
        return length < bytes.Length ? 0x80000005u : NtStatus.Success;
    }

    private sealed class RegistryNotification(ApiCallContext c, RegistryKeyObject key, ImaginedHandle ev,
        uint filter, bool subtree)
    {
        private bool _completed;
        private static bool Contains(RegistryKeyData root, RegistryKeyData target) => ReferenceEquals(root, target) ||
            root.SubKeys.Values.Any(child => Contains(child, target));

        internal void Changed(RegistryKeyData changed, uint mask)
        {
            if ((filter & mask) != 0 && (ReferenceEquals(key.Key, changed) || subtree && Contains(key.Key, changed)))
                Complete(NtStatus.Success);
        }

        internal void Complete(uint status)
        {
            if (_completed) return;
            _completed = true;
            key.Store.Changed -= Changed;
            key.Notifications.Remove(this);
            try
            {
                c.WriteIoStatus(c.Arg(4), status, 0);
                HostSetRegistryEvent(ev.GetNativeHandle());
            }
            catch (Exception ex) { c.Runtime.Trace.Warn($"registry notification completion failed: {ex.Message}", c.Process.Id); }
            finally { ev.Release(); }
        }
    }

    [VirtualApi("ntdll.dll", "NtNotifyChangeKey", ApiCategory.Registry, "ntdll!ZwNotifyChangeKey")]
    private static ulong NtNotifyChangeKey(ApiCallContext c)
    {
        if (!c.ArgBool(9) || c.Arg(2) != 0 || c.Arg(7) != 0 || c.Arg32(8) != 0) return NtStatus.NotSupported;
        if (!c.Memory.IsWritable(c.Arg(4), 16)) return NtStatus.AccessViolation;
        if ((c.Arg32(5) & 15) == 0 || (c.Arg32(5) & ~0x1000000Fu) != 0) return NtStatus.InvalidParameter;
        var status = c.Handles.TryGet(c.Arg(0), 0x10, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not RegistryKeyObject key) return NtStatus.ObjectTypeMismatch;
        status = c.Handles.AcquireNative(c.Arg(1), true, out var ev);
        if (status != NtStatus.Success) return status;
        lock (key.Store.Gate)
        {
            if (key.Key.Deleted)
            {
                ev!.Release();
                return 0xC000017C;
            }
            if (!HostResetRegistryEvent(ev!.GetNativeHandle()))
            {
                ev.Release();
                return NtStatus.InvalidHandle;
            }
            c.WriteIoStatus(c.Arg(4), NtStatus.Pending, 0);
            var notification = new RegistryNotification(c, key, ev, c.Arg32(5), c.ArgBool(6));
            key.Notifications.Add(notification);
            key.Store.Changed += notification.Changed;
        }
        return NtStatus.Pending;
    }

    [DllImport("kernel32.dll", EntryPoint = "SetEvent")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostSetRegistryEvent(nint ev);
    [DllImport("kernel32.dll", EntryPoint = "ResetEvent")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostResetRegistryEvent(nint ev);

    [VirtualApi("ntdll.dll", "NtOpenKey", ApiCategory.Registry, "ntdll!ZwOpenKey")]
    [VirtualApi("ntdll.dll", "NtOpenKeyEx", ApiCategory.Registry, "ntdll!ZwOpenKeyEx")]
    private static ulong NtOpenKey(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        if (c.Name == "NtOpenKeyEx" && c.Arg32(3) != 0) return NtStatus.NotSupported;
        var attributes = c.ReadObjectAttributes(c.Arg(2));
        if (attributes.Length != 48) return NtStatus.InvalidParameter;
        var access = c.Arg32(1);
        var error = NormalizeAccess(ref access);
        if (error != 0) return error == 50 ? NtStatus.NotSupported : NtStatus.InvalidParameter;
        var store = GetStore(c.Runtime, c.Process.FileSystem.Root);
        RegistryKeyObject parent;
        string path;
        if (attributes.RootDirectory != 0)
        {
            var status = c.Handles.TryGet(attributes.RootDirectory, 0, out var obj);
            if (status != NtStatus.Success) return status;
            if (obj is not RegistryKeyObject key) return NtStatus.ObjectTypeMismatch;
            parent = key;
            store = key.Store;
            path = attributes.Name ?? "";
        }
        else
        {
            path = attributes.Name ?? "";
            uint root;
            if (path.Equals(@"\Registry\Machine", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(@"\Registry\Machine\", StringComparison.OrdinalIgnoreCase))
            {
                root = 0x80000002;
                path = path[17..].TrimStart('\\');
            }
            else if (path.Equals(@"\Registry\User", StringComparison.OrdinalIgnoreCase) ||
                path.StartsWith(@"\Registry\User\", StringComparison.OrdinalIgnoreCase))
            {
                root = 0x80000003;
                path = path[14..].TrimStart('\\');
                var parts = path.Split('\\', 2);
                if (parts[0] == c.Thread.EffectiveToken.User.Sid)
                {
                    root = 0x80000001;
                    path = parts.Length > 1 ? parts[1] : "";
                }
            }
            else return NtStatus.ObjectPathNotFound;
            parent = new(store, store.Root(root, c.Thread.EffectiveToken.User.Sid), RegistryStore.RootNames[root], tracked: false);
        }
        if (!ValidPath(path)) return NtStatus.ObjectNameInvalid;
        lock (store.Gate)
        {
            if (parent.Key.Deleted) return 0xC000017C;
            if (!CanAccessKey(c, parent, access)) return NtStatus.AccessDenied;
            var key = RegistryStore.Find(parent.Key, path);
            if (key is null) return NtStatus.ObjectNameNotFound;
            var handle = NewHandle(c, parent, key, path, access, (attributes.Attributes & 2) != 0);
            try { c.Write(c.Arg(0), handle); }
            catch { c.Handles.Close(handle); throw; }
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtQueryValueKey", ApiCategory.Registry, "ntdll!ZwQueryValueKey")]
    private static ulong NtQueryValueKey(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), QueryValue, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not RegistryKeyObject key) return NtStatus.ObjectTypeMismatch;
        if (c.Arg(1) == 0 || !c.Memory.IsWritable(c.Arg(5), 4)) return NtStatus.AccessViolation;
        var length = c.Read<ushort>(c.Arg(1));
        if ((length & 1) != 0) return NtStatus.InvalidParameter;
        var name = Encoding.Unicode.GetString(c.ReadBytes(c.Read<ulong>(c.Arg(1) + 8), length));
        lock (key.Store.Gate)
        {
            if (key.Key.Deleted) return 0xC000017C;
            if (!CanAccessKey(c, key, QueryValue)) return NtStatus.AccessDenied;
            if (!key.Key.Values.TryGetValue(name, out var value)) return NtStatus.ObjectNameNotFound;
            if (key.Path.Contains(@"\Services\RpcSs", StringComparison.OrdinalIgnoreCase) ||
                key.Path.Contains(@"\Services\RpcEptMapper", StringComparison.OrdinalIgnoreCase) ||
                key.Path.Contains(@"\Services\LSM", StringComparison.OrdinalIgnoreCase) ||
                key.Path.Contains(@"\Services\DcomLaunch", StringComparison.OrdinalIgnoreCase) ||
                key.Path.Contains(@"\Services\Themes", StringComparison.OrdinalIgnoreCase))
            {
                var data = value.Type is 1 or 2 ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0') :
                    value.Data.Length >= 4 ? BitConverter.ToUInt32(value.Data, 0).ToString() : Convert.ToHexString(value.Data);
                c.Runtime.Trace.Info($"service registry value: pid={c.Process.Id}, key={key.Path}, name={name}, type={value.Type}, data={data}",
                    c.Process.Id, c.Thread.Id);
            }
            var nameBytes = Encoding.Unicode.GetBytes(name);
            var header = c.Arg32(2) switch { 0 => 12, 1 => 20, 2 => 12, 4 => 8, _ => 0 };
            if (header == 0) return NtStatus.InvalidInfoClass;
            var dataOffset = c.Arg32(2) == 1 ? (20 + nameBytes.Length + 3) & ~3 : header;
            var required = c.Arg32(2) == 0 ? header + nameBytes.Length : dataOffset + value.Data.Length;
            c.Write(c.Arg(5), (uint)required);
            if (c.Arg32(4) < header || c.Arg(3) == 0) return NtStatus.BufferTooSmall;
            var bytes = new byte[required];
            if (c.Arg32(2) == 4)
            {
                BitConverter.TryWriteBytes(bytes.AsSpan(), value.Type);
                BitConverter.TryWriteBytes(bytes.AsSpan(4), (uint)value.Data.Length);
            }
            else
            {
                BitConverter.TryWriteBytes(bytes.AsSpan(4), value.Type);
                BitConverter.TryWriteBytes(bytes.AsSpan(8), (uint)(c.Arg32(2) == 0 ? nameBytes.Length :
                    c.Arg32(2) == 1 ? dataOffset : value.Data.Length));
            }
            if (c.Arg32(2) == 1)
            {
                BitConverter.TryWriteBytes(bytes.AsSpan(12), (uint)value.Data.Length);
                BitConverter.TryWriteBytes(bytes.AsSpan(16), (uint)nameBytes.Length);
                nameBytes.CopyTo(bytes, 20);
            }
            if (c.Arg32(2) == 0) nameBytes.CopyTo(bytes, 12);
            else value.Data.CopyTo(bytes, dataOffset);
            var count = (int)Math.Min(c.Arg32(4), (uint)required);
            if (!c.Memory.IsWritable(c.Arg(3), (uint)count)) return NtStatus.AccessViolation;
            c.WriteBytes(c.Arg(3), bytes.AsSpan(0, count));
            return count < required ? 0x80000005u : NtStatus.Success;
        }
    }
}
