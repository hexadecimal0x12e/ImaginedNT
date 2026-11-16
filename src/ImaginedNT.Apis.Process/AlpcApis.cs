using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static unsafe partial class AlpcApis
{
    [VirtualApi("ntdll.dll", "NtAlpcConnectPort", ApiCategory.Object, "ntdll!ZwAlpcConnectPort")]
    [VirtualApi("ntdll.dll", "NtAlpcConnectPortEx", ApiCategory.Object, "ntdll!ZwAlpcConnectPortEx")]
    private static ulong ConnectPort(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        string? name;
        var extended = c.Name.EndsWith("Ex", StringComparison.Ordinal);
        if (extended)
        {
            if (!c.Memory.IsReadable(c.Arg(1), 48)) return NtStatus.AccessViolation;
            var attributes = c.ReadObjectAttributes(c.Arg(1));
            if (attributes.Length != 48) return NtStatus.InvalidParameter;
            name = attributes.FullPath;
        }
        else
        {
            if (!c.Memory.IsReadable(c.Arg(1), 16)) return NtStatus.AccessViolation;
            var length = c.Read<ushort>(c.Arg(1));
            var buffer = c.Read<ulong>(c.Arg(1) + 8);
            if ((length & 1) != 0 || length > c.Read<ushort>(c.Arg(1) + 2)) return NtStatus.InvalidParameter;
            if (!c.Memory.IsReadable(buffer, length)) return NtStatus.AccessViolation;
            name = Encoding.Unicode.GetString(c.ReadBytes(buffer, length));
        }
        if (string.Equals(name, @"\RPC Control\LSARPC_ENDPOINT", StringComparison.OrdinalIgnoreCase))
            name = @"\RPC Control\lsasspirpc";
        if (name is null || !name.StartsWith(@"\RPC Control\", StringComparison.OrdinalIgnoreCase)) return NtStatus.ObjectNameInvalid;
        NativeAlpcPort? server;
        lock (c.Runtime.StateGate)
        {
            server = c.Runtime.AlpcPorts.FirstOrDefault(p => !p.IsDisconnected && p.NativeName is not null &&
                string.Equals(p.FullPath, name, StringComparison.OrdinalIgnoreCase));
            server?.AddRef();
        }
        if (server is null)
        {
            c.Runtime.Trace.Warn($"ALPC endpoint unavailable: name={name}", c.Process.Id, c.Thread.Id);
            return NtStatus.ObjectNameNotFound;
        }
        try
        {
            if (server.Security is { } security && !security.Allows(c.Thread.EffectiveToken, 1))
            {
                c.Runtime.Trace.Warn($"ALPC access denied: name={name}, client={c.Thread.EffectiveToken.User.Sid}, check=port DACL", c.Process.Id, c.Thread.Id);
                return NtStatus.AccessDenied;
            }
            if (c.Arg(5) != 0)
            {
                if (extended)
                {
                    ResourceSecurity? requirements;
                    try { requirements = ReadSecurity(c, c.Arg(5)); }
                    catch (ArgumentException) { return NtStatus.InvalidParameter; }
                    if (requirements is not null && !requirements.Allows(server.Owner.Token, 1))
                    {
                        c.Runtime.Trace.Warn($"ALPC access denied: name={name}, server={server.Owner.Token.User.Sid}, check=required server DACL; " +
                            string.Join(", ", requirements.Rules.Select(r => $"{r.Principal}:0x{r.Access:X}:{r.Allowed}")) +
                            $"; flags=0x{c.Arg32(4):X}, message=0x{c.Arg(6):X}, length={(c.Arg(7) == 0 ? 0 : c.Read<ulong>(c.Arg(7)))}, outAttributes=0x{c.Arg(8):X}, inAttributes=0x{c.Arg(9):X}, allocated=0x{(c.Arg(9) == 0 ? 0 : c.Read<uint>(c.Arg(9))):X8}", c.Process.Id, c.Thread.Id);
                        return NtStatus.ServerSidMismatch;
                    }
                }
                else
                {
                    var requiredSid = new SecurityIdentifier(c.ReadBytes(c.Arg(5), 8 + 4 * c.Read<byte>(c.Arg(5) + 1)), 0).Value;
                    if (requiredSid != server.Owner.Token.User.Sid)
                    {
                        c.Runtime.Trace.Warn($"ALPC required server SID mismatch: name={name}, required={requiredSid}, actual={server.Owner.Token.User.Sid}", c.Process.Id, c.Thread.Id);
                        return NtStatus.ServerSidMismatch;
                    }
                }
            }
            uint flags = 0;
            if (c.Arg(2) != 0)
            {
                var attributes = c.ReadObjectAttributes(c.Arg(2));
                if (attributes.Length != 48 || attributes.RootDirectory != 0 || attributes.Name is not null) return NtStatus.InvalidParameter;
                flags = attributes.Attributes & 2;
            }
            if (c.Arg(3) != 0 && !c.Memory.IsReadable(c.Arg(3), 72)) return NtStatus.AccessViolation;
            if (c.Arg(10) != 0 && !c.Memory.IsReadable(c.Arg(10), 8)) return NtStatus.AccessViolation;
            if (c.Arg(7) != 0 && !c.Memory.IsWritable(c.Arg(7), 8)) return NtStatus.AccessViolation;
            if (c.Arg(6) != 0 && (c.Arg(7) == 0 || !c.Memory.IsWritable(c.Arg(6), c.Read<ulong>(c.Arg(7))))) return NtStatus.AccessViolation;
            // Handle and section attributes require their own virtual object translation.
            foreach (var index in new[] { 8, 9 })
            {
                if (c.Arg(index) == 0) continue;
                if (!c.Memory.IsWritable(c.Arg(index), 8)) return NtStatus.AccessViolation;
                if ((c.Read<uint>(c.Arg(index)) & ~0x20000000u) != 0) return NtStatus.NotSupported;
                if (!c.Memory.IsWritable(c.Arg(index), c.Read<uint>(c.Arg(index)) == 0 ? 8u : 40u)) return NtStatus.AccessViolation;
            }
            fixed (char* text = server.NativeName)
            {
                var unicode = new UnicodeString { Length = (ushort)(server.NativeName!.Length * 2), MaximumLength = (ushort)(server.NativeName.Length * 2), Buffer = (nint)text };
                var attributes = new NativeObjectAttributes { Length = 48, Attributes = flags };
                var length = c.Arg(7) == 0 ? 0 : c.Read<ulong>(c.Arg(7));
                if (length > 0x10000) return NtStatus.InvalidParameter;
                var original = c.Arg(6) == 0 ? null : c.ReadBytes(c.Arg(6), checked((int)length));
                if (string.Equals(name, @"\RPC Control\epmapper", StringComparison.OrdinalIgnoreCase))
                    c.Runtime.Trace.Warn($"epmapper connect: pid={c.Process.Id}, extended={extended}, flags=0x{c.Arg32(4):X}, serverSid=0x{c.Arg(5):X}, message={(original is null ? "none" : Convert.ToHexString(original))}, length={length}, outAttributes=0x{c.Arg(8):X}, inAttributes=0x{c.Arg(9):X}", c.Process.Id, c.Thread.Id);
                nint handle;
                uint status;
                do
                {
                    if (c.Process.IsTerminating || c.Runtime.IsBugChecked) return NtStatus.ProcessIsTerminating;
                    long timeout = -1000000;
                    status = HostConnectPort(out handle, (nint)(&unicode), (nint)(&attributes), (nint)c.Arg(3), c.Arg32(4), 0,
                        (nint)c.Arg(6), (nint)c.Arg(7), (nint)c.Arg(8), (nint)c.Arg(9), c.Arg(10) == 0 ? (nint)(&timeout) : (nint)c.Arg(10));
                    if (status != NtStatus.WaitTimeout || c.Arg(10) != 0) break;
                    if (handle != 0) new Microsoft.Win32.SafeHandles.SafeFileHandle(handle, true).Dispose();
                    if (c.Arg(7) != 0) c.Write(c.Arg(7), length);
                    if (original is not null) c.WriteBytes(c.Arg(6), original);
                } while (true);
                if (status != NtStatus.Success) return status;
                lock (c.Process.LifecycleGate)
                {
                    using var port = new NativeAlpcPort(c.Process, handle, server.FullPath, server.NativeName)
                    {
                        ImpersonationLevel = c.Arg(3) == 0 ? 0 : c.Read<uint>(c.Arg(3) + 8),
                        DynamicTracking = c.Arg(3) != 0 && c.Read<byte>(c.Arg(3) + 12) != 0,
                        ConnectionToken = c.Thread.EffectiveToken.Clone()
                    };
                    if (c.Process.DisposalRequested || c.Process.IsTerminating) return NtStatus.ProcessIsTerminating;
                    lock (c.Runtime.StateGate) c.Runtime.AlpcPorts.Add(port);
                    var value = c.Handles.Create(port, 0x1F0001, inheritable: flags != 0);
                    try { c.Write(c.Arg(0), value); }
                    catch { c.Handles.Close(value); throw; }
                    c.Runtime.Trace.Info($"ALPC connected: name={name}, handle=0x{value:X}", c.Process.Id, c.Thread.Id);
                    return NtStatus.Success;
                }
            }
        }
        finally { server.Release(); }
    }

    [VirtualApi("ntdll.dll", "NtAlpcCreatePort", ApiCategory.Object, "ntdll!ZwAlpcCreatePort")]
    private static ulong CreatePort(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var a = c.ReadObjectAttributes(c.Arg(1));
        if (c.Arg(1) != 0 && a.Length != 48) return NtStatus.InvalidParameter;
        var name = a.FullPath;
        if (name is not null && !name.StartsWith(@"\RPC Control\", StringComparison.OrdinalIgnoreCase)) return NtStatus.NotSupported;
        if (a.RootDirectory != 0)
        {
            var status = c.Handles.TryGet(a.RootDirectory, 4, out var root);
            if (status != NtStatus.Success) return status;
            if (root is not DirectoryObject) return NtStatus.ObjectTypeMismatch;
        }
        if (c.Arg(2) != 0 && !c.Memory.IsReadable(c.Arg(2), 72)) return NtStatus.AccessViolation;
        ResourceSecurity? security;
        try { security = ReadSecurity(c, a.SecurityDescriptor); }
        catch (ArgumentException) { return NtStatus.InvalidParameter; }
        var nativeName = name is null ? null : @"\RPC Control\ImaginedNT-" + c.Runtime.AlpcNamespace + "-" +
            Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(name.ToUpperInvariant())));
        lock (c.Process.LifecycleGate)
        lock (c.Runtime.StateGate)
        {
            if (c.Process.DisposalRequested || c.Process.IsTerminating || c.Runtime.IsBugChecked) return NtStatus.ProcessIsTerminating;
            if (name is not null && c.Runtime.AlpcPorts.Any(p => !p.IsDisconnected && string.Equals(p.FullPath, name, StringComparison.OrdinalIgnoreCase)))
                return NtStatus.ObjectNameCollision;
            fixed (char* text = nativeName)
            {
                var unicode = new UnicodeString { Length = (ushort)((nativeName?.Length ?? 0) * 2), MaximumLength = (ushort)((nativeName?.Length ?? 0) * 2), Buffer = (nint)text };
                var attributes = new NativeObjectAttributes { Length = 48, Name = (nint)(&unicode), Attributes = a.Attributes & 0x42 };
                var status = HostCreatePort(out var handle, name is null ? 0 : (nint)(&attributes), (nint)c.Arg(2));
                if (status != NtStatus.Success)
                {
                    c.Runtime.Trace.Warn($"ALPC port creation failed: name={name}, status=0x{status:X8}", c.Process.Id, c.Thread.Id);
                    return status;
                }
                using var port = new NativeAlpcPort(c.Process, handle, name, nativeName) { Security = security };
                c.Runtime.AlpcPorts.Add(port);
                // The creating server receives its initial port handle; apply the DACL to later client opens.
                var value = c.Handles.Create(port, 0x1F0001, inheritable: (a.Attributes & 2) != 0, bypassSecurity: true);
                if (value == 0)
                    c.Runtime.Trace.Warn($"ALPC port handle denied: name={name}, user={c.Thread.EffectiveToken.User.Sid}, groups={string.Join(',', c.Thread.EffectiveToken.Groups.Select(g => g.Sid))}, " +
                        $"allowed=0x{security?.GetAllowedAccess(c.Thread.EffectiveToken):X8}, rules={string.Join(';', security?.Rules.Select(r => $"{r.Principal}:0x{r.Access:X}:{r.Allowed}") ?? [])}", c.Process.Id, c.Thread.Id);
                try { c.Write(c.Arg(0), value); }
                catch { c.Handles.Close(value); throw; }
                c.Runtime.Trace.Emit(TraceKind.Object, $"ALPC port created: name={name}, handle=0x{value:X}, identity={c.Thread.EffectiveToken.User.Sid}, " +
                    $"attributes={(c.Arg(2) == 0 ? "default" : Convert.ToHexString(c.ReadBytes(c.Arg(2), 72)))}", c.Process.Id, c.Thread.Id);
                return NtStatus.Success;
            }
        }
    }

    [VirtualApi("ntdll.dll", "NtAlpcSetInformation", ApiCategory.Object, "ntdll!ZwAlpcSetInformation")]
    private static ulong SetInformation(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort) return NtStatus.ObjectTypeMismatch;
        if (c.Arg32(1) is not (1 or 2))
        {
            c.Runtime.Trace.Warn($"NtAlpcSetInformation: unsupported class={c.Arg32(1)}, length={c.Arg32(3)}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        if (c.Arg32(3) != (c.Arg32(1) == 1 ? 72 : 16)) return NtStatus.InfoLengthMismatch;
        if (!c.Memory.IsReadable(c.Arg(2), c.Arg32(3))) return NtStatus.AccessViolation;
        status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        try
        {
            if (c.Arg32(1) == 1) return HostSetInformation(port!.GetNativeHandle(), 1, (nint)c.Arg(2), 72);
            status = c.Handles.AcquireNative(c.Read<ulong>(c.Arg(2) + 8), true, out var completion);
            if (status != NtStatus.Success) return status;
            try
            {
                var association = new CompletionAssociation { Key = c.Read<ulong>(c.Arg(2)), Port = completion!.GetNativeHandle() };
                return HostSetInformation(port!.GetNativeHandle(), 2, (nint)(&association), 16);
            }
            finally { completion!.Release(); }
        }
        finally { port!.Release(); }
    }

    [VirtualApi("ntdll.dll", "NtAlpcDisconnectPort", ApiCategory.Object, "ntdll!ZwAlpcDisconnectPort")]
    private static ulong Disconnect(ApiCallContext c)
    {
        if (c.Arg32(1) > 1) return NtStatus.InvalidParameter;
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        return status != NtStatus.Success ? status : obj is NativeAlpcPort port ? port.Disconnect(c.Arg32(1)) : NtStatus.ObjectTypeMismatch;
    }

    [VirtualApi("ntdll.dll", "NtAlpcQueryInformation", ApiCategory.Object, "ntdll!ZwAlpcQueryInformation")]
    private static ulong QueryInformation(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort port) return NtStatus.ObjectTypeMismatch;
        var size = c.Arg32(1) switch { 0 => 16u, 12 => 8u, _ => 0u };
        if (size == 0) return NtStatus.InvalidInfoClass;
        if (c.Arg(4) != 0) c.Write(c.Arg(4), size);
        if (c.Arg32(3) < size) return NtStatus.InfoLengthMismatch;
        if (!c.Memory.IsWritable(c.Arg(2), size)) return NtStatus.AccessViolation;
        if (c.Arg32(1) == 12)
        {
            c.Write(c.Arg(2), port.Owner.SessionId);
            c.Write(c.Arg(2) + 4, (uint)port.Owner.Id);
            return NtStatus.Success;
        }
        status = c.Handles.AcquireNative(c.Arg(0), true, out var native);
        if (status != NtStatus.Success) return status;
        try { return HostQueryInformation(native!.GetNativeHandle(), 0, (nint)c.Arg(2), size, (nint)c.Arg(4)); }
        finally { native!.Release(); }
    }

    private static ResourceSecurity? ReadSecurity(ApiCallContext c, ulong descriptor)
    {
        if (descriptor == 0) return new ResourceSecurity([new(c.Thread.EffectiveToken.User.Sid, 0x1F0001), new("S-1-5-18", 0x1F0001)]);
        if (c.Read<byte>(descriptor) != 1) throw new ArgumentException("SECURITY_DESCRIPTOR");
        var control = c.Read<ushort>(descriptor + 2);
        if ((control & 4) == 0) return null;
        var acl = (control & 0x8000) != 0 ? c.Read<uint>(descriptor + 16) : c.Read<ulong>(descriptor + 32);
        if (acl == 0) return null;
        if ((control & 0x8000) != 0) acl += descriptor;
        var size = c.Read<ushort>(acl + 2);
        if (size < 8) throw new ArgumentException("ACL");
        var rules = new List<AccessRule>();
        var offset = 8u;
        for (var i = 0; i < c.Read<ushort>(acl + 4); i++)
        {
            if (offset + 8 > size) throw new ArgumentException("ACE");
            var ace = acl + offset;
            var length = c.Read<ushort>(ace + 2);
            var type = c.Read<byte>(ace);
            if (length < 16 || offset + length > size || type > 1) throw new ArgumentException("ACE");
            {
                var mask = c.Read<uint>(ace + 4);
                if ((mask & 0x10000000) != 0) mask = (mask & ~0x10000000u) | 0x1F0001;
                if ((mask & 0xE0000000) != 0) mask = (mask & ~0xE0000000u) | 0x20001;
                rules.Add(new(new SecurityIdentifier(c.ReadBytes(ace + 8, length - 8), 0).Value, mask, type == 0, c.Read<byte>(ace + 1)));
            }
            offset += length;
        }
        return new(rules);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString { public ushort Length, MaximumLength; public nint Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeObjectAttributes { public uint Length; public nint Root, Name; public uint Attributes; public nint Security, Qos; }
    [StructLayout(LayoutKind.Sequential)]
    private struct CompletionAssociation { public ulong Key; public nint Port; }

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcCreatePort", ExactSpelling = true)]
    private static extern uint HostCreatePort(out nint port, nint attributes, nint portAttributes);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcConnectPort", ExactSpelling = true)]
    private static extern uint HostConnectPort(out nint port, nint name, nint attributes, nint portAttributes, uint flags,
        nint serverSid, nint message, nint length, nint outAttributes, nint inAttributes, nint timeout);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcSetInformation", ExactSpelling = true)]
    private static extern uint HostSetInformation(nint port, uint infoClass, nint information, uint size);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcQueryInformation", ExactSpelling = true)]
    private static extern uint HostQueryInformation(nint port, uint infoClass, nint information, uint size, nint returnLength);
}

