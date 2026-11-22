using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static unsafe partial class AlpcApis
{
    [VirtualApi("ntdll.dll", "NtCreatePort", ApiCategory.Object, "ntdll!ZwCreatePort")]
    [VirtualApi("ntdll.dll", "NtCreateWaitablePort", ApiCategory.Object, "ntdll!ZwCreateWaitablePort")]
    private static ulong CreateLpcPort(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var a = c.ReadObjectAttributes(c.Arg(1));
        if (c.Arg(1) != 0 && a.Length != 48) return NtStatus.InvalidParameter;
        if (a.RootDirectory != 0) return NtStatus.NotSupported;
        var name = a.FullPath;
        if (string.Equals(name, @"\SeLsaCommandPort", StringComparison.OrdinalIgnoreCase)) return SrmPortApis.CreateCallback(c);
        var nativeName = name is null ? null : @"\RPC Control\ImaginedNT-" + c.Runtime.AlpcNamespace + "-" +
            Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(name.ToUpperInvariant())));
        var security = ReadSecurity(c, a.SecurityDescriptor);
        lock (c.Process.LifecycleGate)
        lock (c.Runtime.StateGate)
        {
            if (c.Process.DisposalRequested || c.Process.IsTerminating || c.Runtime.IsBugChecked) return NtStatus.ProcessIsTerminating;
            fixed (char* text = nativeName)
            {
                var unicode = new UnicodeString { Length = (ushort)((nativeName?.Length ?? 0) * 2), MaximumLength = (ushort)((nativeName?.Length ?? 0) * 2), Buffer = (nint)text };
                var attributes = new NativeObjectAttributes { Length = 48, Name = (nint)(&unicode), Attributes = a.Attributes & 0x42 };
                var status = c.Name.Contains("Waitable") ? HostCreateWaitablePort(out var handle, name is null ? 0 : (nint)(&attributes), c.Arg32(2), c.Arg32(3), c.Arg32(4)) :
                    HostCreateLpcPort(out handle, name is null ? 0 : (nint)(&attributes), c.Arg32(2), c.Arg32(3), c.Arg32(4));
                if (status != NtStatus.Success) return status;
                using var port = new NativeAlpcPort(c.Process, handle, name, nativeName) { Security = security };
                c.Runtime.AlpcPorts.Add(port);
                var value = c.Handles.Create(port, 0x1F0001, inheritable: (a.Attributes & 2) != 0);
                if (value == 0) return NtStatus.AccessDenied;
                try { c.Write(c.Arg(0), value); }
                catch { c.Handles.Close(value); throw; }
                c.Runtime.Trace.Info($"LPC port created: name={name}, handle=0x{value:X}", c.Process.Id, c.Thread.Id);
                return NtStatus.Success;
            }
        }
    }

    [VirtualApi("ntdll.dll", "NtConnectPort", ApiCategory.Object, "ntdll!ZwConnectPort")]
    private static ulong ConnectLpcPort(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        if (!c.Memory.IsReadable(c.Arg(1), 16)) return NtStatus.AccessViolation;
        var length = c.Read<ushort>(c.Arg(1));
        var buffer = c.Read<ulong>(c.Arg(1) + 8);
        if ((length & 1) != 0 || length > c.Read<ushort>(c.Arg(1) + 2)) return NtStatus.InvalidParameter;
        if (!c.Memory.IsReadable(buffer, length)) return NtStatus.AccessViolation;
        var name = Encoding.Unicode.GetString(c.ReadBytes(buffer, length));
        if (c.Runtime.Options.MatchesTraceCommand(c.Process))
            c.Runtime.Trace.Info($"NtConnectPort name='{name}' qos=0x{c.Arg(2):X} view=0x{c.Arg(3):X} srv=0x{c.Arg(4):X}",
                c.Process.Id, c.Thread.Id);
        if (string.Equals(name, @"\SeRmCommandPort", StringComparison.OrdinalIgnoreCase)) return SrmPortApis.ConnectMonitor(c);
        if (c.Arg(3) != 0 || c.Arg(4) != 0) return NtStatus.NotSupported;
        NativeAlpcPort? server;
        lock (c.Runtime.StateGate)
        {
            server = c.Runtime.AlpcPorts.FirstOrDefault(p => !p.IsDisconnected && string.Equals(p.FullPath, name, StringComparison.OrdinalIgnoreCase));
            server?.AddRef();
        }
        if (server is null)
        {
            c.Runtime.Trace.Warn($"LPC endpoint unavailable: name={name}", c.Process.Id, c.Thread.Id);
            return NtStatus.ObjectNameNotFound;
        }
        try
        {
            if (server.Security is { } security && !security.Allows(c.Thread.EffectiveToken, 1)) return NtStatus.AccessDenied;
            if (!c.Memory.IsReadable(c.Arg(2), 12)) return NtStatus.AccessViolation;
            if (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 4) || c.Arg(7) != 0 && !c.Memory.IsWritable(c.Arg(7), 4)) return NtStatus.AccessViolation;
            if (c.Arg(6) != 0 && (c.Arg(7) == 0 || !c.Memory.IsWritable(c.Arg(6), c.Read<uint>(c.Arg(7))))) return NtStatus.AccessViolation;
            fixed (char* text = server.NativeName)
            {
                var unicode = new UnicodeString { Length = (ushort)(server.NativeName!.Length * 2), MaximumLength = (ushort)(server.NativeName.Length * 2), Buffer = (nint)text };
                var status = HostConnectLpcPort(out var handle, (nint)(&unicode), (nint)c.Arg(2), 0, 0, (nint)c.Arg(5), (nint)c.Arg(6), (nint)c.Arg(7));
                if (status != NtStatus.Success) return status;
                lock (c.Process.LifecycleGate)
                {
                    using var port = new NativeAlpcPort(c.Process, handle, null, null);
                    if (c.Process.DisposalRequested || c.Process.IsTerminating) return NtStatus.ProcessIsTerminating;
                    lock (c.Runtime.StateGate) c.Runtime.AlpcPorts.Add(port);
                    var value = c.Handles.Create(port, 0x1F0001);
                    try { c.Write(c.Arg(0), value); }
                    catch { c.Handles.Close(value); throw; }
                    return NtStatus.Success;
                }
            }
        }
        finally { server.Release(); }
    }

    [DllImport("ntdll.dll", EntryPoint = "NtCreatePort", ExactSpelling = true)]
    private static extern uint HostCreateLpcPort(out nint port, nint attributes, uint connectionLength, uint messageLength, uint poolUsage);
    [DllImport("ntdll.dll", EntryPoint = "NtCreateWaitablePort", ExactSpelling = true)]
    private static extern uint HostCreateWaitablePort(out nint port, nint attributes, uint connectionLength, uint messageLength, uint poolUsage);
    [DllImport("ntdll.dll", EntryPoint = "NtConnectPort", ExactSpelling = true)]
    private static extern uint HostConnectLpcPort(out nint port, nint name, nint qos, nint clientView, nint serverView, nint maximum, nint information, nint informationLength);
}
