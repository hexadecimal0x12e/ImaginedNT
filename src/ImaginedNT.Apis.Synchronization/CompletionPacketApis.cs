using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class CompletionPacketApis
{
    private static readonly nint HostNtdll = NativeLibrary.Load(Path.Combine(Environment.SystemDirectory, "ntdll.dll"));

    [VirtualApi("ntdll.dll", "NtCreateTimer2", ApiCategory.Synchronization, "ntdll!ZwCreateTimer2")]
    [VirtualApi("ntdll.dll", "NtSetTimer2", ApiCategory.Synchronization, "ntdll!ZwSetTimer2")]
    [VirtualApi("ntdll.dll", "NtCancelTimer2", ApiCategory.Synchronization, "ntdll!ZwCancelTimer2")]
    private static ulong Timer2(ApiCallContext c)
    {
        if (c.Name == "NtCreateTimer2" && (c.Arg(1) != 0 || c.Arg(2) != 0 || (c.Arg32(3) & 2) != 0))
            return NtStatus.NotSupported;
        return NativeLibrary.TryGetExport(HostNtdll, c.Name, out var target)
            ? NativeHandleBridge.Invoke(c, (ulong)target, virtualHandles: true) : NtStatus.NotSupported;
    }

    [VirtualApi("ntdll.dll", "NtCreateIoCompletion", ApiCategory.Synchronization, "ntdll!ZwCreateIoCompletion")]
    [VirtualApi("ntdll.dll", "NtSetIoCompletion", ApiCategory.Synchronization, "ntdll!ZwSetIoCompletion")]
    [VirtualApi("ntdll.dll", "NtQueryIoCompletion", ApiCategory.Synchronization, "ntdll!ZwQueryIoCompletion")]
    [VirtualApi("ntdll.dll", "NtCreateWaitCompletionPacket", ApiCategory.Synchronization, "ntdll!ZwCreateWaitCompletionPacket")]
    [VirtualApi("ntdll.dll", "NtAssociateWaitCompletionPacket", ApiCategory.Synchronization, "ntdll!ZwAssociateWaitCompletionPacket")]
    [VirtualApi("ntdll.dll", "NtCancelWaitCompletionPacket", ApiCategory.Synchronization, "ntdll!ZwCancelWaitCompletionPacket")]
    private static ulong Invoke(ApiCallContext c)
    {
        // 只创建匿名内核队列；所有输入和输出句柄都由来宾句柄表管理。
        if (c.Name.StartsWith("NtCreate", StringComparison.Ordinal) && c.Arg(2) != 0)
        {
            var a = c.ReadObjectAttributes(c.Arg(2));
            if (a.Length != 48) return NtStatus.InvalidParameter;
            if (a.RootDirectory != 0 || !string.IsNullOrEmpty(a.Name)) return NtStatus.NotSupported;
        }
        return NativeLibrary.TryGetExport(HostNtdll, c.Name, out var target)
            ? NativeHandleBridge.Invoke(c, (ulong)target, virtualHandles: true) : NtStatus.NotSupported;
    }
}
