using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class CompletionPacketApis
{
    private static readonly nint HostNtdll = NativeLibrary.Load(Path.Combine(Environment.SystemDirectory, "ntdll.dll"));

    [VirtualApi("ntdll.dll", "NtCreateTimer", ApiCategory.Synchronization, "ntdll!ZwCreateTimer")]
    [VirtualApi("ntdll.dll", "NtSetTimer", ApiCategory.Synchronization, "ntdll!ZwSetTimer")]
    [VirtualApi("ntdll.dll", "NtSetTimerEx", ApiCategory.Synchronization, "ntdll!ZwSetTimerEx")]
    [VirtualApi("ntdll.dll", "NtCancelTimer", ApiCategory.Synchronization, "ntdll!ZwCancelTimer")]
    [VirtualApi("ntdll.dll", "NtQueryTimer", ApiCategory.Synchronization, "ntdll!ZwQueryTimer")]
    private static ulong Timer(ApiCallContext c)
    {
        switch (c.Name)
        {
            case "NtSetTimer":
                if (c.Arg(2) != 0 || c.ArgBool(4)) return NtStatus.NotSupported;
                if (!c.Memory.IsReadable(c.Arg(1), 8) || c.Arg(6) != 0 && !c.Memory.IsWritable(c.Arg(6), 1))
                    return NtStatus.AccessViolation;
                break;
            case "NtSetTimerEx":
                if (c.Arg32(1) != 0) return NtStatus.InvalidInfoClass;
                if (c.Arg32(3) != 48) return NtStatus.InfoLengthMismatch;
                if (!c.Memory.IsReadable(c.Arg(2), 48)) return NtStatus.AccessViolation;
                if (c.Read<ulong>(c.Arg(2) + 8) != 0 || c.Read<ulong>(c.Arg(2) + 24) != 0)
                    return NtStatus.NotSupported;
                var previous = c.Read<ulong>(c.Arg(2) + 40);
                if (previous != 0 && !c.Memory.IsWritable(previous, 1)) return NtStatus.AccessViolation;
                break;
            case "NtCancelTimer":
                if (c.Arg(1) != 0 && !c.Memory.IsWritable(c.Arg(1), 1)) return NtStatus.AccessViolation;
                break;
            case "NtQueryTimer":
                if (c.Arg32(1) != 0) return NtStatus.InvalidInfoClass;
                if (c.Arg32(3) != 16) return NtStatus.InfoLengthMismatch;
                if (!c.Memory.IsWritable(c.Arg(2), 16) || c.Arg(4) != 0 && !c.Memory.IsWritable(c.Arg(4), 4))
                    return NtStatus.AccessViolation;
                break;
        }
        if (c.Name != "NtCreateTimer")
        {
            var status = c.Handles.TryGet(c.Arg(0), c.Name == "NtQueryTimer" ? 1u : 2u, out _);
            if (status != NtStatus.Success) return status;
        }
        return Invoke(c);
    }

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
