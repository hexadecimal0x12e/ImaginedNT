using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class WorkerFactoryApis
{
    private static readonly nint HostNtdll = NativeLibrary.Load(Path.Combine(Environment.SystemDirectory, "ntdll.dll"));

    [VirtualApi("ntdll.dll", "NtCreateWorkerFactory", ApiCategory.Synchronization, "ntdll!ZwCreateWorkerFactory")]
    private static ulong Create(ApiCallContext c) => NativeWorkerFactory.Create(c);

    [VirtualApi("ntdll.dll", "NtQueryInformationWorkerFactory", ApiCategory.Synchronization, "ntdll!ZwQueryInformationWorkerFactory")]
    [VirtualApi("ntdll.dll", "NtSetInformationWorkerFactory", ApiCategory.Synchronization, "ntdll!ZwSetInformationWorkerFactory")]
    [VirtualApi("ntdll.dll", "NtShutdownWorkerFactory", ApiCategory.Synchronization, "ntdll!ZwShutdownWorkerFactory")]
    [VirtualApi("ntdll.dll", "NtReleaseWorkerFactoryWorker", ApiCategory.Synchronization, "ntdll!ZwReleaseWorkerFactoryWorker")]
    [VirtualApi("ntdll.dll", "NtWorkerFactoryWorkerReady", ApiCategory.Synchronization, "ntdll!ZwWorkerFactoryWorkerReady")]
    [VirtualApi("ntdll.dll", "NtWaitForWorkViaWorkerFactory", ApiCategory.Synchronization, "ntdll!ZwWaitForWorkViaWorkerFactory")]
    private static ulong Invoke(ApiCallContext c)
    {
        var access = c.Name switch
        {
            "NtReleaseWorkerFactoryWorker" => 1u,
            "NtWaitForWorkViaWorkerFactory" => 2u,
            "NtSetInformationWorkerFactory" => 4u,
            "NtQueryInformationWorkerFactory" => 8u,
            "NtWorkerFactoryWorkerReady" => 0x10u,
            _ => 0x20u
        };
        var lookup = c.Handles.TryGet(c.Arg(0), access, out var obj);
        if (lookup != NtStatus.Success) return lookup;
        if (obj is not NativeWorkerFactory factory) return NtStatus.ObjectTypeMismatch;
        if (c.Name == "NtShutdownWorkerFactory")
        {
            if (!c.Memory.IsWritable(c.Arg(1), 4)) return NtStatus.AccessViolation;
            var status = factory.Shutdown(out var pending);
            c.Write(c.Arg(1), pending);
            return status;
        }
        if (!NativeLibrary.TryGetExport(HostNtdll, c.Name, out var target)) return NtStatus.NotSupported;
        var result = NativeHandleBridge.Invoke(c, (ulong)target, virtualHandles: true);
        if (result == NtStatus.Success && c.Name == "NtQueryInformationWorkerFactory" && c.Arg32(1) == 7)
        {
            c.Write(c.Arg(2) + 72, factory.StartRoutine);
            c.Write(c.Arg(2) + 80, factory.StartParameter);
            c.Write(c.Arg(2) + 88, (ulong)c.Process.Id);
        }
        return result;
    }
}
