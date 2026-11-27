using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Apis.System;

internal static class StateSeparationApis
{
    [VirtualApi("ext-ms-win-core-stateseparationext-l1-1-0.dll", "InitializeStateSeparation", ApiCategory.System)]
    private static ulong InitializeStateSeparation(ApiCallContext c)
    {
        // 来宾文件系统和注册表已隔离，无需初始化宿主的状态隔离。
        c.Runtime.Trace.Info("InitializeStateSeparation: using virtual filesystem and registry isolation",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }
}
