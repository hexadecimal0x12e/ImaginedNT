using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class LuidApis
{
    [VirtualApi("ntdll.dll", "NtAllocateLocallyUniqueId", ApiCategory.System, "ntdll!ZwAllocateLocallyUniqueId")]
    [VirtualApi("advapi32.dll", "AllocateLocallyUniqueId", ApiCategory.System)]
    private static ulong Allocate(ApiCallContext c)
    {
        var nt = c.Name.StartsWith("Nt", StringComparison.Ordinal);
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return nt ? NtStatus.AccessViolation : BoolResult(c, false, 998);
        c.Write(c.Arg(0), c.Runtime.AllocateLuid());
        return nt ? NtStatus.Success : 1UL;
    }
}
