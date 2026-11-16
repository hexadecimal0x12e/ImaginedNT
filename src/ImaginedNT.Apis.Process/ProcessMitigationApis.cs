using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ProcessMitigationApis
{
    [VirtualApi("kernel32.dll", "SetProcessMitigationPolicy", ApiCategory.Process, "kernelbase!SetProcessMitigationPolicy")]
    private static ulong SetMitigation(ApiCallContext c)
    {
        if (c.Arg(2) != 4) return BoolResult(c, false, Win32Error.InvalidParameter);
        if (!c.Memory.IsReadable(c.Arg(1), 4)) return BoolResult(c, false, 998);
        var status = SetPolicy(c.Process, c.Arg32(0), c.Read<uint>(c.Arg(1)));
        return BoolResult(c, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("kernel32.dll", "GetProcessMitigationPolicy", ApiCategory.Process, "kernelbase!GetProcessMitigationPolicy")]
    private static ulong GetMitigation(ApiCallContext c)
    {
        var process = c.Process;
        if (c.Arg(0) != CurrentProcessPseudoHandle)
        {
            var status = c.Handles.TryGet(c.Arg(0), 0x1000, out var obj);
            if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
            if (obj is not ProcessObject p) return BoolResult(c, false, Win32Error.InvalidHandle);
            process = p.Process;
        }
        if (c.Arg(3) != 4) return BoolResult(c, false, Win32Error.InvalidParameter);
        if (!c.Memory.IsWritable(c.Arg(2), 4)) return BoolResult(c, false, 998);
        uint flags = c.Arg32(1) switch
        {
            2 => (process.StrictHandleChecks ? 1u : 0u) | (process.StrictHandleChecksPermanent ? 2u : 0u),
            6 => process.DisableExtensionPoints ? 1u : 0u,
            8 => process.DisableNonSystemFonts ? 1u : 0u,
            9 => process.NoRemoteImages ? 1u : 0u,
            _ => uint.MaxValue
        };
        if (flags == uint.MaxValue) return BoolResult(c, false, Win32Error.NotSupported);
        c.Write(c.Arg(2), flags);
        return 1;
    }

    internal static uint SetPolicy(ImaginedProcess process, uint policy, uint flags)
    {
        if (process.IsTerminating) return NtStatus.ProcessIsTerminating;
        if (policy == 2)
        {
            if ((flags & ~3u) != 0) return NtStatus.InvalidParameter;
            if (process.StrictHandleChecksPermanent && (flags & 1) == 0) return NtStatus.AccessDenied;
            process.StrictHandleChecks = (flags & 1) != 0;
            process.StrictHandleChecksPermanent |= (flags & 2) != 0;
        }
        else
        {
            if (policy is not (6 or 8 or 9)) return NtStatus.NotSupported;
            if ((flags & ~1u) != 0) return NtStatus.NotSupported;
            switch (policy)
            {
                case 6: process.DisableExtensionPoints = flags != 0; break;
                case 8: process.DisableNonSystemFonts = flags != 0; break;
                case 9: process.NoRemoteImages = flags != 0; break;
            }
        }
        process.Trace.Info($"process mitigation set: policy={policy}, flags=0x{flags:X}", process.Id);
        return NtStatus.Success;
    }
}
