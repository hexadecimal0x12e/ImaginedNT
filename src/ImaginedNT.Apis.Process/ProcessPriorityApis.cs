using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ProcessPriorityApis
{
    [VirtualApi("kernel32.dll", "SetPriorityClass", ApiCategory.Process, "kernelbase!SetPriorityClass")]
    private static ulong SetPriorityClass(ApiCallContext c)
    {
        byte priority = c.Arg32(1) switch
        {
            0x40 => 1, 0x20 => 2, 0x80 => 3, 0x100 => 4, 0x4000 => 5, 0x8000 => 6, _ => 0
        };
        if (priority == 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        var status = SetPriority(c, priority, null);
        return BoolResult(c, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("ntdll.dll", "NtSetInformationProcess", ApiCategory.Process, "ntdll!ZwSetInformationProcess")]
    private static ulong SetInformationProcess(ApiCallContext c)
    {
        if (c.Arg32(1) == 52)
        {
            if (c.Arg32(3) != 8) return NtStatus.InfoLengthMismatch;
            if (!c.Memory.IsReadable(c.Arg(2), 8)) return NtStatus.AccessViolation;
            if (c.Arg(0) != CurrentProcessPseudoHandle) return NtStatus.NotSupported;
            return ProcessMitigationApis.SetPolicy(c.Process, c.Read<uint>(c.Arg(2)), c.Read<uint>(c.Arg(2) + 4));
        }
        if (c.Arg32(1) is 5 or 54)
        {
            if (c.Arg32(3) != 4) return NtStatus.InfoLengthMismatch;
            if (!c.Memory.IsReadable(c.Arg(2), 4)) return NtStatus.AccessViolation;
            var process = c.Process;
            if (c.Arg(0) != CurrentProcessPseudoHandle)
            {
                var status = c.Handles.TryGet(c.Arg(0), 0x200, out var obj);
                if (status != NtStatus.Success) return status;
                if (obj is SystemProcessObject) return NtStatus.AccessDenied;
                if (obj is not ProcessObject p) return NtStatus.ObjectTypeMismatch;
                process = p.Process;
            }
            if (process.IsTerminating) return NtStatus.ProcessIsTerminating;
            if (c.Arg32(1) == 54)
            {
                if (process.StrictHandleChecksPermanent && c.Read<uint>(c.Arg(2)) == 0) return NtStatus.AccessDenied;
                process.StrictHandleChecks = c.Read<uint>(c.Arg(2)) != 0;
            }
            else
            {
                var priority = c.Read<int>(c.Arg(2));
                if (priority is < 0 or > 31) return NtStatus.InvalidParameter;
                if (priority > 15 && !c.Thread.EffectiveToken.IsSystem && !c.Thread.EffectiveToken.HasPrivilege("SeIncreaseBasePriorityPrivilege")) return NtStatus.PrivilegeNotHeld;
                process.BasePriority = priority;
            }
            return NtStatus.Success;
        }
        if (c.Arg32(1) != 18)
        {
            c.Runtime.Trace.Warn($"NtSetInformationProcess: unsupported class={c.Arg32(1)}, length={c.Arg32(3)}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        if (c.Arg32(3) != 2) return NtStatus.InfoLengthMismatch;
        return SetPriority(c, c.Read<byte>(c.Arg(2) + 1), c.Read<byte>(c.Arg(2)) != 0);
    }

    private static uint SetPriority(ApiCallContext c, byte priority, bool? foreground)
    {
        if (priority is < 1 or > 6) return NtStatus.InvalidParameter;
        var process = c.Process;
        if (c.Arg(0) != CurrentProcessPseudoHandle)
        {
            var status = c.Handles.TryGet(c.Arg(0), 0x200, out var obj);
            if (status != NtStatus.Success) return status;
            if (obj is SystemProcessObject) return NtStatus.AccessDenied;
            if (obj is not ProcessObject p) return NtStatus.ObjectTypeMismatch;
            process = p.Process;
        }
        if (process.IsTerminating) return NtStatus.ProcessIsTerminating;
        if (priority == 4 && !c.Thread.EffectiveToken.IsSystem && !c.Thread.EffectiveToken.HasPrivilege("SeIncreaseBasePriorityPrivilege"))
            return NtStatus.PrivilegeNotHeld;
        process.PriorityClass = priority;
        process.BasePriority = priority switch { 1 => 4, 3 => 13, 4 => 24, 5 => 6, 6 => 10, _ => 8 };
        if (foreground is bool value) process.IsForeground = value;
        c.Runtime.Trace.Emit(TraceKind.Process, $"process priority changed: target={process.Id}, class={priority}, foreground={process.IsForeground}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }
}
