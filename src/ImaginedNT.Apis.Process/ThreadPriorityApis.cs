using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;
using System.Runtime.InteropServices;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ThreadPriorityApis
{
    [VirtualApi("kernel32.dll", "SetThreadPriority", ApiCategory.Thread, "kernelbase!SetThreadPriority")]
    private static ulong SetThreadPriority(ApiCallContext c)
    {
        var status = FindThread(c, 0x20, out var thread);
        if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
        var value = c.ArgInt32(1);
        if (value is not (-15 or 15) && (value < -7 || value > 6 || thread!.Process.PriorityClass != 4 && (value < -2 || value > 2)))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        thread!.PriorityIncrement = value;
        thread.AbsoluteBasePriority = null;
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetThreadPriority", ApiCategory.Thread, "kernelbase!GetThreadPriority")]
    private static ulong GetThreadPriority(ApiCallContext c)
    {
        var status = FindThread(c, 0x40, out var thread);
        if (status == NtStatus.Success)
            return unchecked((uint)Math.Clamp(thread!.AbsoluteBasePriority is int absolute ? absolute - thread.Process.BasePriority : thread.PriorityIncrement, -15, 15));
        c.SetLastError(Win32FromStatus(status));
        return 0x7FFFFFFF;
    }

    [VirtualApi("ntdll.dll", "NtSetInformationThread", ApiCategory.Thread, "ntdll!ZwSetInformationThread")]
    private static ulong SetInformationThread(ApiCallContext c)
    {
        uint status;
        ImaginedThread? thread;
        if (c.Arg32(1) == 5)
        {
            if (c.Arg32(3) != 8) return NtStatus.InfoLengthMismatch;
            if (!c.Memory.IsReadable(c.Arg(2), 8)) return NtStatus.AccessViolation;
            status = FindThread(c, 0x80, out thread);
            if (status != NtStatus.Success) return status;
            var handle = c.Read<ulong>(c.Arg(2));
            AccessToken? token = null;
            if (handle != 0)
            {
                status = c.Handles.TryGet(handle, 4, out var obj);
                if (status != NtStatus.Success) return status;
                if (obj is not TokenObject t || !t.Impersonation) return 0xC00000A8;
                token = t.Token;
                var caller = c.Thread.EffectiveToken;
                var primary = c.Process.Token;
                var restoringOwnIdentity = thread!.Process == c.Process && token.User.Sid == primary.User.Sid &&
                    token.AuthenticationId == primary.AuthenticationId;
                if (!restoringOwnIdentity && token.User.Sid != caller.User.Sid && !caller.IsSystem &&
                    !caller.HasPrivilege("SeImpersonatePrivilege")) return NtStatus.PrivilegeNotHeld;
            }
            thread!.ImpersonationToken = token;
            return NtStatus.Success;
        }
        if (c.Arg32(1) == 44)
        {
            if (c.Arg32(3) != 8) return NtStatus.InfoLengthMismatch;
            if (!c.Memory.IsReadable(c.Arg(2), 8)) return NtStatus.AccessViolation;
            status = FindThread(c, 0x20, out thread);
            if (status != NtStatus.Success) return status;
            thread!.WorkOnBehalfTicket = c.Read<ulong>(c.Arg(2));
            return HostSetInformationThread(-2, 44, (nint)c.Arg(2), 8);
        }
        if (c.Arg32(1) is not (3 or 25))
        {
            c.Runtime.Trace.Warn($"NtSetInformationThread: unsupported class={c.Arg32(1)}, length={c.Arg32(3)}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        if (c.Arg32(3) != 4) return NtStatus.InfoLengthMismatch;
        status = FindThread(c, 0x20, out thread);
        if (status != NtStatus.Success) return status;
        var value = c.Read<int>(c.Arg(2));
        if (c.Arg32(1) == 3)
        {
            if (value is < -16 or > 16) return NtStatus.InvalidParameter;
            thread!.PriorityIncrement = value;
            thread.AbsoluteBasePriority = null;
        }
        else
        {
            if (value is < 1 or > 31) return NtStatus.InvalidParameter;
            if (value >= 16 && thread!.Process.PriorityClass != 4 && !c.Thread.EffectiveToken.IsSystem &&
                !c.Thread.EffectiveToken.HasPrivilege("SeIncreaseBasePriorityPrivilege")) return NtStatus.PrivilegeNotHeld;
            thread!.AbsoluteBasePriority = value;
        }
        c.Runtime.Trace.Emit(TraceKind.Thread, $"thread priority changed: target={thread.Id}, base={thread.BasePriority}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQueryInformationThread", ApiCategory.Thread, "ntdll!ZwQueryInformationThread")]
    private static ulong QueryInformationThread(ApiCallContext c)
    {
        var size = c.Arg32(1) switch { 9 => 8u, 25 => 4u, _ => 0u };
        if (size == 0) return NtStatus.InvalidInfoClass;
        if (c.Arg(4) != 0) c.Write(c.Arg(4), size);
        if (c.Arg32(3) != size) return NtStatus.InfoLengthMismatch;
        if (!c.Memory.IsWritable(c.Arg(2), size)) return NtStatus.AccessViolation;
        var status = FindThread(c, 0x40, out var thread);
        if (status != NtStatus.Success) return status;
        if (size == 8) c.Write(c.Arg(2), thread!.StartAddress);
        else c.Write(c.Arg(2), thread!.BasePriority);
        return NtStatus.Success;
    }

    private static uint FindThread(ApiCallContext c, uint access, out ImaginedThread? thread)
    {
        thread = c.Thread;
        if (c.Arg(0) == CurrentThreadPseudoHandle) return NtStatus.Success;
        var status = c.Handles.TryGet(c.Arg(0), access, out var obj);
        if (status == NtStatus.AccessDenied && access is 0x20 or 0x40)
            status = c.Handles.TryGet(c.Arg(0), access == 0x20 ? 0x400u : 0x800u, out obj);
        if (status != NtStatus.Success) return status;
        thread = (obj as ThreadObject)?.Thread;
        return thread is null ? NtStatus.ObjectTypeMismatch : NtStatus.Success;
    }

    [DllImport("ntdll.dll", EntryPoint = "NtSetInformationThread", ExactSpelling = true)]
    private static extern uint HostSetInformationThread(nint thread, uint informationClass, nint information, uint length);
}
