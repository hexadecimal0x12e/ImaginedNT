using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ProcessInformationApis
{
    private const uint SystemQueryAccess = 0x0002_1410;

    private static ulong OpenSystemProcess(ApiCallContext ctx, uint access, bool inherit)
    {
        using var obj = new SystemProcessObject(ctx.Runtime);
        return ctx.Handles.Create(obj, (access & 0x0200_0000) != 0 ? SystemQueryAccess : access, inheritable: inherit);
    }

    [VirtualApi("kernel32.dll", "OpenProcess", ApiCategory.Process, "kernelbase!OpenProcess")]
    private static ulong OpenProcess(ApiCallContext ctx)
    {
        if (ctx.ArgInt32(2) == ProcessInformation.SystemProcessId)
        {
            if ((ctx.Arg32(0) & ~(SystemQueryAccess | 0x0200_0000u)) != 0)
                return BoolResult(ctx, false, Win32Error.AccessDenied);
            return OpenSystemProcess(ctx, ctx.Arg32(0), ctx.ArgBool(1));
        }
        var process = ctx.Runtime.GetProcessById(ctx.ArgInt32(2));
        if (process is null || process.IsTerminating)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        if (!CanOpenProcess(ctx, process, ctx.Arg32(0))) return BoolResult(ctx, false, Win32Error.AccessDenied);
        using var obj = new ProcessObject(process);
        return ctx.Handles.Create(obj, ctx.Arg32(0), inheritable: ctx.ArgBool(1));
    }

    [VirtualApi("ntdll.dll", "NtOpenProcess", ApiCategory.Process, "ntdll!ZwOpenProcess")]
    private static ulong NtOpenProcess(ApiCallContext ctx)
    {
        if (ctx.Arg(0) == 0 || ctx.Arg(3) == 0) return NtStatus.InvalidParameter;
        ctx.Write(ctx.Arg(0), 0UL);
        var id = ctx.Read<ulong>(ctx.Arg(3));
        if (id == ProcessInformation.SystemProcessId)
        {
            if ((ctx.Arg32(1) & ~(SystemQueryAccess | 0x0200_0000u)) != 0) return NtStatus.AccessDenied;
            ctx.Write(ctx.Arg(0), OpenSystemProcess(ctx, ctx.Arg32(1),
                ctx.Arg(2) != 0 && (ctx.Read<uint>(ctx.Arg(2) + 24) & 2) != 0));
            return NtStatus.Success;
        }
        var process = id <= int.MaxValue ? ctx.Runtime.GetProcessById((int)id) : null;
        if (process is null || process.IsTerminating) return NtStatus.InvalidCid;
        if (!CanOpenProcess(ctx, process, ctx.Arg32(1))) return NtStatus.AccessDenied;
        using var obj = new ProcessObject(process);
        ctx.Write(ctx.Arg(0), ctx.Handles.Create(obj, ctx.Arg32(1),
            inheritable: ctx.Arg(2) != 0 && (ctx.Read<uint>(ctx.Arg(2) + 24) & 2) != 0));
        return NtStatus.Success;
    }

    private static bool CanOpenProcess(ApiCallContext ctx, ImaginedProcess process, uint desiredAccess)
    {
        var token = ctx.Thread.EffectiveToken;
        if (token.IsSystem || token.User.Sid == process.Token.User.Sid || token.HasPrivilege("SeDebugPrivilege"))
            return true;
        // Windows permits any authenticated caller to open with read-only query/synchronize access.
        // PROCESS_QUERY_INFORMATION(0x0400) | PROCESS_QUERY_LIMITED_INFORMATION(0x1000) |
        // PROCESS_VM_READ(0x0010) | SYNCHRONIZE(0x00100000)
        const uint readOnlyMask = 0x0010_1410;
        if ((desiredAccess & ~readOnlyMask) == 0) return true;
        // Allow terminate/suspend of processes in the same interactive session.
        // PROCESS_TERMINATE(0x0001) | PROCESS_SUSPEND_RESUME(0x0800) | SYNCHRONIZE(0x00100000)
        const uint terminateMask = 0x0010_0801;
        if ((desiredAccess & ~(readOnlyMask | terminateMask)) == 0 &&
            ctx.Process.SessionId != 0 && ctx.Process.SessionId == process.SessionId)
            return true;
        return false;
    }

    /// <summary>
    /// Opens a thread handle from a CLIENT_ID.  Sechost's service-status notifications call
    /// kernelbase!OpenThread on the caller's own thread to build the wait; without this the
    /// SCM notification path fails with STATUS_NOT_IMPLEMENTED and winlogon treats the
    /// post-LogonUI service-start step as fatal (and ends the session).
    /// </summary>
    [VirtualApi("ntdll.dll", "NtOpenThread", ApiCategory.Process, "ntdll!ZwOpenThread")]
    private static ulong NtOpenThread(ApiCallContext ctx)
    {
        if (ctx.Arg(0) == 0 || ctx.Arg(3) == 0) return NtStatus.InvalidParameter;
        ctx.Write(ctx.Arg(0), 0UL);
        var processId = ctx.Read<ulong>(ctx.Arg(3));
        var threadId = (uint)ctx.Read<ulong>(ctx.Arg(3) + 8);
        var process = processId is 0 || processId > int.MaxValue
            ? ctx.Process
            : ctx.Runtime.GetProcessById((int)processId) ?? ctx.Process;
        ImaginedThread? thread = threadId == 0xFFFF_FFFF ? ctx.Thread : process.FindThreadByVirtualId((int)threadId);
        thread ??= process.Threads.FirstOrDefault(t => t.NativeId == threadId);
        if (thread is null || process.IsTerminating)
        {
            ctx.Runtime.Trace.Info($"NtOpenThread: pid={processId}, tid={threadId} -> STATUS_INVALID_CID",
                ctx.Process.Id, ctx.Thread.Id);
            return NtStatus.InvalidCid;
        }
        var inherit = ctx.Arg(2) != 0 && (ctx.Read<uint>(ctx.Arg(2) + 24) & 2) != 0;
        using var obj = new ThreadObject(thread);
        // The guest only formats/duplicates the handle after opening it, so grant the full
        // thread access mask instead of replaying the requested subset.
        var handle = ctx.Handles.Create(obj, 0x001F_03FF, inheritable: inherit);
        ctx.Write(ctx.Arg(0), handle);
        ctx.Runtime.Trace.Info($"NtOpenThread: pid={process.Id}, tid={thread.Id} (native={thread.NativeId}), " +
            $"access=0x{ctx.Arg32(1):X} -> handle=0x{handle:X}", ctx.Process.Id, ctx.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("kernel32.dll", "QueryFullProcessImageNameW", ApiCategory.Process, "kernelbase!QueryFullProcessImageNameW")]
    [VirtualApi("kernel32.dll", "QueryFullProcessImageNameA", ApiCategory.Process, "kernelbase!QueryFullProcessImageNameA")]
    private static ulong QueryFullProcessImageName(ApiCallContext ctx)
    {
        var p = GetProcessInformation(ctx, ctx.Arg(0));
        if (p is null) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        if (ctx.Arg32(1) > 1 || ctx.Arg(2) == 0 || ctx.Arg(3) == 0)
            return BoolResult(ctx, false, Win32Error.InvalidParameter);
        var path = ctx.Arg32(1) == 1 && p.IsSystem ? @"\SystemRoot\System32\ntoskrnl.exe" : p.ImagePath;
        var unicode = ctx.Name.EndsWith('W');
        var count = unicode ? path.Length : AnsiEncoding.GetByteCount(path);
        if (ctx.Read<uint>(ctx.Arg(3)) <= count) return BoolResult(ctx, false, Win32Error.InsufficientBuffer);
        WriteName(ctx, ctx.Arg(2), path, unicode);
        ctx.Write(ctx.Arg(3), (uint)count);
        return 1;
    }

    [VirtualApi("psapi.dll", "GetProcessImageFileNameW", ApiCategory.Process,
        "kernel32!K32GetProcessImageFileNameW", "kernelbase!K32GetProcessImageFileNameW")]
    [VirtualApi("psapi.dll", "GetProcessImageFileNameA", ApiCategory.Process,
        "kernel32!K32GetProcessImageFileNameA", "kernelbase!K32GetProcessImageFileNameA")]
    private static ulong GetProcessImageFileName(ApiCallContext ctx)
    {
        var p = GetProcessInformation(ctx, ctx.Arg(0));
        if (p is null) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        var buffer = ctx.Arg(1);
        var size = ctx.Arg32(2);
        if (buffer == 0 || size == 0) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        var name = p.IsSystem ? @"\SystemRoot\System32\ntoskrnl.exe" : p.ImagePath;
        var unicode = ctx.Name.EndsWith('W');
        var count = unicode ? name.Length : AnsiEncoding.GetByteCount(name);
        if (size <= count) return BoolResult(ctx, false, Win32Error.InsufficientBuffer);
        WriteName(ctx, buffer, name, unicode);
        return (ulong)count;
    }

    [VirtualApi("kernel32.dll", "GetProcessHandleCount", ApiCategory.Process, "kernelbase!GetProcessHandleCount")]
    private static ulong GetProcessHandleCount(ApiCallContext ctx)
    {
        var p = GetProcessInformation(ctx, ctx.Arg(0));
        if (p is null) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        if (ctx.Arg(1) == 0) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        ctx.Write(ctx.Arg(1), (uint)p.HandleCount);
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetProcessTimes", ApiCategory.Process, "kernelbase!GetProcessTimes")]
    private static ulong GetProcessTimes(ApiCallContext ctx)
    {
        var p = GetProcessInformation(ctx, ctx.Arg(0));
        if (p is null) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        for (var i = 1; i <= 4; i++)
            if (ctx.Arg(i) == 0) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        ctx.Write(ctx.Arg(1), p.StartTime.UtcDateTime.ToFileTimeUtc());
        ctx.Write(ctx.Arg(2), 0UL);
        ctx.Write(ctx.Arg(3), 0UL);
        ctx.Write(ctx.Arg(4), 0UL);
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetPriorityClass", ApiCategory.Process, "kernelbase!GetPriorityClass")]
    private static ulong GetPriorityClass(ApiCallContext ctx) => GetProcessInformation(ctx, ctx.Arg(0)) is { } p
        ? p.PriorityClass switch { 1 => 0x40u, 3 => 0x80u, 4 => 0x100u, 5 => 0x4000u, 6 => 0x8000u, _ => 0x20u }
        : BoolResult(ctx, false, Win32Error.InvalidHandle);

    [VirtualApi("kernel32.dll", "ProcessIdToSessionId", ApiCategory.Process, "kernelbase!ProcessIdToSessionId")]
    private static ulong ProcessIdToSessionId(ApiCallContext ctx)
    {
        var process = ctx.Runtime.GetProcessInformation(ctx.ArgInt32(0));
        if (process is null)
            return BoolResult(ctx, false, Win32Error.InvalidParameter);
        if (ctx.Arg(1) == 0) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        ctx.Write(ctx.Arg(1), process.SessionId);
        return 1;
    }

    private static System.Text.Encoding AnsiEncoding =>
        System.Text.CodePagesEncodingProvider.Instance.GetEncoding(0) ?? System.Text.Encoding.UTF8;

    private static void WriteName(ApiCallContext ctx, ulong buffer, string name, bool unicode)
    {
        ctx.WriteBytes(buffer, (unicode ? System.Text.Encoding.Unicode : AnsiEncoding).GetBytes(name + '\0'));
    }
}
