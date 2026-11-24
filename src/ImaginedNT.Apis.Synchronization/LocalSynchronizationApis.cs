using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class LocalSynchronizationApis
{
    // CRITICAL_SECTION state lives in guest memory but is handled by host ntdll.  A stale or
    // never-initialized pointer makes host ntdll take an access violation that kills the whole
    // simulator, so reject addresses that are not readable guest storage.  Valid sections
    // (including host-owned locks handed to guest code) keep the original host semantics.
    private const int CriticalSectionSize = 40;

    private static readonly System.Collections.Concurrent.ConcurrentDictionary<(int Pid, ulong Address), byte> Initialized = new();

    private static bool Readable(ApiCallContext c, nint address) =>
        address != 0 && c.Memory.IsReadable((ulong)address, CriticalSectionSize);

    private static bool Reject(ApiCallContext c, nint address, string operation)
    {
        if (Readable(c, address)) return false;
        c.Runtime.Trace.Warn($"{operation}: critical section at 0x{(ulong)address:X} is not readable; ignored",
            c.Process.Id, c.Thread.Id);
        return true;
    }

    private static void MarkInitialized(ApiCallContext c, nint address) =>
        Initialized[(c.Process.Id, (ulong)address)] = 0;

    private static bool IsInitialized(ApiCallContext c, nint address) =>
        Initialized.ContainsKey((c.Process.Id, (ulong)address));

    [VirtualApi("ntdll.dll", "RtlInitializeCriticalSection", ApiCategory.Synchronization)]
    [VirtualApi("ntdll.dll", "RtlInitializeCriticalSectionAndSpinCount", ApiCategory.Synchronization)]
    [VirtualApi("ntdll.dll", "RtlInitializeCriticalSectionEx", ApiCategory.Synchronization)]
    private static ulong RtlInitializeCriticalSection(ApiCallContext c)
    {
        var address = c.HandleArg(0);
        if (Reject(c, address, c.Name)) return NtStatus.InvalidParameter;
        var status = c.Name switch
        {
            "RtlInitializeCriticalSection" => HostInitializeCriticalSection(address),
            "RtlInitializeCriticalSectionAndSpinCount" => HostInitializeCriticalSectionAndSpinCount(address, (nuint)c.Arg(1)),
            _ => HostInitializeCriticalSectionEx(address, (nuint)c.Arg(1), c.Arg32(2))
        };
        if (status == NtStatus.Success) MarkInitialized(c, address);
        return status;
    }

    [VirtualApi("ntdll.dll", "RtlEnterCriticalSection", ApiCategory.Synchronization)]
    private static ulong RtlEnterCriticalSection(ApiCallContext c)
    {
        var address = c.HandleArg(0);
        if (Reject(c, address, c.Name)) return NtStatus.InvalidParameter;
        if (!IsInitialized(c, address))
        {
            // The guest can hand us a section that was never initialized through the managed
            // entry points; initializing it first prevents a host access violation on garbage.
            HostInitializeCriticalSection(address);
            MarkInitialized(c, address);
            c.Runtime.Trace.Warn($"{c.Name}: critical section at 0x{(ulong)address:X} was not initialized; initialized on demand",
                c.Process.Id, c.Thread.Id);
        }
        return HostEnterCriticalSection(address);
    }

    [VirtualApi("ntdll.dll", "RtlLeaveCriticalSection", ApiCategory.Synchronization)]
    private static ulong RtlLeaveCriticalSection(ApiCallContext c)
    {
        var address = c.HandleArg(0);
        return Reject(c, address, c.Name) || !IsInitialized(c, address)
            ? NtStatus.Success : HostLeaveCriticalSection(address);
    }

    [VirtualApi("ntdll.dll", "RtlDeleteCriticalSection", ApiCategory.Synchronization)]
    private static ulong RtlDeleteCriticalSection(ApiCallContext c)
    {
        var address = c.HandleArg(0);
        if (Reject(c, address, c.Name) || !IsInitialized(c, address)) return NtStatus.Success;
        Initialized.TryRemove((c.Process.Id, (ulong)address), out _);
        return HostDeleteCriticalSection(address);
    }

    [VirtualApi("ntdll.dll", "RtlTryEnterCriticalSection", ApiCategory.Synchronization)]
    private static ulong RtlTryEnterCriticalSection(ApiCallContext c)
    {
        var address = c.HandleArg(0);
        return !Reject(c, address, c.Name) && IsInitialized(c, address) && HostTryEnterCriticalSection(address) ? 1UL : 0UL;
    }

    [VirtualApi("ntdll.dll", "RtlSetCriticalSectionSpinCount", ApiCategory.Synchronization)]
    private static ulong RtlSetCriticalSectionSpinCount(ApiCallContext c)
    {
        var address = c.HandleArg(0);
        return Reject(c, address, c.Name) ? 0 : HostSetCriticalSectionSpinCount(address, (nuint)c.Arg(1));
    }

    [DllImport("ntdll.dll", EntryPoint = "RtlInitializeCriticalSection", ExactSpelling = true)]
    private static extern uint HostInitializeCriticalSection(nint section);
    [DllImport("ntdll.dll", EntryPoint = "RtlInitializeCriticalSectionAndSpinCount", ExactSpelling = true)]
    private static extern uint HostInitializeCriticalSectionAndSpinCount(nint section, nuint spinCount);
    [DllImport("ntdll.dll", EntryPoint = "RtlInitializeCriticalSectionEx", ExactSpelling = true)]
    private static extern uint HostInitializeCriticalSectionEx(nint section, nuint spinCount, uint flags);
    [DllImport("ntdll.dll", EntryPoint = "RtlEnterCriticalSection", ExactSpelling = true)]
    private static extern uint HostEnterCriticalSection(nint section);
    [DllImport("ntdll.dll", EntryPoint = "RtlLeaveCriticalSection", ExactSpelling = true)]
    private static extern uint HostLeaveCriticalSection(nint section);
    [DllImport("ntdll.dll", EntryPoint = "RtlDeleteCriticalSection", ExactSpelling = true)]
    private static extern uint HostDeleteCriticalSection(nint section);
    [DllImport("ntdll.dll", EntryPoint = "RtlTryEnterCriticalSection", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool HostTryEnterCriticalSection(nint section);
    [DllImport("ntdll.dll", EntryPoint = "RtlSetCriticalSectionSpinCount", ExactSpelling = true)]
    private static extern nuint HostSetCriticalSectionSpinCount(nint section, nuint spinCount);

    [VirtualApi("kernel32.dll", "InitializeCriticalSectionEx", ApiCategory.Synchronization)]
    private static ulong InitializeCriticalSectionEx(ApiCallContext ctx)
    {
        if (Reject(ctx, ctx.HandleArg(0), ctx.Name)) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        var ok = WindowsSynchronization.InitializeCriticalSectionEx(ctx.HandleArg(0), ctx.Arg32(1), ctx.Arg32(2));
        if (ok) MarkInitialized(ctx, ctx.HandleArg(0));
        return BoolResult(ctx, ok, Marshal.GetLastPInvokeError());
    }

    [VirtualApi("kernel32.dll", "InitializeCriticalSection", ApiCategory.Synchronization)]
    private static ulong InitializeCriticalSection(ApiCallContext ctx)
    {
        if (!Reject(ctx, ctx.HandleArg(0), ctx.Name))
        {
            WindowsSynchronization.InitializeCriticalSection(ctx.HandleArg(0));
            MarkInitialized(ctx, ctx.HandleArg(0));
        }
        return 0;
    }

    [VirtualApi("kernel32.dll", "EnterCriticalSection", ApiCategory.Synchronization)]
    private static ulong EnterCriticalSection(ApiCallContext ctx)
    {
        if (!Reject(ctx, ctx.HandleArg(0), ctx.Name))
        {
            if (!IsInitialized(ctx, ctx.HandleArg(0)))
            {
                WindowsSynchronization.InitializeCriticalSection(ctx.HandleArg(0));
                MarkInitialized(ctx, ctx.HandleArg(0));
                ctx.Runtime.Trace.Warn($"{ctx.Name}: critical section at 0x{(ulong)ctx.HandleArg(0):X} was not initialized; initialized on demand",
                    ctx.Process.Id, ctx.Thread.Id);
            }
            WindowsSynchronization.EnterCriticalSection(ctx.HandleArg(0));
        }
        return 0;
    }

    [VirtualApi("kernel32.dll", "LeaveCriticalSection", ApiCategory.Synchronization)]
    private static ulong LeaveCriticalSection(ApiCallContext ctx)
    {
        if (!Reject(ctx, ctx.HandleArg(0), ctx.Name) && IsInitialized(ctx, ctx.HandleArg(0)))
            WindowsSynchronization.LeaveCriticalSection(ctx.HandleArg(0));
        return 0;
    }

    [VirtualApi("kernel32.dll", "DeleteCriticalSection", ApiCategory.Synchronization)]
    private static ulong DeleteCriticalSection(ApiCallContext ctx)
    {
        if (!Reject(ctx, ctx.HandleArg(0), ctx.Name) && IsInitialized(ctx, ctx.HandleArg(0)))
        {
            Initialized.TryRemove((ctx.Process.Id, (ulong)ctx.HandleArg(0)), out _);
            WindowsSynchronization.DeleteCriticalSection(ctx.HandleArg(0));
        }
        return 0;
    }

    [VirtualApi("kernel32.dll", "TryEnterCriticalSection", ApiCategory.Synchronization)]
    private static ulong TryEnterCriticalSection(ApiCallContext ctx) =>
        !Reject(ctx, ctx.HandleArg(0), ctx.Name) && IsInitialized(ctx, ctx.HandleArg(0)) &&
        WindowsSynchronization.TryEnterCriticalSection(ctx.HandleArg(0)) ? 1UL : 0UL;

    [VirtualApi("kernel32.dll", "InitializeSListHead", ApiCategory.Synchronization)]
    private static ulong InitializeSListHead(ApiCallContext ctx)
    {
        WindowsSynchronization.InitializeSListHead(ctx.HandleArg(0));
        return 0;
    }

    [VirtualApi("kernel32.dll", "InitOnceExecuteOnce", ApiCategory.Synchronization)]
    private static unsafe ulong InitOnceExecuteOnce(ApiCallContext ctx)
    {
        var output = ctx.Arg(3);
        if (ctx.Arg(0) == 0 || ctx.Arg(1) == 0 ||
            (output != 0 && (!ctx.Memory.IsReadable(output, 8) || !ctx.Memory.IsWritable(output, 8))))
            return BoolResult(ctx, false, Win32Error.InvalidParameter);
        if (!WindowsSynchronization.InitOnceBeginInitialize(ctx.HandleArg(0), 0, out var pending, out var context))
            return BoolResult(ctx, false, Marshal.GetLastPInvokeError());

        if (pending)
        {
            var completed = false;
            try
            {
                var result = ctx.Thread.IsManagedHosted
                    ? ctx.Thread.InvokeGuest(ctx.Arg(1), [ctx.Arg(0), ctx.Arg(2), output])
                    : unchecked((uint)((delegate* unmanaged<ulong, ulong, ulong, int>)(nint)ctx.Arg(1))(ctx.Arg(0), ctx.Arg(2), output));
                if ((uint)result == 0) return 0;
                context = output == 0 ? 0 : ctx.Read<ulong>(output);
                if (!WindowsSynchronization.InitOnceComplete(ctx.HandleArg(0), 0, context))
                    return BoolResult(ctx, false, Marshal.GetLastPInvokeError());
                completed = true;
            }
            finally
            {
                if (!completed)
                {
                    var error = ctx.LastError;
                    WindowsSynchronization.InitOnceComplete(ctx.HandleArg(0), 4, 0); // INIT_ONCE_INIT_FAILED
                    ctx.SetLastError(error);
                }
            }
        }

        else if (output != 0) ctx.Write(output, context);
        return 1;
    }

    [VirtualApi("kernel32.dll", "FlsAlloc", ApiCategory.Thread)]
    private static ulong FlsAlloc(ApiCallContext ctx)
    {
        var index = ctx.Process.Fls.Allocate(ctx.Arg(0), ctx.Process.FindModule(ctx.Arg(0)));
        if (index == uint.MaxValue)
        {
            ctx.Runtime.Trace.Warn("FlsAlloc: no free FLS indices", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(Win32Error.NotEnoughMemory);
        }
        return index;
    }

    [VirtualApi("kernel32.dll", "FlsSetValue", ApiCategory.Thread)]
    private static ulong FlsSetValue(ApiCallContext ctx) =>
        BoolResult(ctx, ctx.Process.Fls.Set(ctx.Arg32(0), ctx.Thread, ctx.Arg(1)), Win32Error.InvalidParameter);

    [VirtualApi("kernel32.dll", "FlsGetValue", ApiCategory.Thread)]
    private static ulong FlsGetValue(ApiCallContext ctx)
    {
        var valid = ctx.Process.Fls.TryGet(ctx.Arg32(0), ctx.Thread, out var value);
        ctx.SetLastError(valid ? Win32Error.Success : Win32Error.InvalidParameter);
        return value;
    }

    [VirtualApi("kernel32.dll", "FlsFree", ApiCategory.Thread)]
    private static ulong FlsFree(ApiCallContext ctx) =>
        BoolResult(ctx, ctx.Process.Fls.Free(ctx.Arg32(0), ctx.Thread), Win32Error.InvalidParameter);
}
