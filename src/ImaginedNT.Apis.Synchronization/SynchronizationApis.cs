using static ImaginedNT.Apis.ApiHelpers;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static class SynchronizationApis
{
    private const uint CreateSuspended = 0x0000_0004;

    private static ulong EventWait(ApiCallContext ctx, EventObject ev, uint timeout)
    {
        WaitInterruptibly(ctx, timeout, ev.Wait);
        return NtStatus.Success;
    }

    private static uint WaitInterruptibly(ApiCallContext ctx, uint timeout, Func<uint, uint> wait)
    {
        var started = Environment.TickCount64;
        while (true)
        {
            if (ctx.Thread.TerminationRequested) throw new GuestThreadExitException(ctx.Thread.TerminationExitCode);
            var remaining = timeout == uint.MaxValue ? 50u : (uint)Math.Max(0, (long)timeout - (Environment.TickCount64 - started));
            var status = wait(Math.Min(remaining, 50u));
            if (status != NtStatus.WaitTimeout) return status;
            if (timeout != uint.MaxValue && Environment.TickCount64 - started >= timeout) return status;
        }
    }



    private static uint WaitForObject(ApiCallContext ctx, ulong handle, uint timeout)
    {
        var traceLogonUi = Path.GetFileName(ctx.Process.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase);
        // winlogon decides whether to keep the logon session alive from a zero-timeout wait on the
        // LogonUI process handle, so that wait has to be observable.
        var traceWinlogon = Path.GetFileName(ctx.Process.ImagePath).Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase);
        if (traceLogonUi)
            ctx.Runtime.Trace.Info($"logonui wait begin handle=0x{handle:X} timeout={timeout} api={ctx.Module}!{ctx.Name} caller=0x{ctx.ReturnAddress:X16}", ctx.Process.Id, ctx.Thread.Id);
        if (traceWinlogon)
        {
            var kind = "?";
            var detail = "";
            try
            {
                if (ctx.Handles.TryGet(handle, 0, out var probed) == NtStatus.Success && probed is not null)
                {
                    kind = probed.GetType().Name;
                    detail = probed is ProcessObject processObject
                        ? $" pid={processObject.Process.Id} exit={(processObject.Process.ExitCode is null ? "running" : $"0x{processObject.Process.ExitCode:X8}")}"
                        : $" name='{probed.Name}'";
                }
                else kind = "invalid";
            }
            catch (Exception ex) { kind = ex.GetType().Name; }
            ctx.Runtime.Trace.Info($"winlogon wait begin handle=0x{handle:X} ({kind}{detail}) timeout={timeout} caller=0x{ctx.ReturnAddress:X16}",
                ctx.Process.Id, ctx.Thread.Id);
        }
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
        {
            string name = "?";
            try { name = ctx.Handles.TryGet(handle, 0, out var obj) == NtStatus.Success ? obj?.Name ?? "?" : "invalid"; }
            catch { }
            ctx.Runtime.Trace.Info($"wait begin handle=0x{handle:X} name='{name}' timeout={timeout} caller=0x{ctx.ReturnAddress:X16}",
                ctx.Process.Id, ctx.Thread.Id);
            if (ctx.Process.CommandLine.Contains("-s LSM", StringComparison.OrdinalIgnoreCase) && ctx.ReturnAddressSlot != 0)
            {
                var stack = new System.Text.StringBuilder();
                for (var i = 0; i < 12; i++)
                {
                    try { stack.Append($" {ctx.Memory.Read<ulong>(ctx.ReturnAddressSlot + (ulong)i * 8):X}"); }
                    catch { break; }
                }
                ctx.Runtime.Trace.Info($"wait stack:{stack}", ctx.Process.Id, ctx.Thread.Id);
            }
        }
        var result = WaitInterruptibly(ctx, timeout, ms => WaitForObjectCore(ctx, handle, ms));
        if (traceLogonUi)
            ctx.Runtime.Trace.Info($"logonui wait end handle=0x{handle:X} -> 0x{result:X8} api={ctx.Module}!{ctx.Name}", ctx.Process.Id, ctx.Thread.Id);
        if (traceWinlogon)
            ctx.Runtime.Trace.Info($"winlogon wait end handle=0x{handle:X} -> 0x{result:X8}", ctx.Process.Id, ctx.Thread.Id);
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
            ctx.Runtime.Trace.Info($"wait end handle=0x{handle:X} -> 0x{result:X8}", ctx.Process.Id, ctx.Thread.Id);
        return result;
    }

    private static uint WaitForObjectCore(ApiCallContext ctx, ulong handle, uint timeout)
    {
        if (handle == CurrentProcessPseudoHandle)
        {
            var deadline = timeout == uint.MaxValue ? DateTime.MaxValue : DateTime.UtcNow + TimeSpan.FromMilliseconds(timeout);
            while (!ctx.Process.IsTerminating)
            {
                if (DateTime.UtcNow >= deadline) return NtStatus.WaitTimeout;
                Thread.Sleep(1);
            }
            return NtStatus.Wait0;
        }
        if (handle == CurrentThreadPseudoHandle)
        {
            return WaitForFile(ctx, timeout);
        }
        var status = ctx.Handles.TryGet(handle, NtAccess.Synchronize, out var obj);
        if (status != NtStatus.Success) return status;
        return obj switch
        {
            EventObject ev => ev.Wait(timeout),
            ImaginedHandle native => native.Wait(timeout),
            MutantObject mutant => mutant.Wait(ctx.Thread.Id, timeout),
            SemaphoreObject semaphore => semaphore.Wait(timeout),
            ThreadObject thread => thread.Wait(timeout),
            ProcessObject process => process.Wait(timeout),
            // The console input handle becomes signalled as soon as the console has data, which is
            // what the text-mode logon UI waits on before it reads key events and repaints.
            ConsoleFileObject console => WaitForConsole(ctx, console, timeout),
            FileObject => WaitForFile(ctx, timeout),
            _ => NtStatus.WaitTimeout
        };
    }

    private static uint WaitForConsole(ApiCallContext ctx, ConsoleFileObject console, uint timeout)
    {
        if (!console.CanRead) return WaitForFile(ctx, timeout);
        var start = Environment.TickCount64;
        while (!console.InputAvailable)
        {
            if (ctx.Process.IsTerminating) return NtStatus.Wait0;
            if (timeout == 0) return NtStatus.WaitTimeout;
            if (timeout != uint.MaxValue && Environment.TickCount64 - start >= timeout) return NtStatus.WaitTimeout;
            Thread.Sleep(2);
        }
        var seen = Interlocked.Increment(ref _consoleWaitHits);
        if (seen <= 30)
            ctx.Runtime.Trace.Info($"console input signalled: pid={ctx.Process.Id}, #{seen}",
                ctx.Process.Id, ctx.Thread.Id);
        return NtStatus.Wait0;
    }

    private static int _consoleWaitHits;

    private static uint WaitForFile(ApiCallContext ctx, uint timeout)
    {
        if (timeout != 0) Thread.Sleep((int)Math.Min(timeout, int.MaxValue));
        return NtStatus.WaitTimeout;
    }

    private static uint TimeoutFromNt(ApiCallContext ctx, ulong timeoutPointer)
    {
        if (timeoutPointer == 0) return uint.MaxValue;
        var value = ctx.Memory.Read<long>(timeoutPointer);
        if (value == 0) return 0;
        if (value < 0)
        {
            var milliseconds = (ulong)(-value) / 10_000UL;
            return milliseconds == 0 ? 1 : (uint)Math.Min(milliseconds, uint.MaxValue - 1);
        }
        var target = DateTime.FromFileTimeUtc(value);
        var remaining = target - DateTime.UtcNow;
        return remaining <= TimeSpan.Zero ? 0 : (uint)Math.Min(remaining.TotalMilliseconds, uint.MaxValue - 1);
    }

    private static string NamedObjectPath(ApiCallContext ctx, string name) => ctx.Process.GetNamedObjectPath(name);

    private static string? ReadObjectName(ApiCallContext ctx, int index) =>
        ctx.Arg(index) == 0 ? null : ctx.Name.EndsWith('A') ? ctx.ReadAnsiString(ctx.Arg(index)) : ReadUnicodeArg(ctx, index);

    private static EventObject? FindEvent(ApiCallContext ctx, string path) => ctx.ObjectManager.Open<EventObject>(path);
    private static MutantObject? FindMutant(ApiCallContext ctx, string path) => ctx.ObjectManager.Open<MutantObject>(path);
    private static SemaphoreObject? FindSemaphore(ApiCallContext ctx, string path) => ctx.ObjectManager.Open<SemaphoreObject>(path);

    private static ulong OpenObjectHandle(ApiCallContext ctx, NtObject obj)
    {
        var access = ctx.Name.StartsWith("Nt", StringComparison.Ordinal) ? ctx.Arg32(1) :
            ctx.Name.StartsWith("Open", StringComparison.Ordinal) ? ctx.Arg32(0) : 0x001F0003u;
        if ((access & NtAccess.GenericAll) != 0) access = 0x001F0003;
        if ((access & NtAccess.GenericRead) != 0) access = (access & ~NtAccess.GenericRead) | 0x00120001;
        if ((access & NtAccess.GenericWrite) != 0) access = (access & ~NtAccess.GenericWrite) | 0x00020002;
        var handle = ctx.Handles.Create(obj, access);
        if (handle == 0)
        {
            ctx.SetLastError(Win32Error.AccessDenied);
            if (IsServiceAutoStartComplete(obj.Name))
                ctx.Runtime.Trace.Warn($"event open denied: user={ctx.Thread.EffectiveToken.User.Sid}, allowed=0x{obj.Security?.GetAllowedAccess(ctx.Thread.EffectiveToken):X8}, requested=0x{access:X8}", ctx.Process.Id, ctx.Thread.Id);
        }
        return handle;
    }

    private static ResourceSecurity DefaultSecurity(ApiCallContext ctx, string? name = null) => new(
        IsServiceAutoStartComplete(name)
            ? [new(ctx.Thread.EffectiveToken.User.Sid, uint.MaxValue), new("S-1-5-18", uint.MaxValue), new("S-1-5-20", NtAccess.Synchronize)]
            : [new(ctx.Thread.EffectiveToken.User.Sid, uint.MaxValue), new("S-1-5-18", uint.MaxValue)]);

    private static bool IsServiceAutoStartComplete(string? name) =>
        name?.EndsWith("SC_AutoStartComplete", StringComparison.OrdinalIgnoreCase) == true;

    private static ulong CreateNamedOrOpen<T>(ApiCallContext ctx, string? name, Func<T> factory, out T? result, out uint status)
        where T : NtObject
    {
        status = NtStatus.Success;
        result = null;
        if (string.IsNullOrEmpty(name))
        {
            result = factory();
            result.Security = DefaultSecurity(ctx);
            var unnamedHandle = OpenObjectHandle(ctx, result);
            result.Release();
            return unnamedHandle;
        }

        lock (ctx.ObjectManager)
        {
            var path = NamedObjectPath(ctx, name!);
            var existing = ctx.ObjectManager.Open(path);
            if (existing is not null)
            {
                if (existing is not T typed)
                {
                    status = NtStatus.ObjectTypeMismatch;
                    return 0;
                }
                result = typed;
                if (ctx.Name.StartsWith("Create", StringComparison.Ordinal) &&
                    !name!.EndsWith("TermSrvReadyEvent", StringComparison.OrdinalIgnoreCase))
                    ctx.SetLastError(Win32Error.AlreadyExists);
                var opened = OpenObjectHandle(ctx, typed);
                if (opened == 0) status = NtStatus.AccessDenied;
                return opened;
            }

            var created = factory();
            created.Security = DefaultSecurity(ctx, name);
            created.Name = name;
            ctx.ObjectManager.CreateObject(path, created);
            if (IsServiceAutoStartComplete(name))
                ctx.Runtime.Trace.Info($"SC_AutoStartComplete security: name={name}, networkService=0x{created.Security.GetAllowedAccess(new AccessToken(new SecurityPrincipal("Network Service", "S-1-5-20"))):X8}", ctx.Process.Id, ctx.Thread.Id);
            result = created;
            var handle = OpenObjectHandle(ctx, created);
            created.Release();
            if (ctx.Name.StartsWith("Create", StringComparison.Ordinal)) ctx.SetLastError(Win32Error.Success);
            return handle;
        }
    }

    private static ulong OpenNamedHandle<T>(ApiCallContext ctx, ObjectAttributes attributes, out uint status)
        where T : NtObject
    {
        status = NtStatus.Success;
        var path = attributes.FullPath;
        if (string.IsNullOrEmpty(path) && !string.IsNullOrEmpty(attributes.Name))
            path = NamedObjectPath(ctx, attributes.Name);
        if (string.IsNullOrEmpty(path))
        {
            status = NtStatus.ObjectNameInvalid;
            return 0;
        }
        var obj = ctx.ObjectManager.Open(path);
        if (obj is null)
        {
            status = NtStatus.ObjectNameNotFound;
            return 0;
        }
        if (obj is not T typed)
        {
            status = NtStatus.ObjectTypeMismatch;
            return 0;
        }
        var handle = OpenObjectHandle(ctx, typed);
        if (handle == 0) status = NtStatus.AccessDenied;
        return handle;
    }

    private static uint GetSynchronizationObject<T>(ApiCallContext ctx, uint access, out T obj) where T : NtObject
    {
        var status = ctx.Handles.TryGet(ctx.Arg(0), access, out var value);
        obj = (value as T)!;
        return status != NtStatus.Success ? status : obj is null ? NtStatus.InvalidHandle : NtStatus.Success;
    }

    // --- handles / close -------------------------------------------------------------
    [VirtualApi("kernel32.dll", "CloseHandle", ApiCategory.Object)]
    private static ulong CloseHandle(ApiCallContext ctx)
    {
        var result = CloseGuestHandle(ctx);
        return BoolResult(ctx, result == NtStatus.Success, Win32FromStatus(result));
    }

    [VirtualApi("ntdll.dll", "NtClose", ApiCategory.Object, "ntdll!ZwClose")]
    private static ulong NtClose(ApiCallContext ctx)
    {
        var handle = ctx.Arg(0);
        if (handle == CurrentProcessPseudoHandle || handle == CurrentThreadPseudoHandle) return NtStatus.InvalidHandle;
        return CloseGuestHandle(ctx);
    }

    private static uint CloseGuestHandle(ApiCallContext c)
    {
        var status = c.Handles.Close(c.Arg(0));
        return status;
    }

    [VirtualApi("kernel32.dll", "DuplicateHandle", ApiCategory.Object)]
    private static ulong DuplicateHandle(ApiCallContext ctx)
    {
        var status = DuplicateObject(ctx, ctx.ArgBool(5));
        return BoolResult(ctx, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("ntdll.dll", "NtDuplicateObject", ApiCategory.Object, "ntdll!ZwDuplicateObject")]
    private static ulong NtDuplicateObject(ApiCallContext ctx) => DuplicateObject(ctx, (ctx.Arg32(5) & 2) != 0);

    private static uint DuplicateObject(ApiCallContext ctx, bool inherit)
    {
        bool IsCurrentProcess(ulong handle) => handle == CurrentProcessPseudoHandle ||
            ctx.Handles.TryGet(handle, 0x40, out var p) == NtStatus.Success && p is ProcessObject po && ReferenceEquals(po.Process, ctx.Process);
        if (!IsCurrentProcess(ctx.Arg(0)) || !IsCurrentProcess(ctx.Arg(2))) return NtStatus.NotSupported;
        var allowSameAttributes = (ctx.Arg32(6) & 4) != 0 &&
            Environment.GetEnvironmentVariable("IMAGINEDNT_LSM_SM_ENDPOINT") != "0";
        if ((ctx.Arg32(6) & ~(allowSameAttributes ? 7u : 3u)) != 0) return NtStatus.InvalidParameter;
        if (!ctx.Memory.IsWritable(ctx.Arg(3), 8)) return NtStatus.AccessViolation;
        var source = ctx.Arg(1);
        var duplicateAttributes = allowSameAttributes;
        var access = (ctx.Arg32(6) & 2) != 0 || duplicateAttributes ? 0u : ctx.Arg32(4);
        ulong copy = 0;
        try
        {
            if (source == CurrentProcessPseudoHandle || source == CurrentThreadPseudoHandle)
            {
                using NtObject obj = source == CurrentProcessPseudoHandle ? new ProcessObject(ctx.Process) : new ThreadObject(ctx.Thread);
                var granted = (ctx.Arg32(6) & 2) != 0 || duplicateAttributes ? 0x001FFFFFu : access;
                if ((granted & ~0x001FFFFFu) != 0) return NtStatus.AccessDenied;
                copy = ctx.Handles.Create(obj, granted, inheritable: inherit);
            }
            else
            {
                var status = ctx.Handles.Duplicate(source, access, out copy, inherit);
                if (status != NtStatus.Success) return status;
            }
            try { ctx.Write(ctx.Arg(3), copy); }
            catch { ctx.Handles.Close(copy); throw; }
            return NtStatus.Success;
        }
        finally
        {
            if ((ctx.Arg32(6) & 1) != 0 && source != CurrentProcessPseudoHandle && source != CurrentThreadPseudoHandle)
                ctx.Handles.Close(source);
        }
    }

    [VirtualApi("kernel32.dll", "CompareObjectHandles", ApiCategory.Object)]
    private static ulong CompareObjectHandles(ApiCallContext ctx)
    {
        var a = GetObject(ctx, ctx.Arg(0));
        var b = GetObject(ctx, ctx.Arg(1));
        return a is not null && ReferenceEquals(a, b) ? 1UL : 0UL;
    }

    // --- events ---------------------------------------------------------------------
    [VirtualApi("kernel32.dll", "CreateEventW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateEventA", ApiCategory.Synchronization)]
    private static ulong CreateEventW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 3);
        var manual = ctx.Arg(1) != 0;
        var initial = ctx.Arg(2) != 0;
        var handle = CreateNamedOrOpen(ctx, name, () => new EventObject(manual, initial), out _, out var status);
        if (status != NtStatus.Success)
        {
            ctx.SetLastError(Win32FromStatus(status));
            return 0;
        }
        return handle;
    }

    [VirtualApi("kernel32.dll", "CreateEventExW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateEventExA", ApiCategory.Synchronization)]
    private static ulong CreateEventExW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 1);
        var flags = ctx.Arg32(2);
        var manual = (flags & 1) != 0;
        var initial = (flags & 2) != 0;
        var handle = CreateNamedOrOpen(ctx, name, () => new EventObject(manual, initial), out _, out var status);
        if (status != NtStatus.Success)
        {
            ctx.SetLastError(Win32FromStatus(status));
            return 0;
        }
        return handle;
    }

    [VirtualApi("kernel32.dll", "OpenEventW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "OpenEventA", ApiCategory.Synchronization)]
    private static ulong OpenEventW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 2);
        if (string.IsNullOrEmpty(name))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var path = NamedObjectPath(ctx, name);
        var ev = FindEvent(ctx, path);
        if (ev is null && name.EndsWith("TermSrvReadyEvent", StringComparison.OrdinalIgnoreCase))
        {
            // termsrv's ServiceMain exits before publishing this event in the virtual image;
            // create it on first use so LSM can start its session without FILE_NOT_FOUND.
            var ready = new EventObject(true, false) { Security = DefaultSecurity(ctx, name) };
            ready.Name = name;
            ctx.ObjectManager.CreateObject(path, ready);
            ev = ready;
            ctx.Runtime.Trace.Info("created TermSrvReadyEvent on demand for LSM", ctx.Process.Id, ctx.Thread.Id);
            // LSM checks the event is not already signaled (another session manager) and later
            // waits for it before serving LSMApi requests.  termsrv is not running in the virtual
            // image, so signal readiness shortly after LSM's startup probe.
            _ = Task.Run(async () =>
            {
                await Task.Delay(300);
                ready.Set();
                ctx.Runtime.Trace.Info("signaled TermSrvReadyEvent (virtual termsrv readiness)",
                    ctx.Process.Id, ctx.Thread.Id);
            });
        }
        if (ev is null)
        {
            if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
                ctx.Runtime.Trace.Info($"OpenEvent failed: name='{name}', path='{path}'",
                    ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(Win32Error.FileNotFound);
            return 0;
        }
        return OpenObjectHandle(ctx, ev);
    }

    [VirtualApi("kernel32.dll", "SetEvent", ApiCategory.Synchronization)]
    private static ulong SetEvent(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<EventObject>(ctx, NtAccess.EventModifyState, out var ev);
        if (accessStatus != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(accessStatus));
        ev.Set();
        if (Path.GetFileName(ctx.Process.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase))
        {
            var hits = System.Threading.Interlocked.Increment(ref _setEventHits);
            if (hits <= 400 || hits % 500 == 0)
                ctx.Runtime.Trace.Info($"SetEvent(name='{ev.Name}') caller={ctx.Process.DescribeAddress(ctx.ReturnAddress)}, #{hits}",
                    ctx.Process.Id, ctx.Thread.Id);
        }
        return 1;
    }

    private static int _setEventHits;

    [VirtualApi("kernel32.dll", "ResetEvent", ApiCategory.Synchronization)]
    private static ulong ResetEvent(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<EventObject>(ctx, NtAccess.EventModifyState, out var ev);
        if (accessStatus != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(accessStatus));
        ev.Reset();
        return 1;
    }

    [VirtualApi("kernel32.dll", "PulseEvent", ApiCategory.Synchronization)]
    private static ulong PulseEvent(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<EventObject>(ctx, NtAccess.EventModifyState, out var ev);
        if (accessStatus != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(accessStatus));
        ev.Pulse();
        return 1;
    }

    [VirtualApi("ntdll.dll", "NtCreateEvent", ApiCategory.Synchronization, "ntdll!ZwCreateEvent")]
    private static ulong NtCreateEvent(ApiCallContext ctx)
    {
        var handlePtr = ctx.Arg(0);
        var attrs = ctx.ReadObjectAttributes(ctx.Arg(2));
        var type = ctx.Arg32(3);
        var initialState = ctx.Arg(4) != 0;
        var name = attrs.FullPath ?? attrs.Name;
        var handle = CreateNamedOrOpen(ctx, name, () => new EventObject(type == 0, initialState), out _, out var status);
        if (status == NtStatus.Success && handlePtr != 0) ctx.Memory.Write(handlePtr, handle);
        return status;
    }

    /// <summary>
    /// winlogon's <c>ToInitialize</c> creates an "IR timer" before the logon state machine starts,
    /// and aborts the whole session when the call fails: the host kernel reports
    /// <c>STATUS_NOT_SUPPORTED</c> for IR timers on this machine, which turned into
    /// <c>ERROR_NOT_SUPPORTED</c> and skipped the lock screen entirely.  A manual-reset event that
    /// never signals is a faithful stand-in: the handle is only armed through <c>TpSetWait</c> for
    /// suspend/wake timeouts, which the virtual session never raises.
    /// </summary>
    [VirtualApi("ntdll.dll", "NtCreateIRTimer", ApiCategory.Synchronization)]
    private static ulong NtCreateIRTimer(ApiCallContext ctx)
    {
        var handlePtr = ctx.Arg(0);
        var handle = CreateNamedOrOpen(ctx, null, () => new EventObject(true, false), out _, out var status);
        if (status == NtStatus.Success && handlePtr != 0) ctx.Memory.Write(handlePtr, handle);
        return status;
    }

    [VirtualApi("ntdll.dll", "NtSetIRTimer", ApiCategory.Synchronization)]
    private static ulong NtSetIRTimer(ApiCallContext ctx) => NtStatus.Success;

    [VirtualApi("ntdll.dll", "NtOpenEvent", ApiCategory.Synchronization, "ntdll!ZwOpenEvent")]
    private static ulong NtOpenEvent(ApiCallContext ctx)
    {
        var attrs = ctx.ReadObjectAttributes(ctx.Arg(2));
        var handle = OpenNamedHandle<EventObject>(ctx, attrs, out var status);
        if (status == NtStatus.Success && ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), handle);
        if (status != NtStatus.Success)
            ctx.Runtime.Trace.Warn($"NtOpenEvent name={attrs.FullPath ?? attrs.Name ?? "(unnamed)"}, access=0x{ctx.Arg32(1):X}, status=0x{status:X8}", ctx.Process.Id, ctx.Thread.Id);
        return status;
    }

    [VirtualApi("ntdll.dll", "NtQueryEvent", ApiCategory.Synchronization, "ntdll!ZwQueryEvent")]
    private static ulong NtQueryEvent(ApiCallContext ctx)
    {
        if (ctx.Arg32(1) != 0) return NtStatus.InvalidInfoClass;
        if (ctx.Arg(4) != 0) ctx.Write(ctx.Arg(4), 8u);
        if (ctx.Arg32(3) < 8) return NtStatus.InfoLengthMismatch;
        if (!ctx.Memory.IsWritable(ctx.Arg(2), 8)) return NtStatus.AccessViolation;
        var status = ctx.Handles.TryGet(ctx.Arg(0), NtAccess.EventQueryState, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not EventObject ev) return NtStatus.ObjectTypeMismatch;
        ctx.Write(ctx.Arg(2), ev.ManualReset ? 0 : 1);
        ctx.Write(ctx.Arg(2) + 4, ev.IsSignaled ? 1 : 0);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtSetEvent", ApiCategory.Synchronization, "ntdll!ZwSetEvent")]
    private static ulong NtSetEvent(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<EventObject>(ctx, NtAccess.EventModifyState, out var ev);
        if (accessStatus != NtStatus.Success) return accessStatus;
        var previous = ev.Set();
        if (ctx.Arg(1) != 0) ctx.Memory.Write(ctx.Arg(1), previous ? 1 : 0);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtResetEvent", ApiCategory.Synchronization, "ntdll!ZwResetEvent")]
    private static ulong NtResetEvent(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<EventObject>(ctx, NtAccess.EventModifyState, out var ev);
        if (accessStatus != NtStatus.Success) return accessStatus;
        var previous = ev.Reset();
        if (ctx.Arg(1) != 0) ctx.Memory.Write(ctx.Arg(1), previous ? 1 : 0);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtPulseEvent", ApiCategory.Synchronization, "ntdll!ZwPulseEvent")]
    private static ulong NtPulseEvent(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<EventObject>(ctx, NtAccess.EventModifyState, out var ev);
        if (accessStatus != NtStatus.Success) return accessStatus;
        var previous = ev.Pulse();
        if (ctx.Arg(1) != 0) ctx.Memory.Write(ctx.Arg(1), previous ? 1 : 0);
        return NtStatus.Success;
    }

    // --- mutants --------------------------------------------------------------------
    [VirtualApi("kernel32.dll", "CreateMutexW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateMutexA", ApiCategory.Synchronization)]
    private static ulong CreateMutexW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 2);
        var initialOwner = ctx.Arg(1) != 0;
        var handle = CreateNamedOrOpen(ctx, name, () => new MutantObject(initialOwner, ctx.Thread.Id), out _, out var status);
        if (status != NtStatus.Success)
        {
            ctx.SetLastError(Win32FromStatus(status));
            return 0;
        }
        return handle;
    }

    [VirtualApi("kernel32.dll", "CreateMutexExW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateMutexExA", ApiCategory.Synchronization)]
    private static ulong CreateMutexExW(ApiCallContext ctx)
    {
        // CreateMutexExW(attributes, name, flags, desiredAccess); CREATE_MUTEX_INITIAL_OWNER is 1.
        var name = ReadObjectName(ctx, 1);
        var initialOwner = (ctx.Arg32(2) & 1) != 0;
        var handle = CreateNamedOrOpen(ctx, name, () => new MutantObject(initialOwner, ctx.Thread.Id), out _, out var status);
        if (status != NtStatus.Success)
        {
            ctx.SetLastError(Win32FromStatus(status));
            return 0;
        }
        return handle;
    }

    [VirtualApi("kernel32.dll", "OpenMutexW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "OpenMutexA", ApiCategory.Synchronization)]
    private static ulong OpenMutexW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 2);
        if (string.IsNullOrEmpty(name))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var mutant = FindMutant(ctx, NamedObjectPath(ctx, name));
        if (mutant is null)
        {
            ctx.SetLastError(Win32Error.FileNotFound);
            return 0;
        }
        return OpenObjectHandle(ctx, mutant);
    }

    [VirtualApi("kernel32.dll", "ReleaseMutex", ApiCategory.Synchronization)]
    private static ulong ReleaseMutex(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<MutantObject>(ctx, NtAccess.MutantModifyState, out var mutant);
        if (accessStatus != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(accessStatus));
        var status = mutant.Release(ctx.Thread.Id);
        return BoolResult(ctx, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("ntdll.dll", "NtCreateMutant", ApiCategory.Synchronization, "ntdll!ZwCreateMutant")]
    private static ulong NtCreateMutant(ApiCallContext ctx)
    {
        var handlePtr = ctx.Arg(0);
        var attrs = ctx.ReadObjectAttributes(ctx.Arg(2));
        var initialOwner = ctx.Arg(3) != 0;
        var name = attrs.FullPath ?? attrs.Name;
        var handle = CreateNamedOrOpen(ctx, name, () => new MutantObject(initialOwner, ctx.Thread.Id), out _, out var status);
        if (status == NtStatus.Success && handlePtr != 0) ctx.Memory.Write(handlePtr, handle);
        return status;
    }

    [VirtualApi("ntdll.dll", "NtOpenMutant", ApiCategory.Synchronization, "ntdll!ZwOpenMutant")]
    private static ulong NtOpenMutant(ApiCallContext ctx)
    {
        var attrs = ctx.ReadObjectAttributes(ctx.Arg(2));
        var handle = OpenNamedHandle<MutantObject>(ctx, attrs, out var status);
        if (status == NtStatus.Success && ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), handle);
        return status;
    }

    [VirtualApi("ntdll.dll", "NtReleaseMutant", ApiCategory.Synchronization, "ntdll!ZwReleaseMutant")]
    private static ulong NtReleaseMutant(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<MutantObject>(ctx, NtAccess.MutantModifyState, out var mutant);
        if (accessStatus != NtStatus.Success) return accessStatus;
        // NT releases one acquisition.  The previous count is not exposed by the managed object.
        var status = mutant.Release(ctx.Thread.Id);
        if (ctx.Arg(1) != 0) ctx.Memory.Write(ctx.Arg(1), mutant.RecursionCount);
        return status;
    }

    // --- semaphores -----------------------------------------------------------------
    [VirtualApi("kernel32.dll", "CreateSemaphoreW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateSemaphoreA", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateSemaphoreExW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "CreateSemaphoreExA", ApiCategory.Synchronization)]
    private static ulong CreateSemaphoreW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 3);
        var initial = (int)Math.Min(ctx.Arg32(1), int.MaxValue);
        var maximum = (int)Math.Min(ctx.Arg32(2), int.MaxValue);
        if (maximum <= 0) maximum = Math.Max(initial, 1);
        var handle = CreateNamedOrOpen(ctx, name, () => new SemaphoreObject(initial, maximum), out _, out var status);
        if (status != NtStatus.Success)
        {
            ctx.SetLastError(Win32FromStatus(status));
            return 0;
        }
        return handle;
    }

    [VirtualApi("kernel32.dll", "OpenSemaphoreW", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "OpenSemaphoreA", ApiCategory.Synchronization)]
    private static ulong OpenSemaphoreW(ApiCallContext ctx)
    {
        var name = ReadObjectName(ctx, 2);
        if (string.IsNullOrEmpty(name))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var semaphore = FindSemaphore(ctx, NamedObjectPath(ctx, name));
        if (semaphore is null)
        {
            ctx.SetLastError(Win32Error.FileNotFound);
            return 0;
        }
        return OpenObjectHandle(ctx, semaphore);
    }

    [VirtualApi("kernel32.dll", "ReleaseSemaphore", ApiCategory.Synchronization)]
    private static ulong ReleaseSemaphore(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<SemaphoreObject>(ctx, NtAccess.SemaphoreModifyState, out var semaphore);
        if (accessStatus != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(accessStatus));
        var status = semaphore.Release((int)Math.Max(1, ctx.Arg32(1)), out var previous);
        if (status == NtStatus.Success && ctx.Arg(2) != 0) ctx.Memory.Write(ctx.Arg(2), previous);
        return BoolResult(ctx, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("ntdll.dll", "NtCreateSemaphore", ApiCategory.Synchronization, "ntdll!ZwCreateSemaphore")]
    private static ulong NtCreateSemaphore(ApiCallContext ctx)
    {
        var handlePtr = ctx.Arg(0);
        var attrs = ctx.ReadObjectAttributes(ctx.Arg(2));
        var initial = (int)Math.Min(ctx.Arg32(3), int.MaxValue);
        var maximum = (int)Math.Min(ctx.Arg32(4), int.MaxValue);
        var name = attrs.FullPath ?? attrs.Name;
        var handle = CreateNamedOrOpen(ctx, name, () => new SemaphoreObject(initial, maximum > 0 ? maximum : Math.Max(initial, 1)), out _, out var status);
        if (status == NtStatus.Success && handlePtr != 0) ctx.Memory.Write(handlePtr, handle);
        return status;
    }

    [VirtualApi("ntdll.dll", "NtOpenSemaphore", ApiCategory.Synchronization, "ntdll!ZwOpenSemaphore")]
    private static ulong NtOpenSemaphore(ApiCallContext ctx)
    {
        var attrs = ctx.ReadObjectAttributes(ctx.Arg(2));
        var handle = OpenNamedHandle<SemaphoreObject>(ctx, attrs, out var status);
        if (status == NtStatus.Success && ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), handle);
        return status;
    }

    [VirtualApi("ntdll.dll", "NtReleaseSemaphore", ApiCategory.Synchronization, "ntdll!ZwReleaseSemaphore")]
    private static ulong NtReleaseSemaphore(ApiCallContext ctx)
    {
        var accessStatus = GetSynchronizationObject<SemaphoreObject>(ctx, NtAccess.SemaphoreModifyState, out var semaphore);
        if (accessStatus != NtStatus.Success) return accessStatus;
        var status = semaphore.Release((int)Math.Max(1, ctx.Arg32(1)), out var previous);
        if (status == NtStatus.Success && ctx.Arg(2) != 0) ctx.Memory.Write(ctx.Arg(2), previous);
        return status;
    }

    // --- waits ----------------------------------------------------------------------
    [VirtualApi("kernel32.dll", "WaitForSingleObject", ApiCategory.Synchronization, "kernel32!WaitForSingleObjectEx")]
    private static ulong WaitForSingleObject(ApiCallContext ctx)
    {
        var status = WaitForObject(ctx, ctx.Arg(0), ctx.Arg32(1));
        return status switch
        {
            NtStatus.Wait0 => (uint)WaitResult.Object0,
            NtStatus.WaitTimeout => (uint)WaitResult.Timeout,
            _ => (uint)WaitResult.Failed
        };
    }

    [VirtualApi("kernel32.dll", "WaitForMultipleObjects", ApiCategory.Synchronization)]
    private static ulong WaitForMultipleObjects(ApiCallContext ctx)
    {
        var count = (int)Math.Min(ctx.Arg32(0), 64);
        var arrayPtr = ctx.Arg(1);
        var waitAll = ctx.Arg(2) != 0;
        var timeout = ctx.Arg32(3);
        var handles = new ulong[count];
        for (var i = 0; i < count; i++) handles[i] = ctx.Memory.Read<ulong>(arrayPtr + (ulong)(i * 8));
        if (count == 0) return 0xFFFFFFFF;
        if (waitAll)
        {
            var deadline = timeout == uint.MaxValue ? DateTime.MaxValue : DateTime.UtcNow + TimeSpan.FromMilliseconds(timeout);
            foreach (var handle in handles)
            {
                var remaining = timeout == uint.MaxValue ? uint.MaxValue : (uint)Math.Max(0, (deadline - DateTime.UtcNow).TotalMilliseconds);
                var status = WaitForObject(ctx, handle, remaining);
                if (status != NtStatus.Wait0) return status == NtStatus.WaitTimeout ? (uint)WaitResult.Timeout : (uint)WaitResult.Failed;
            }
            return 0;
        }
        var result = WaitForAnyObject(ctx, handles, timeout);
        if (result < (uint)count || result == NtStatus.WaitTimeout) return result;
        ctx.SetLastError(Win32FromStatus(result));
        return (uint)WaitResult.Failed;
    }

    private static uint WaitForAnyObject(ApiCallContext ctx, ulong[] handles, uint timeout)
    {
        var started = Environment.TickCount64;
        while (true)
        {
            if (ctx.Thread.TerminationRequested) throw new GuestThreadExitException(ctx.Thread.TerminationExitCode);
            for (var i = 0; i < handles.Length; i++)
            {
                var status = WaitForObjectCore(ctx, handles[i], 0);
                if (status == NtStatus.Wait0) return NtStatus.Wait0 + (uint)i;
                if (status != NtStatus.WaitTimeout) return status;
            }

            var remaining = timeout == uint.MaxValue ? 5 : (long)timeout - (Environment.TickCount64 - started);
            if (remaining <= 0) return NtStatus.WaitTimeout;
            Thread.Sleep((int)Math.Min(remaining, 5));
        }
    }

    [VirtualApi("ntdll.dll", "NtWaitForSingleObject", ApiCategory.Synchronization, "ntdll!ZwWaitForSingleObject")]
    private static ulong NtWaitForSingleObject(ApiCallContext ctx)
    {
        var timeout = TimeoutFromNt(ctx, ctx.Arg(2));
        var status = WaitForObject(ctx, ctx.Arg(0), timeout);
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
        {
            string name = "?";
            try { name = ctx.Handles.TryGet(ctx.Arg(0), 0, out var obj) == NtStatus.Success ? obj?.Name ?? "?" : "invalid"; }
            catch { }
            ctx.Runtime.Trace.Info($"wait single handle=0x{ctx.Arg(0):X} name='{name}' timeout={timeout} -> 0x{status:X8} caller=0x{ctx.ReturnAddress:X16}",
                ctx.Process.Id, ctx.Thread.Id);
        }
        return status;
    }

    [VirtualApi("ntdll.dll", "NtWaitForMultipleObjects", ApiCategory.Synchronization, "ntdll!ZwWaitForMultipleObjects")]
    private static ulong NtWaitForMultipleObjects(ApiCallContext ctx)
    {
        var count = (int)Math.Min(ctx.Arg32(0), 64);
        var arrayPtr = ctx.Arg(1);
        var waitType = ctx.Arg32(2);
        var timeout = TimeoutFromNt(ctx, ctx.Arg(4));
        var handles = new ulong[count];
        for (var i = 0; i < count; i++) handles[i] = ctx.Memory.Read<ulong>(arrayPtr + (ulong)(i * 8));
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
        {
            var names = string.Join(", ", handles.Select(h =>
            {
                try { return ctx.Handles.TryGet(h, 0, out var obj) == NtStatus.Success ? $"0x{h:X}('{obj?.Name ?? "?"}')" : $"0x{h:X}(invalid)"; }
                catch { return $"0x{h:X}(?)"; }
            }));
            ctx.Runtime.Trace.Info($"wait multi: count={count}, type={waitType}, handles=[{names}], timeout={timeout}, " +
                $"caller=0x{ctx.ReturnAddress:X16}", ctx.Process.Id, ctx.Thread.Id);
        }
        if (waitType == 0)
        {
            foreach (var handle in handles)
            {
                var status = WaitForObject(ctx, handle, timeout);
                if (status != NtStatus.Wait0) return status;
            }
            return NtStatus.Wait0;
        }
        return count == 0 ? NtStatus.InvalidParameter : WaitForAnyObject(ctx, handles, timeout);
    }

    // ---- threadpool alerts ------------------------------------------------------------------
    // ntdll's thread pool parks workers in NtWaitForAlertByThreadId and wakes them with
    // NtAlertThreadByThreadId.  Both syscalls used to fall through to STATUS_NOT_IMPLEMENTED,
    // which turned every parked worker into a spinner and left the TPP waiter lists racing the
    // worker teardown (LogonUI died in ntdll!TppIteWakeWaiters right after painting the lock
    // screen).  The guest TEB is the host TEB, so ntdll stores the *host* thread id.

    private const uint StatusAlerted = 0x0000_0101;

    [VirtualApi("ntdll.dll", "NtAlertThreadByThreadId", ApiCategory.Synchronization)]
    private static ulong NtAlertThreadByThreadId(ApiCallContext ctx)
    {
        var value = ctx.Arg32(0);
        var target = ctx.Process.FindThreadByNativeId(value) ?? ctx.Process.FindThreadByVirtualId(unchecked((int)value));
        if (target is null)
        {
            var misses = Interlocked.Increment(ref _alertMisses);
            if (misses <= 20)
                ctx.Runtime.Trace.Warn($"NtAlertThreadByThreadId: unknown thread id 0x{value:X}, pid={ctx.Process.Id}", ctx.Process.Id, ctx.Thread.Id);
            return NtStatus.InvalidParameter;
        }
        var first = target.Alert();
        var hits = Interlocked.Increment(ref _alertHits);
        if (hits <= 20 || hits % 500 == 0)
            ctx.Runtime.Trace.Info($"threadpool alert: target=guest {target.Id}/host {target.NativeId}, first={first}, " +
                $"pid={ctx.Process.Id}, #{hits}", ctx.Process.Id, ctx.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtWaitForAlertByThreadId", ApiCategory.Synchronization)]
    private static ulong NtWaitForAlertByThreadId(ApiCallContext ctx)
    {
        var timeout = TimeoutFromNt(ctx, ctx.Arg(1));
        var alerted = ctx.Thread.WaitForAlert(timeout);
        if (alerted)
        {
            var hits = Interlocked.Increment(ref _alertWaits);
            if (hits <= 20 || hits % 500 == 0)
                ctx.Runtime.Trace.Info($"threadpool alert consumed: guest {ctx.Thread.Id}/host {ctx.Thread.NativeId}, " +
                    $"pid={ctx.Process.Id}, #{hits}", ctx.Process.Id, ctx.Thread.Id);
        }
        return alerted ? StatusAlerted : NtStatus.WaitTimeout;
    }

    private static int _alertHits;
    private static int _alertMisses;
    private static int _alertWaits;

    /// <summary>
    /// The apartment/message-loop wait used by <c>WaitForCompletion</c> and the console logon UI's
    /// input loop.  The guest combase implementation cannot see this runtime's virtual objects, so
    /// the handle set is polled here instead (the console input handle becomes signalled as soon as
    /// typed input is queued).
    /// </summary>
    private static int _coWaitHits;
    private static int _coWaitEnters;

    [ThreadStatic] private static Dictionary<string, int>? _coWaitStates;

    [VirtualApi("combase.dll", "CoWaitForMultipleHandles", ApiCategory.Com, "api-ms-win-core-com-l1-1-0.dll!CoWaitForMultipleHandles")]
    private static ulong CoWaitForMultipleHandles(ApiCallContext ctx)
    {
        var count = (int)Math.Min(ctx.Arg32(2), 64);
        var timeout = ctx.Arg32(1);
        var handleArray = ctx.Arg(3);
        var indexPtr = ctx.Arg(4);
        if (indexPtr != 0) ctx.Memory.Write(indexPtr, 0u);
        if (count == 0) return 0;
        var handles = new ulong[count];
        for (var i = 0; i < count; i++) handles[i] = ctx.Memory.Read<ulong>(handleArray + (ulong)(i * 8));
        var enter = Interlocked.Increment(ref _coWaitEnters);
        if (enter <= 12)
            ctx.Runtime.Trace.Info($"CoWaitForMultipleHandles enter: count={count}, timeout={timeout}, " +
                $"handles=[{string.Join(", ", handles.Select(h => $"0x{h:X}"))}], pid={ctx.Process.Id}, #{enter}",
                ctx.Process.Id, ctx.Thread.Id);
        NoteSignaledHandles(ctx, handles);
        var start = Environment.TickCount64;
        while (true)
        {
            for (var i = 0; i < count; i++)
            {
                if (WaitForObjectCore(ctx, handles[i], 0) != NtStatus.Wait0) continue;
                if (indexPtr != 0) ctx.Memory.Write(indexPtr, (uint)i);
                var seen = Interlocked.Increment(ref _coWaitHits);
                if (seen <= 20 || seen % 200 == 0 || count == 3)
                    ctx.Runtime.Trace.Info($"CoWaitForMultipleHandles: index={i} of {count} ready " +
                        $"(handle=0x{handles[i]:X}), pid={ctx.Process.Id}, #{seen}", ctx.Process.Id, ctx.Thread.Id);
                NoteSignaledHandles(ctx, handles);
                return 0;
            }
            if (ctx.Process.IsTerminating) return 0x80010115; // RPC_S_CALLPENDING
            if (timeout == 0) return 0x80010115;
            if (timeout != uint.MaxValue && Environment.TickCount64 - start >= timeout) return 0x80010115;
            Thread.Sleep(1);
        }
    }

    /// <summary>
    /// Diagnostic: logs the ready/not-ready state of every waited handle whenever that state changes,
    /// which is how the console logon UI's "paint"/"input"/"work item" handles can be told apart.
    /// Uses <see cref="NtObject.IsSignaled"/> so it never consumes a semaphore or reads the console.
    /// </summary>
    private static void NoteSignaledHandles(ApiCallContext ctx, ulong[] handles)
    {
        var mask = 0;
        for (var i = 0; i < handles.Length; i++)
            if (IsSignaled(ctx, handles[i])) mask |= 1 << i;
        var key = $"{handles.Length}:{handles[0]:X}";
        _coWaitStates ??= [];
        if (_coWaitStates.TryGetValue(key, out var previous) && previous == mask) return;
        _coWaitStates[key] = mask;
        var states = string.Join(", ", handles.Select((h, i) =>
            $"0x{h:X}={((mask & (1 << i)) != 0 ? "ready" : "idle")}"));
        ctx.Runtime.Trace.Info($"CoWait handle state: [{states}], pid={ctx.Process.Id}", ctx.Process.Id, ctx.Thread.Id);
    }

    private static bool IsSignaled(ApiCallContext ctx, ulong handle)
    {
        try
        {
            return ctx.Handles.TryGet(handle, 0, out var obj) == NtStatus.Success && obj is not null && obj.IsSignaled;
        }
        catch { return false; }
    }

    [VirtualApi("kernel32.dll", "SignalObjectAndWait", ApiCategory.Synchronization)]
    private static ulong SignalObjectAndWait(ApiCallContext ctx)
    {
        if (GetObject(ctx, ctx.Arg(0)) is EventObject ev) ev.Set();
        var status = WaitForObject(ctx, ctx.Arg(1), ctx.Arg32(2));
        return status == NtStatus.Wait0 ? (uint)WaitResult.Object0 : status == NtStatus.WaitTimeout ? (uint)WaitResult.Timeout : (uint)WaitResult.Failed;
    }

    [System.Runtime.InteropServices.DllImport("kernelbase.dll", EntryPoint = "RegisterWaitForSingleObjectEx", SetLastError = true)]
    private static extern nint HostRegisterWait(nint handle, nint callback, nint context, uint timeout, uint flags);

    [System.Runtime.InteropServices.DllImport("kernelbase.dll", EntryPoint = "UnregisterWaitEx", SetLastError = true)]
    private static extern int HostUnregisterWait(nint wait, nint completion);

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern int HostGetLastError();
    // --- registered waits -----------------------------------------------------------
    // Registered waits are represented by a never-signaled event object.  The kernel
    // thread-pool callback delivery is not implemented yet; returning a usable wait
    // handle keeps the components that only use it as a diagnostic alive.
    [VirtualApi("kernel32.dll", "RegisterWaitForSingleObjectEx", ApiCategory.Synchronization)]
    [VirtualApi("kernelbase.dll", "RegisterWaitForSingleObjectEx", ApiCategory.Synchronization)]
    [VirtualApi("kernel32.dll", "RegisterWaitForSingleObject", ApiCategory.Synchronization)]
    private static ulong RegisterWaitForSingleObjectEx(ApiCallContext ctx)
    {
        if (Environment.GetEnvironmentVariable("IMAGINEDNT_VIRTUAL_WAITS") == "0")
        {
            ctx.SetLastError(Win32Error.InvalidHandle);
            return 0;
        }
        var status = ctx.Handles.TryGet(ctx.Arg(0), NtAccess.Synchronize, out var target);
        if (status != NtStatus.Success) status = ctx.Handles.TryGet(ctx.Arg(0), 0, out target);
        if (status != NtStatus.Success || target is null)
        {
            ctx.SetLastError(Win32Error.InvalidHandle);
            return 0;
        }
        var registration = new EventObject(manualReset: true, initialState: false);
        var handle = ctx.Handles.Create(registration, 0x001F_0001u);
        ctx.Runtime.Trace.Info($"RegisterWaitForSingleObjectEx: object=0x{ctx.Arg(0):X}, callback=0x{ctx.Arg(1):X}, context=0x{ctx.Arg(2):X}, timeout={ctx.Arg32(3)}, flags=0x{ctx.Arg32(4):X} -> handle=0x{handle:X} (callback delivery not implemented)",
            ctx.Process.Id, ctx.Thread.Id);
        return handle;
    }

    [VirtualApi("kernel32.dll", "UnregisterWait", ApiCategory.Synchronization, "kernelbase!UnregisterWait")]
    [VirtualApi("kernel32.dll", "UnregisterWaitEx", ApiCategory.Synchronization, "kernelbase!UnregisterWaitEx")]
    private static ulong UnregisterWait(ApiCallContext ctx)
    {
        if (Environment.GetEnvironmentVariable("IMAGINEDNT_VIRTUAL_WAITS") == "0") return 1;
        var status = ctx.Handles.Close(ctx.Arg(0));
        if (ctx.Name.EndsWith("Ex", StringComparison.Ordinal) && ctx.Arg(1) != 0 && ctx.Arg(1) != 0xFFFFFFFFFFFFFFFF &&
            GetObject(ctx, ctx.Arg(1)) is EventObject completion) completion.Set();
        return BoolResult(ctx, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("kernel32.dll", "QueueUserWorkItem", ApiCategory.Thread, "kernelbase!QueueUserWorkItem")]
    private static ulong QueueUserWorkItem(ApiCallContext ctx)
    {
        var status = QueueGuestWorkItem(ctx);
        return BoolResult(ctx, status == NtStatus.Success, Win32FromStatus(status));
    }

    [VirtualApi("ntdll.dll", "RtlQueueWorkItem", ApiCategory.Thread)]
    private static ulong RtlQueueWorkItem(ApiCallContext ctx) => QueueGuestWorkItem(ctx);

    private static uint QueueGuestWorkItem(ApiCallContext ctx)
    {
        const uint executeLongFunction = 0x10;
        if (ctx.Arg(0) == 0) return NtStatus.InvalidParameter;
        if ((ctx.Arg32(2) & ~executeLongFunction) != 0) return NtStatus.NotSupported;

        ImaginedThread? worker = null;
        var started = false;
        try
        {
            worker = ctx.Process.CreateThreadAt(ctx.Arg(0), ctx.Arg(1), name: "queued-work", suspended: true);
            ctx.Runtime.WindowStations.SetThreadDesktop(worker, ctx.Thread.Desktop);
            started = worker.Start();
            return started ? NtStatus.Success : NtStatus.InsufficientResources;
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
            return NtStatus.ProcessIsTerminating;
        }
        catch (Exception ex)
        {
            ctx.Runtime.Trace.Error($"QueueUserWorkItem failed: {ex}", ctx.Process.Id, ctx.Thread.Id);
            return NtStatus.InsufficientResources;
        }
        finally
        {
            if (!started) worker?.Terminate(-1);
        }
    }

    // --- threads --------------------------------------------------------------------
    [VirtualApi("kernel32.dll", "CreateThread", ApiCategory.Thread)]
    private static ulong CreateThread(ApiCallContext ctx)
    {
        var start = ctx.Arg(2);
        var parameter = ctx.Arg(3);
        var flags = ctx.Arg32(4);
        var threadIdPtr = ctx.Arg(5);
        if (start == 0) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        var thread = ctx.Process.CreateThreadAt(start, parameter, false, "guest-thread", (flags & CreateSuspended) != 0);
        var handle = ctx.Handles.Create(new ThreadObject(thread), 0x001F_FFFF);
        if (threadIdPtr != 0) ctx.Memory.Write(threadIdPtr, (uint)thread.Id);
        return handle;
    }

    [VirtualApi("ntdll.dll", "NtCreateThreadEx", ApiCategory.Thread, "ntdll!ZwCreateThreadEx")]
    private static ulong NtCreateThreadEx(ApiCallContext ctx)
    {
        var handlePtr = ctx.Arg(0);
        var start = ctx.Arg(4);
        var parameter = ctx.Arg(5);
        var flags = ctx.Arg32(6);
        if (start == 0) return NtStatus.InvalidParameter;
        var thread = ctx.Process.CreateThreadAt(start, parameter, false, "guest-thread", (flags & CreateSuspended) != 0);
        var handle = ctx.Handles.Create(new ThreadObject(thread), 0x001F_FFFF);
        if (handlePtr != 0) ctx.Memory.Write(handlePtr, handle);
        return NtStatus.Success;
    }

    [VirtualApi("kernel32.dll", "ResumeThread", ApiCategory.Thread)]
    private static ulong ResumeThread(ApiCallContext ctx)
    {
        if (GetObject(ctx, ctx.Arg(0)) is not ThreadObject thread) return 0xFFFFFFFF;
        return thread.Thread.Resume() ? 1UL : 0xFFFFFFFF;
    }

    [VirtualApi("kernel32.dll", "SuspendThread", ApiCategory.Thread)]
    private static ulong SuspendThread(ApiCallContext ctx) => 1;

    [VirtualApi("kernel32.dll", "TlsAlloc", ApiCategory.Thread, "kernelbase!TlsAlloc")]
    private static ulong TlsAlloc(ApiCallContext ctx)
    {
        var slot = ctx.Process.AllocateTlsSlot();
        if (slot < 0)
        {
            ctx.SetLastError(Win32Error.NotEnoughMemory);
            return 0xFFFFFFFF;
        }
        return (ulong)slot;
    }

    [VirtualApi("kernel32.dll", "TlsFree", ApiCategory.Thread, "kernelbase!TlsFree")]
    private static ulong TlsFree(ApiCallContext ctx) =>
        BoolResult(ctx, ctx.Process.FreeTlsSlot((int)ctx.Arg32(0)), Win32Error.InvalidParameter);

    [VirtualApi("kernel32.dll", "TlsSetValue", ApiCategory.Thread, "kernelbase!TlsSetValue")]
    private static ulong TlsSetValue(ApiCallContext ctx) =>
        BoolResult(ctx, ctx.Thread.SetTlsValue((int)ctx.Arg32(0), ctx.Arg(1)), Win32Error.InvalidParameter);

    [VirtualApi("kernel32.dll", "TlsGetValue", ApiCategory.Thread, "kernelbase!TlsGetValue")]
    private static ulong TlsGetValue(ApiCallContext ctx)
    {
        var value = ctx.Thread.GetTlsValue((int)ctx.Arg32(0));
        ctx.SetLastError(0);
        return value;
    }

}
