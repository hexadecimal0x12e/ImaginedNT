using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Native;

namespace ImaginedNT.Core.Runtime;

public enum ThreadState
{
    Created,
    Running,
    Exited,
    Terminated
}

/// <summary>
/// One guest thread.  Guest threads are hosted on real C# managed threads; the managed thread
/// body calls the guest start address as an unmanaged function pointer.  Keeping the host side
/// managed means every imagined process owns a normal CLR thread object that the runtime can
/// enumerate, wait for, and terminate without inventing a second thread registry.
/// </summary>
public sealed class ImaginedThread : IDisposable
{
    private readonly object _gate = new();
    private readonly ManualResetEventSlim _exitedSignal = new(initialState: false);
    private readonly ManualResetEventSlim _alertSignal = new(initialState: false);
    private int _alertPending;
    internal nint ExitWaitHandle => _exitedSignal.WaitHandle.SafeWaitHandle.DangerousGetHandle();
    private readonly Dictionary<int, ulong> _tlsValues = new();
    private readonly Thread? _managedThread;
    private readonly bool _managedHosted;
    private readonly IntPtr _launcherContext;
    private readonly ulong _exitTrampolineAddress;
    private readonly ulong[]? _startArguments;
    private IntPtr _handle;
    private int _started;
    private int _finished;
    private int _maxLoggedGuestCallDepth;
    private int _disposed;
    private int _terminationRequested;
    private int _terminationExitCode;
    private volatile bool _exitRequested;
    private ulong _teb, _hostRpcState, _guestRpcState;
    private ulong _hostOleState, _guestOleState;
    private uint _hostImpersonationState;
    private bool _tebIsGuest;
    private readonly Func<ImaginedProcessContext, CancellationToken, Task<int>>? _entryPoint;
    private readonly CancellationTokenSource? _cancellation;

    internal ImaginedThread(ImaginedProcess process, int id, uint nativeId, IntPtr handle, ulong startAddress, ulong parameter,
        bool isMain, string name, bool managedHosted = false,
        Func<ImaginedProcessContext, CancellationToken, Task<int>>? entryPoint = null, bool attached = false,
        ulong[]? startArguments = null)
    {
        Process = process;
        Id = id;
        NativeId = nativeId;
        _handle = handle;
        StartAddress = startAddress;
        Parameter = parameter;
        _startArguments = startArguments;
        IsMain = isMain;
        Name = name;
        _managedHosted = managedHosted || attached;
        _entryPoint = entryPoint;
        if (entryPoint is not null) _cancellation = new CancellationTokenSource();

        if (_managedHosted)
        {
            _managedThread = attached ? Thread.CurrentThread : new Thread(RunManagedGuest)
            {
                IsBackground = true,
                Name = $"imagined-p{process.Id}-t{id}"
            };
            if (entryPoint is null)
            {
                _launcherContext = Marshal.AllocHGlobal(sizeof(ulong));
                Marshal.WriteInt64(_launcherContext, 0);
                _exitTrampolineAddress = process.Runtime.Thunks.AllocateThreadExitTrampoline((ulong)_launcherContext);
                if (_exitTrampolineAddress == 0)
                {
                    Marshal.FreeHGlobal(_launcherContext);
                    throw new InvalidOperationException("guest thread exit trampoline allocation failed");
                }
            }
            State = attached ? ThreadState.Running : ThreadState.Created;
            Suspended = !attached;
            if (attached) _started = 1;
        }
        else
        {
            State = ThreadState.Running;
        }
    }

    public ImaginedProcess Process { get; }
    public Security.AccessToken? ImpersonationToken { get; set; }
    public ulong WorkOnBehalfTicket { get; internal set; }
    public Security.AccessToken EffectiveToken => ImpersonationToken ?? Process.Token;
    private DesktopObject? _desktop;
    public DesktopObject Desktop { get => _desktop ?? Process.StartupDesktop; internal set => _desktop = value; }
    public ulong DesktopHandle { get; internal set; }
    public int Id { get; }
    public uint NativeId { get; internal set; }
    public Guid EtwActivityId { get; set; }
    public ulong StartAddress { get; }
    internal ulong GuestCallAddress { get; private set; }
    internal int GuestCallDepth { get; private set; }
    internal string? InitializationPhase { get; set; }
    internal ApiRegistration? ActiveApi { get; set; }
    internal ulong ActiveApiCaller { get; set; }
    public ulong Parameter { get; }
    public bool IsMain { get; }
    public int PriorityIncrement { get; internal set; }
    internal int? AbsoluteBasePriority { get; set; }
    public int BasePriority
    {
        get
        {
            if (AbsoluteBasePriority is int value) return value;
            var realtime = Process.PriorityClass == 4;
            if (PriorityIncrement <= -15) return realtime ? 16 : 1;
            if (PriorityIncrement >= 15) return realtime ? 31 : 15;
            return Math.Clamp(Process.BasePriority + PriorityIncrement, realtime ? 16 : 1, realtime ? 31 : 15);
        }
    }
    public string Name { get; }
    public ThreadState State { get; internal set; }
    public int LastError { get; set; }
    public int? ExitCode { get; internal set; }
    public IntPtr HostHandle
    {
        get { lock (_gate) return _handle; }
    }

    /// <summary>True when this guest thread is executed by a System.Threading.Thread.</summary>
    public bool IsManagedHosted => _managedHosted;
    internal bool IsImaginedEntry => _entryPoint is not null;

    /// <summary>Unmanaged stub that unwinds the guest frame back into the managed thread body.</summary>
    public ulong ExitTrampolineAddress => _exitTrampolineAddress;

    /// <summary>True when guest code asked this thread to exit and the trampoline is armed.</summary>
    public bool HasRequestedExit => _exitRequested;

    internal bool CanUnwindGuest => _exitTrampolineAddress != 0 && _launcherContext != IntPtr.Zero &&
        Marshal.ReadInt64(_launcherContext) != 0;

    /// <summary>
    /// True after Terminate requested a stop.  A managed guest thread that cannot be stopped with
    /// TerminateThread unwinds cooperatively at its next managed API call.
    /// </summary>
    public bool TerminationRequested => Volatile.Read(ref _terminationRequested) != 0;

    /// <summary>The exit code supplied to <see cref="Terminate"/>.</summary>
    public int TerminationExitCode => Volatile.Read(ref _terminationExitCode);

    /// <summary>True once the guest thread body has really returned (or was force-stopped).</summary>
    public bool IsFinished => Volatile.Read(ref _finished) != 0;
    internal bool IsExecutionActive => HasStarted && (!IsFinished || _managedThread?.IsAlive == true);

    /// <summary>Record the exit request so the syscall trap can redirect RIP as well.</summary>
    internal void RequestExit() => _exitRequested = true;
    public bool Suspended { get; internal set; }
    public bool HasStarted => Volatile.Read(ref _started) != 0;

    /// <summary>Start the managed guest thread (ResumeThread / CREATE_SUSPENDED release).</summary>
    public bool Start()
    {
        if (!_managedHosted || _managedThread is null) return false;
        lock (Process.LifecycleGate)
        {
            if (Process.DisposalRequested || Process.IsTerminating || Process.Runtime.IsBugChecked) return false;
            lock (_gate)
            {
                if (Volatile.Read(ref _disposed) != 0 || IsFinished || TerminationRequested) return false;
                if (Interlocked.CompareExchange(ref _started, 1, 0) != 0) return false;
            }
            try
            {
                _managedThread.Start();
                lock (_gate)
                {
                    if (State == ThreadState.Created) State = ThreadState.Running;
                }
                Suspended = false;
                return true;
            }
            catch (Exception ex)
            {
                Process.Trace.Error($"managed guest thread {Id} failed to start: {ex.GetType().Name}: {ex.Message}", Process.Id, Id);
                if (IsImaginedEntry) Complete(-1, ThreadState.Terminated);
                else MarkExited(-1, ThreadState.Terminated);
                return false;
            }
        }
    }

    public bool Resume()
    {
        if (State is ThreadState.Exited or ThreadState.Terminated) return false;
        if (!_managedHosted) return false;
        if (!HasStarted) return Start();
        Suspended = false;
        return true;
    }

    public bool Wait(TimeSpan timeout, out uint exitCode)
    {
        exitCode = GetExitCode();
        if (timeout != Timeout.InfiniteTimeSpan && timeout < TimeSpan.Zero) timeout = TimeSpan.Zero;

        if (_managedHosted && _managedThread is not null)
        {
            if (ReferenceEquals(Thread.CurrentThread, _managedThread)) return false;
            if (!HasStarted)
            {
                // A suspended thread can only complete by being terminated before it starts.
                if (Volatile.Read(ref _finished) == 0)
                {
                    try
                    {
                        if (!_exitedSignal.Wait(timeout)) return false;
                    }
                    catch (ObjectDisposedException)
                    {
                        return State is ThreadState.Exited or ThreadState.Terminated;
                    }
                }
                exitCode = GetExitCode();
                return true;
            }

            // Join the actual managed thread.  MarkExited may have been signalled early by
            // ExitProcess in ReturnToHost mode; joining guarantees the guest code is really gone
            // before the caller releases the process address space.
            try
            {
                var infinite = timeout == Timeout.InfiniteTimeSpan;
                var started = Environment.TickCount64;
                while (true)
                {
                    // 终止请求可能早于同步 I/O 开始，等待期间需再次取消。
                    if (TerminationRequested) CancelPendingIo();
                    var remaining = infinite ? 50 : Math.Max(0, timeout.TotalMilliseconds - (Environment.TickCount64 - started));
                    if (_managedThread.Join(TimeSpan.FromMilliseconds(Math.Min(remaining, 50)))) break;
                    if (!infinite && Environment.TickCount64 - started >= timeout.TotalMilliseconds) return false;
                }
            }
            catch (ThreadStateException)
            {
                // Start() has been requested but the Thread object is not started yet; wait for
                // the exit signal instead of falsely reporting completion.
                try
                {
                    if (!_exitedSignal.Wait(timeout)) return false;
                }
                catch (ObjectDisposedException)
                {
                    return State is ThreadState.Exited or ThreadState.Terminated;
                }
            }
            catch (ObjectDisposedException)
            {
                // Treat a disposed host thread as finished.
            }
            exitCode = GetExitCode();
            return true;
        }

        if (Volatile.Read(ref _finished) == 0) return false;
        exitCode = GetExitCode();
        return true;
    }

    public uint GetExitCode()
    {
        lock (_gate)
        {
            return ExitCode is int code ? unchecked((uint)code) : NativeMethods.STILL_ACTIVE;
        }
    }

    /// <summary>Record the exit code/state and wake every waiter.  Safe to call more than once.</summary>
    internal void MarkExited(int exitCode, ThreadState state)
    {
        if (Interlocked.Exchange(ref _finished, 1) != 0) return;
        lock (_gate)
        {
            ExitCode ??= exitCode;
            State = state;
        }
        Process.Runtime.OnThreadExited(this);
        Process.OnThreadExited(this);
        _exitedSignal.Set();
        Process.DetachThread(this);
    }

    internal int? ReadExitCode()
    {
        lock (_gate) return ExitCode;
    }

    /// <summary>
    /// Stop managed guest threads through their exit trampoline at the next API boundary.
    /// TerminateThread would also destroy CLR state owned by the hosting thread.
    /// </summary>
    public void Terminate(int exitCode = -1)
    {
        if (State is ThreadState.Exited or ThreadState.Terminated) return;

        RequestTermination(exitCode);
    }

    internal void RequestTermination(int exitCode)
    {
        if (IsImaginedEntry)
        {
            lock (_gate)
            {
                if (_terminationRequested != 0 || IsFinished) return;
                _terminationExitCode = exitCode;
                Volatile.Write(ref _terminationRequested, 1);
            }
            CancelEntry();
            if (!HasStarted) Complete(exitCode, ThreadState.Terminated);
            return;
        }
        Interlocked.Exchange(ref _terminationExitCode, exitCode);
        Volatile.Write(ref _terminationRequested, 1);
        if (!HasStarted) MarkExited(exitCode, ThreadState.Terminated);
        else CancelPendingIo();
    }

    private void CancelPendingIo()
    {
        if (!_managedHosted || IsImaginedEntry) return;
        lock (_gate)
            if (_handle != IntPtr.Zero) NativeMethods.CancelSynchronousIo(_handle);
    }

    // ---- threadpool alerts (NtAlertThreadByThreadId / NtWaitForAlertByThreadId) ----------------
    // ntdll's thread pool wakes a worker by alerting its thread id; the worker then blocks in
    // NtWaitForAlertByThreadId.  A one-shot pending flag keeps the worker genuinely asleep instead
    // of spinning on an unimplemented syscall.

    /// <summary>Queues a threadpool alert for this thread; returns true when none was pending.</summary>
    internal bool Alert()
    {
        var first = Interlocked.Exchange(ref _alertPending, 1) == 0;
        _alertSignal.Set();
        return first;
    }

    /// <summary>Consumes a pending alert without blocking.</summary>
    internal bool TryConsumeAlert()
    {
        if (Interlocked.Exchange(ref _alertPending, 0) == 0) return false;
        _alertSignal.Reset();
        return true;
    }

    /// <summary>Waits for an alert for up to <paramref name="timeout"/> ms (uint.MaxValue = infinite).</summary>
    internal bool WaitForAlert(uint timeout)
    {
        if (TryConsumeAlert()) return true;
        var infinite = timeout == uint.MaxValue;
        var start = Environment.TickCount64;
        const int slice = 25;
        while (true)
        {
            if (TerminationRequested || Process.IsTerminating) return false;
            int wait;
            if (infinite) wait = slice;
            else
            {
                var remaining = (long)timeout - (Environment.TickCount64 - start);
                if (remaining <= 0) return TryConsumeAlert();
                wait = (int)Math.Min(remaining, slice);
            }
            if (_alertSignal.Wait(wait) && TryConsumeAlert()) return true;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0) return;
            if (_handle != IntPtr.Zero)
            {
                NativeMethods.CloseHandle(_handle);
                _handle = IntPtr.Zero;
            }
        }
        // Only free the launcher context once the guest thread is really gone; a still-running
        // thread could be about to use it from the exit trampoline.
        if (_launcherContext != IntPtr.Zero && (Volatile.Read(ref _finished) != 0 || !HasStarted))
        {
            Marshal.FreeHGlobal(_launcherContext);
        }
        // The exit signal is intentionally not disposed: a ProcessObject waiter may still be
        // observing it while the owning process is being torn down.  ManualResetEventSlim does
        // not allocate an OS handle unless WaitHandle is touched.
    }

    internal unsafe ulong InvokeGuest(ulong address, ReadOnlySpan<ulong> arguments, bool exiting = false)
    {
        if (_launcherContext == IntPtr.Zero)
            throw new InvalidOperationException("guest execution requires a managed guest thread");
        if (Process.FaultExitCode is int fault) throw new GuestProcessFaultException(fault);
        if (TerminationRequested) throw new GuestThreadExitException(TerminationExitCode);
        ulong* args = stackalloc ulong[16];
        new Span<ulong>(args, 16).Clear();
        arguments.CopyTo(new Span<ulong>(args, 16));
        ulong* faultInfo = stackalloc ulong[2];
        faultInfo[0] = faultInfo[1] = 0;
        var previous = *(ulong*)_launcherContext;
        var previousAddress = GuestCallAddress;
        GuestCallAddress = address;
        GuestCallDepth++;
        if (GuestCallDepth == 1)
        {
            // Guard: a guest entry that is not mapped to an image can only crash the host, and a
            // crash here kills the CLR instead of just the guest thread.
            var mapped = Process.Memory.IsReadable(address, 1);
            Process.Trace.Info($"invoke guest entry: pid={Process.Id}, thread={Id}, start=0x{address:X} ({Process.DescribeAddress(address)}), mapped={mapped}, phase={InitializationPhase}",
                Process.Id, Id);
            if (!mapped)
            {
                GuestCallDepth--;
                GuestCallAddress = previousAddress;
                Process.Trace.Error($"guest entry 0x{address:X16} is not executable in this process; terminating the guest thread",
                    Process.Id, Id);
                throw new GuestThreadExitException(unchecked((int)0xC0000005));
            }
        }
        if (GuestCallDepth >= 8 && (GuestCallDepth & (GuestCallDepth - 1)) == 0 &&
            Interlocked.Exchange(ref _maxLoggedGuestCallDepth, GuestCallDepth) < GuestCallDepth)
            Process.Trace.Warn($"guest native call nesting: depth={GuestCallDepth}, address={Process.DescribeAddress(address)}, phase={InitializationPhase}", Process.Id, Id);
        int? lastError = null;
        var previousTeb = SwitchTebState(true);
        try
        {
            var launcher = (delegate* unmanaged<ulong, ulong*, ulong*, ulong*, ulong>)(nint)Process.Runtime.Thunks.LauncherAddress;
            ulong result;
            try
            {
                result = launcher(address, args, (ulong*)_launcherContext, faultInfo);
            }
            catch (SEHException ex)
            {
                // A structured exception that escaped the launcher's own fault handler would take the
                // whole host down together with the CLR; contain it to the guest thread instead.
                Process.Trace.Error($"guest call 0x{address:X16} ({Process.DescribeAddress(address)}) raised SEH 0x{ex.HResult:X8}; " +
                    $"containing it in the guest thread, phase={InitializationPhase}", Process.Id, Id);
                if (Environment.GetEnvironmentVariable("IMAGINEDNT_NO_GUEST_PROCESS_TERMINATION") != "1")
                    Process.Terminate(unchecked((int)0xC0000005));
                throw new GuestProcessFaultException(unchecked((int)0xC0000005));
            }
            if (GuestCallDepth == 1)
                Process.Trace.Info($"guest entry returned: pid={Process.Id}, thread={Id}, start=0x{address:X}, result=0x{result:X}, fault=0x{faultInfo[0]:X8}, phase={InitializationPhase}",
                    Process.Id, Id);
            lastError = NativeMethods.GetLastError();
            if (faultInfo[0] != 0)
            {
                Process.Trace.Error($"unhandled guest exception 0x{faultInfo[0]:X8} at {Process.DescribeAddress(faultInfo[1])}; phase={InitializationPhase}; stopping virtual process", Process.Id, Id);
                if (Environment.GetEnvironmentVariable("IMAGINEDNT_NO_GUEST_PROCESS_TERMINATION") != "1")
                    Process.Terminate(unchecked((int)faultInfo[0]));
                throw new GuestProcessFaultException(unchecked((int)faultInfo[0]));
            }
            if (Process.FaultExitCode is int code) throw new GuestProcessFaultException(code);
            if (HasRequestedExit && !exiting) throw new GuestThreadExitException(ReadExitCode() ?? Process.ExitCode ??
                (TerminationRequested ? TerminationExitCode : unchecked((int)result)));
            return result;
        }
        finally
        {
            SwitchTebState(previousTeb);
            *(ulong*)_launcherContext = previous;
            GuestCallAddress = previousAddress;
            GuestCallDepth--;
            if (lastError is int error) NativeMethods.SetLastError(error);
        }
    }

    internal unsafe bool SwitchTebState(bool guest)
    {
        var previous = _tebIsGuest;
        if (previous == guest || Process.Runtime.Installation is null) return previous;
        if (_teb == 0)
        {
            var info = stackalloc ulong[6];
            var status = HostQueryThread(-2, 0, (nint)info, 48, 0);
            if (status != 0) throw new InvalidOperationException($"Cannot query guest thread TEB: 0x{status:X8}");
            _teb = info[1];
        }
        // Host thread detach must never consume guest RPC or COM thread state.
        var slot = (ulong*)(_teb + 0x1698);
        var ole = (ulong*)(_teb + 0x1758);
        var impersonating = (uint*)(_teb + 0x179c);
        if (guest)
        {
            _hostRpcState = *slot;
            *slot = _guestRpcState;
            _hostOleState = *ole;
            *ole = _guestOleState;
            _hostImpersonationState = *impersonating;
            *impersonating = ImpersonationToken is null ? 0u : 1u;
        }
        else
        {
            _guestRpcState = *slot;
            *slot = _hostRpcState;
            _guestOleState = *ole;
            *ole = _hostOleState;
            *impersonating = _hostImpersonationState;
        }
        _tebIsGuest = guest;
        return previous;
    }

    [DllImport("ntdll.dll", EntryPoint = "NtQueryInformationThread", ExactSpelling = true)]
    private static extern uint HostQueryThread(nint thread, uint informationClass, nint buffer, uint length, nint returnLength);

    internal void RunAttachedGuest() => RunManagedGuest();

    private void RunManagedGuest()
    {
        var nativeId = NativeMethods.GetCurrentThreadId();
        Process.AttachThread(this, nativeId);
        // Thread.Start 会继承启动者的 AsyncLocal；PE 线程也必须绑定自己的身份。
        Process.Runtime.SetImaginedThread(this);
        var handle = NativeMethods.OpenThread(NativeMethods.THREAD_ALL_ACCESS, false, nativeId);
        if (handle != IntPtr.Zero)
        {
            lock (_gate) _handle = handle;
        }

        Process.Trace.Emit(TraceKind.Thread,
            $"managed guest thread {Id} started native={nativeId} start=0x{StartAddress:X16} param=0x{Parameter:X16} main={IsMain}",
            Process.Id, Id);

        try
        {
            if (TerminationRequested)
            {
                Complete(TerminationExitCode, ThreadState.Terminated);
                return;
            }
            if (_entryPoint is not null)
            {
                var exitCode = _entryPoint(new ImaginedProcessContext(this), _cancellation!.Token).GetAwaiter().GetResult();
                Complete(exitCode, ThreadState.Exited);
                return;
            }
            if (IsMain)
            {
                // The Windows loader runs the main image's TLS callbacks before DLL DllMains.
                // ReactOS cmd.exe initializes its CRT security cookie there, so skipping this
                // turns later __security_check_cookie calls into fail-fast 0xC0000409.
                if (Process.Image is { } image) Process.RunTlsCallbacks(image, 1 /* DLL_PROCESS_ATTACH */);
                Process.InitializeLibraries();
            }
            InitializationPhase = $"entry {Path.GetFileName(Process.ImagePath)}";
            var code = InvokeGuest(StartAddress, _startArguments ?? [Parameter]);
            CompleteFromGuest(unchecked((int)code));
        }
        catch (GuestProcessFaultException ex)
        {
            Complete(ex.ExitCode, ThreadState.Terminated);
        }
        catch (GuestThreadExitException ex)
        {
            if (IsImaginedEntry) Complete(ex.ExitCode, ThreadState.Exited);
            else CompleteFromGuest(ex.ExitCode);
        }
        catch (OperationCanceledException) when (_cancellation?.IsCancellationRequested == true)
        {
            Complete(TerminationExitCode, ThreadState.Terminated);
        }
        catch (Exception ex)
        {
            var fault = ex is SEHException seh ? $" hresult=0x{seh.HResult:X8}" : "";
            Process.Trace.Error($"guest thread {Id} terminated:{fault} {ex}", Process.Id, Id);
            Process.Runtime.WriteDiagnostics($"guest thread {Id} exception");
            if (IsMain) Process.Terminate(TerminationRequested ? TerminationExitCode : -1);
            Complete(TerminationRequested ? TerminationExitCode : -1, ThreadState.Terminated);
        }
        finally
        {
            Process.StaticTls.ReleaseThread(this);
            Process.Trace.Emit(TraceKind.Thread, $"guest thread stopped: native={NativeId}, state={State}, exit=0x{unchecked((uint)(ExitCode ?? -1)):X8}, phase={InitializationPhase}",
                Process.Id, Id);
            InitializationPhase = null;
            Process.Runtime.SetImaginedThread(null);
            Process.DetachThread(this);
            if (IsImaginedEntry && Process.DisposalRequested)
                ThreadPool.QueueUserWorkItem(state =>
                {
                    try
                    {
                        Wait(Timeout.InfiniteTimeSpan, out _);
                        Process.Dispose();
                    }
                    catch (Exception ex) { Process.Trace.Error($"imagined process cleanup failed: {ex}", Process.Id, Id); }
                });
        }
    }

    private void CompleteFromGuest(int exitCode)
    {
        if (!TerminationRequested)
        {
            try { Process.Fls.ReleaseThread(this); }
            catch (Exception ex)
            {
                Process.Trace.Error($"FLS cleanup failed: {ex.GetType().Name}: {ex.Message}", Process.Id, Id);
                if (ex is GuestProcessFaultException fault) exitCode = fault.ExitCode;
                else if (ex is GuestThreadExitException exit) exitCode = exit.ExitCode;
            }
        }
        if (TerminationRequested)
            Complete(TerminationExitCode, ThreadState.Terminated);
        else
            Complete(exitCode, ThreadState.Exited);
    }

    private void Complete(int exitCode, ThreadState state)
    {
        if (IsImaginedEntry) CancelEntry();
        MarkExited(exitCode, state);
    }

    private void CancelEntry()
    {
        try { _cancellation!.Cancel(); }
        catch (Exception ex) { Process.Trace.Error($"imagined process cancellation failed: {ex}", Process.Id, Id); }
    }

    internal ulong GetTlsValue(int slot)
    {
        lock (_gate) return _tlsValues.TryGetValue(slot, out var value) ? value : 0;
    }

    internal bool SetTlsValue(int slot, ulong value)
    {
        if (slot < 0 || slot >= 1088) return false;
        lock (_gate)
        {
            if (value == 0) _tlsValues.Remove(slot);
            else _tlsValues[slot] = value;
        }
        return true;
    }

    public override string ToString() =>
        $"Thread {Id} (native {NativeId}) {Name} {State} managed={_managedHosted} start=0x{StartAddress:X}";
}
