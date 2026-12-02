using ImaginedNT.Core.Io;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using ImaginedNT.Core.Com;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Native;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Pe;
using ImaginedNT.Core.Thunks;
using ImaginedNT.Core.Security;
using System.Diagnostics;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// The managed NT kernel surface.  It owns the API symbol table, the IAT thunk arena, native
/// forwarding, the process registry and the host-thread → guest-thread routing table.  Multiple
/// imagined processes can live in one host process; every guest thread is a C# managed thread
/// whose identity selects the owning <see cref="ImaginedProcess"/> during dispatch.
/// </summary>
public sealed unsafe class ImaginedRuntime : IDisposable
{
    private readonly object _gate = new();
    private readonly INativeForwarder _hostNativeApis;
    internal object StateGate => _gate;
    private readonly DateTimeOffset _startTime = DateTimeOffset.UtcNow;
    private long _lastInputTick = Environment.TickCount64;
    public uint LastInputTick => unchecked((uint)Volatile.Read(ref _lastInputTick));
    public void NoteUserInput() => Volatile.Write(ref _lastInputTick, Environment.TickCount64);
    private readonly List<ImaginedProcess> _processes = new();
    private readonly Dictionary<uint, SessionInformation> _sessions = new();
    private uint? _activeConsoleSessionId;
    private int _maximumVirtualPid = ushort.MaxValue;
    private readonly ConcurrentDictionary<uint, ImaginedThread> _threadsByNativeId = new();
    private readonly AsyncLocal<ImaginedThread?> _imaginedThread = new();
    private int _nextVirtualThreadId = 3;
    private long _nextLuid = 0x1_0000_0000;
    internal ulong AllocateLuid() => unchecked((ulong)Interlocked.Increment(ref _nextLuid));
    private bool _disposed;
    private int _bugChecked;
    public bool IsBugChecked => Volatile.Read(ref _bugChecked) != 0;
    public event Action<string>? BugChecked;
    private readonly HashSet<Assembly> _apiAssemblies = new();
    private readonly Dictionary<string, string> _importedLibraries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _dllRedirects = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _dllRedirectPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<(string Api, ulong Target), ulong> _nativeThunks = new();
    private readonly Dictionary<string, ulong> _managedThunks = new();
    private readonly ConcurrentDictionary<(int Pid, string Api), byte> _nativeWarnings = new();
    private static ImaginedRuntime? _diagnosticRuntime;
    private IntPtr _diagnosticHandler;
    internal WindowsInstallation? Installation { get; }
    private readonly SandboxFileSystem _imageFileSystem;
    internal CsrServer Csr { get; } = new();
    internal string AlpcNamespace { get; } = Guid.NewGuid().ToString("N");
    internal HashSet<NativeAlpcPort> AlpcPorts { get; } = new();

    public event Action<string>? GlobalMessageRequired;

    public ImaginedRuntime(RuntimeOptions? options = null, IEnumerable<Assembly>? apiAssemblies = null)
    {
        Options = options ?? new RuntimeOptions();
        if (!string.IsNullOrWhiteSpace(Options.WindowsInstallationRoot))
        {
            Installation = new WindowsInstallation(Options.WindowsInstallationRoot);
            Options.WindowsInstallationRoot = Installation.Root;
            Options.SandboxRoot = Installation.Root;
            Options.Drives['C'] = new Io.VirtualDriveOptions(Installation.Root);
            Options.PreferHostSystemDlls = false;
            Options.InterceptSyscalls = true;
            Options.FailOnUnresolvedImport = true;
            if (string.IsNullOrWhiteSpace(Options.RegistryOverlayRoot))
                throw new ArgumentException("Windows installation mode requires RegistryOverlayRoot.");
            Options.RegistryOverlayRoot = Path.GetFullPath(Options.RegistryOverlayRoot);
            var relative = Path.GetRelativePath(Installation.Root, Options.RegistryOverlayRoot);
            if (relative != ".." && !relative.StartsWith(".." + Path.DirectorySeparatorChar) && !Path.IsPathRooted(relative))
                throw new ArgumentException("RegistryOverlayRoot must be outside the Windows installation.");
        }
        if (Options.DefaultSessionId == uint.MaxValue) throw new ArgumentOutOfRangeException(nameof(options), "invalid default session ID");
        foreach (var (source, target) in Options.DllRedirects)
        {
            var key = ApiRegistry.NormalizeModule(source.Trim());
            if (key.Length == 0 || string.IsNullOrWhiteSpace(target))
                throw new ArgumentException("DLL redirects require a source DLL and a target DLL");
            var value = target.Trim();
            if (value.IndexOfAny(['\\', '/']) >= 0 || Path.IsPathRooted(value))
            {
                value = Path.GetFullPath(value);
                _dllRedirectPaths.Add(value);
            }
            if (!_dllRedirects.TryAdd(key, value))
                throw new ArgumentException($"duplicate DLL redirect for '{source}'");
        }
        foreach (var source in _dllRedirects.Keys) ResolveLibraryName(source);
        var console = Options.TraceToConsole ? (Options.DiagnosticWriter ?? Console.Error) : null;
        Trace = new TraceLog(console, Options.WriteTrace ? Options.TraceFile : null, Options.VerboseMode);
        _imageFileSystem = new SandboxFileSystem(Options.SandboxRoot, Options.AllowFileWrites, Trace, drives: Options.Drives,
            windowsInstallation: Installation?.Root, registryOverlay: Options.RegistryOverlayRoot)
        {
            RestrictImageLoadsToDrives = Options.RestrictImageLoadsToDrives
        };
        ResourceModules = new ResourceModuleCache(Trace);
        Etw = new EtwEventRecorder(Options.VerboseMode);
        Security = new SecurityAccounts(Trace, Installation is { } installation
            ? new SamDatabase(RegistryStore.Get(this, installation.Root)) : null);
        Memory = new ImaginedNT.Core.Memory.RuntimeMemory(Options.MaximumPhysicalMemoryBytes, Options.MaximumVirtualMemoryBytes, Trace);
        foreach (var source in _dllRedirects.Keys)
            Trace.Emit(TraceKind.Image, $"DLL redirect: {source}.dll -> {ResolveLibraryName(source)}");

        // The guest trampolines restore RSP/RIP without CET shadow-stack or EH-continuation support.
        if (NativeMethods.GetProcessMitigationPolicy(NativeMethods.GetCurrentProcess(), NativeMethods.ProcessUserShadowStackPolicy,
                out var policy, (UIntPtr)sizeof(uint)))
        {
            if ((policy & 0x5) != 0) // EnableUserShadowStack / SetContextIpValidation
            {
                if (options?.AllowWithCET ?? true)
                {
                    var color = Console.ForegroundColor;
                    Console.ForegroundColor = ConsoleColor.Yellow;
                    Console.Error.WriteLine($"WARNING: CET shadow-stack/context validation is enabled (flags=0x{policy:X8}).");
                    Console.Error.WriteLine($"CET shadow-stack/context can cause some feature in guest trampolines incompatibility (like fail-fast catching).");
                    Console.ForegroundColor = color;
                    Trace.Emit(Diagnostics.TraceKind.Warning, $"CET shadow-stack/context is enabled (flags=0x{policy:X8}). CET shadow-stack/context can cause some feature in guest trampolines incompatibility (like fail-fast catching).");

                }
                else
                {
                    throw new PlatformNotSupportedException($"CET shadow-stack/context validation is enabled (flags=0x{policy:X8}). ImaginedNT guest trampolines require a host built with <CETCompat>false</CETCompat>. Check the executable's Windows exploit-protection policy if CET is forced on.");
                }
            }
            else
            {
                Trace.Emit(Diagnostics.TraceKind.Info, $"CET shadow-stack/context validation is disabled (flags=0x{policy:X8}).");
            }
        }
        else if (Marshal.GetLastWin32Error() != 87) // Policy unavailable on older Windows versions.
            Trace.Warn($"could not query the host CET policy, {Marshal.GetLastWin32Error()}");

        if (Debugger.IsAttached && !(options?.AllowWithDebugger ?? false))
        {
            throw new PlatformNotSupportedException("ImaginedNT guest processes cannot run in a debugger-attached host process, as heavy native-interop may break some debugger features. Use RuntimeOptions.AllowWithDebugger to continue.");
        }

        Apis = new ApiRegistry();
        NativeDeclarations = new NativeApiRegistry();
        _hostNativeApis = Options.NativeForwarderFactory?.Invoke(Trace) ?? new NativeForwarder(Trace, 0);
        NativeApis = new ImageCheckedNativeForwarder(_hostNativeApis,
            () => GetCurrentThread()?.Process.FileSystem ?? PrimaryProcess?.FileSystem ?? _imageFileSystem);
        Thunks = new IatThunkAllocator(Trace);
        Thunks.EnterHostContext = () => GetCurrentThread()?.SwitchTebState(false) ?? false;
        Thunks.LeaveHostContext = () => { GetCurrentThread()?.SwitchTebState(true); };
        Objects = new ObjectManager(Trace);
        WindowStations = new WindowStationManager(this);
        CreateSession(0, "Services");
        if (Options.DefaultSessionId != 0) CreateSession(Options.DefaultSessionId, "Console");
        SetActiveConsoleSession(Options.DefaultSessionId);
        Syscalls = new SyscallDispatcher(this);
        Com = new ComRuntime(this);
        foreach (var server in Options.ComServerPaths) Com.RegisterServer(server);
        try
        {
            if (apiAssemblies is not null)
                foreach (var assembly in apiAssemblies) RegisterApis(assembly);
            if (Installation is not null) RegisterExceptionBridges();
        }
        catch
        {
            Dispose();
            throw;
        }
        _diagnosticRuntime = this;
        delegate* unmanaged<SyscallInterceptor.EXCEPTION_POINTERS*, int> handler = &TraceGuestFault;
        _diagnosticHandler = NativeMethods.AddVectoredExceptionHandler(1, (nint)handler);

        Trace.Emit(TraceKind.Info,
            $"ImaginedNT runtime started: managed APIs={Apis.Count} native declarations={NativeDeclarations.Count} " +
            $"policy={Options.ImportPolicy} nativeFallback={Options.AllowUnimplementedApiForwarding} termination={Options.TerminationMode} " +
            $"hostPid={Environment.ProcessId} systemPid={ProcessInformation.SystemProcessId}");
    }

    /// <summary>Register an API assembly before loading or running guest code.</summary>
    public void RegisterApis(Assembly assembly)
    {
        ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
        ArgumentNullException.ThrowIfNull(assembly);
        if (_apiAssemblies.Contains(assembly)) return;
        var managedCount = VirtualApiScanner.Register(assembly, Apis);
        var nativeCount = NativeApiScanner.Register(assembly, NativeDeclarations);
        var comCount = ComScanner.Register(assembly, Com, Trace);
        _apiAssemblies.Add(assembly);
        Trace.Emit(TraceKind.Info,
            $"registered {managedCount} managed API entry points, {nativeCount} native API declarations and " +
            $"{comCount} COM class(es) from {assembly.GetName().Name}");
    }

    private void RegisterExceptionBridges()
    {
        // SEH 必须直接在原生栈上执行；经过托管回调会破坏异常分派与展开。
        var ntdll = NativeMethods.GetModuleHandleW("ntdll.dll");
        foreach (var name in new[] { "RtlRaiseException", "RtlUnwindEx", "RtlUnwind", "__C_specific_handler" })
        {
            var address = NativeMethods.GetProcAddress(ntdll, name);
            if (address == IntPtr.Zero) throw new EntryPointNotFoundException($"ntdll!{name}");
            byte[] code = [0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xE0];
            BitConverter.TryWriteBytes(code.AsSpan(2, 8), (ulong)address);
            Apis.Register("ntdll", name, _ => Nt.NtStatus.NotSupported, ApiCategory.System, false,
                name == "__C_specific_handler" ? ["ucrtbase!__C_specific_handler"] : [], code);
            Trace.Info($"native SEH bridge: ntdll!{name} -> 0x{(ulong)address:X16}");
        }
    }

    public void RegisterLibrary(string path)
    {
        ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
        var fullPath = _imageFileSystem.MapImagePath(path);
        var image = PeImage.Load(fullPath);
        if (!image.IsDll || !image.Is64Bit || image.Machine != PeMachine.Amd64)
            throw new BadImageFormatException($"{path}: expected a Windows x64 DLL");

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
            var key = ApiRegistry.NormalizeModule(image.FileName);
            if (_importedLibraries.TryGetValue(key, out var existing))
            {
                if (string.Equals(existing, fullPath, StringComparison.OrdinalIgnoreCase)) return;
                throw new InvalidOperationException($"DLL '{image.FileName}' already imported from '{existing}'");
            }
            _importedLibraries.Add(key, fullPath);
        }
        Trace.Emit(TraceKind.Image, $"registered guest DLL '{fullPath}'");
    }

    public string? FindImportedLibrary(string name)
    {
        lock (_gate)
            return _importedLibraries.GetValueOrDefault(ApiRegistry.NormalizeModule(name));
    }

    /// <summary>解析 DLL 重定向链；模块名不区分大小写，可省略 .dll。</summary>
    public string ResolveLibraryName(string name, string? importingPath = null, ImaginedProcess? process = null)
    {
        HashSet<string>? visited = null;
        while (true)
        {
            var key = ApiRegistry.NormalizeModule(name);
            var target = _dllRedirects.GetValueOrDefault(key) ??
                (process ?? GetCurrentThread()?.Process)?.ResolveSideBySideLibrary(name, importingPath) ??
                Installation?.Resolve(name, importingPath) ?? name;
            if (string.Equals(target, name, StringComparison.OrdinalIgnoreCase)) return name;
            if (!(visited ??= new(StringComparer.OrdinalIgnoreCase)).Add(key))
                throw new ArgumentException($"DLL redirect cycle at '{name}'");
            name = target;
            if (ApiRegistry.NormalizeModule(target) == key) return name;
        }
    }

    internal bool IsDllRedirectPath(string name) => _dllRedirectPaths.Contains(name);

    public RuntimeOptions Options { get; }
    public Memory.RuntimeMemory Memory { get; }
    public TraceLog Trace { get; }
    public ResourceModuleCache ResourceModules { get; }
    public EtwEventRecorder Etw { get; }
    public SecurityAccounts Security { get; }
    public ApiRegistry Apis { get; }
    public NativeApiRegistry NativeDeclarations { get; }
    public INativeForwarder NativeApis { get; }
    public IatThunkAllocator Thunks { get; }
    public SyscallDispatcher Syscalls { get; }

    private readonly TaskCompletionSource _lsmSessionNegotiated =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>
    /// Completes once winlogon's LSMApi session-negotiation call has been answered by the
    /// runtime (or the virtual LSM).  The logon UI is only started after this point.
    /// </summary>
    public Task LsmSessionNegotiated => _lsmSessionNegotiated.Task;

    public void NoteLsmSessionNegotiated() => _lsmSessionNegotiated.TrySetResult();

    private readonly System.Collections.Concurrent.ConcurrentDictionary<uint, long> _sessionCsrStarted = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<uint, TaskCompletionSource> _sessionCsrStartSignals = new();

    /// <summary>Records that LSM asked the session manager to start the CSRSS of a session.</summary>
    public void NoteSessionCsrStarted(uint sessionId)
    {
        _sessionCsrStarted[sessionId] = Environment.TickCount64;
        // Wake the session's CSRSS immediately: LSM retires a session whose winstation pipe is not
        // connected within a few hundred milliseconds, so losing the poll interval matters.
        _sessionCsrStartSignals.GetOrAdd(sessionId, _ => new(TaskCreationOptions.RunContinuationsAsynchronously))
            .TrySetResult();
        Trace.Info($"session CSR start requested: session={sessionId}");
    }

    /// <summary>
    /// True once LSM has asked the session manager to start the session's CSRSS.  LSM stops a
    /// session that does not report its CSR pipe quickly, so the CSRSS side connects immediately
    /// after the start request instead of waiting for an extra settle delay.
    /// </summary>
    public bool IsSessionCsrReady(uint sessionId) => _sessionCsrStarted.ContainsKey(sessionId);

    /// <summary>
    /// Completes as soon as LSM requests the session's CSRSS start (immediately when it already
    /// did).  Lets CSRSS react to <c>SmpStartCsr</c> instead of polling for it.
    /// </summary>
    public Task WaitForSessionCsrStartAsync(uint sessionId) =>
        IsSessionCsrReady(sessionId)
            ? Task.CompletedTask
            : _sessionCsrStartSignals.GetOrAdd(sessionId, _ => new(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    /// <summary>Managed COM subsystem (apartments, class factories, guest vtables, partial forwarding).</summary>
    public ComRuntime Com { get; }

    /// <summary>运行时对象空间，包含全局对象以及各会话的子目录；句柄表仍归进程所有。</summary>
    public ObjectManager Objects { get; }
    public WindowStationManager WindowStations { get; }

    public IReadOnlyList<SessionInformation> Sessions
    {
        get { lock (_gate) return _sessions.Values.OrderBy(s => s.Id).ToArray(); }
    }

    public uint? ActiveConsoleSessionId
    {
        get { lock (_gate) return _activeConsoleSessionId; }
    }

    public SessionInformation? GetSession(uint id)
    {
        lock (_gate) return _sessions.GetValueOrDefault(id);
    }

    public SessionInformation CreateSession(uint? sessionId = null, string? name = null)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
            var id = sessionId ?? 1;
            if (sessionId is null)
                while (_sessions.ContainsKey(id) && id < uint.MaxValue) id++;
            if (id == uint.MaxValue) throw new ArgumentOutOfRangeException(nameof(sessionId));
            if (_sessions.ContainsKey(id)) throw new InvalidOperationException($"session {id} already exists");
            var session = new SessionInformation
            {
                Id = id, Name = name ?? $"Session-{id}", State = SessionState.Connected
            };
            Objects.EnsureDirectory(session.ObjectDirectory);
            if (id == 0)
                Objects.CreateSymbolicLink($@"{session.ObjectDirectory}\BaseNamedObjects", session.BaseNamedObjectsPath);
            else
                Objects.EnsureDirectory(session.BaseNamedObjectsPath);
            Objects.CreateSymbolicLink($@"{session.BaseNamedObjectsPath}\Global", @"\BaseNamedObjects");
            Objects.CreateSymbolicLink($@"{session.BaseNamedObjectsPath}\Local", session.BaseNamedObjectsPath);
            Objects.EnsureDirectory(session.AppContainerNamedObjectsPath);
            Objects.EnsureDirectory(session.AppContainerNamedPipesPath);
            _sessions.Add(id, session);
            WindowStations.InitializeSession(id);
            Trace.Emit(TraceKind.Process, $"created session {id} '{session.Name}'");
            return session;
        }
    }

    public void SetActiveConsoleSession(uint? sessionId)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
            if (sessionId is uint id && !_sessions.ContainsKey(id))
                throw new InvalidOperationException($"session {id} does not exist");
            if (_activeConsoleSessionId == sessionId) return;
            if (_activeConsoleSessionId is uint previous)
                _sessions[previous] = _sessions[previous] with { State = SessionState.Disconnected };
            _activeConsoleSessionId = sessionId;
            if (sessionId is uint active)
                _sessions[active] = _sessions[active] with { State = SessionState.Active };
            Trace.Emit(TraceKind.Process, $"active console session: {sessionId?.ToString() ?? "none"}");
        }
    }

    /// <summary>删除已无进程的会话；Session 0 保留到运行时销毁。</summary>
    public bool DeleteSession(uint id)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
            if (id == 0 || !_sessions.TryGetValue(id, out var session) || _processes.Any(p => p.SessionId == id))
                return false;
            if (_activeConsoleSessionId == id) SetActiveConsoleSession(null);
            WindowStations.DeleteSession(id);
            Csr.RemoveSession(id);
            Objects.DeleteTree(session.ObjectDirectory);
            Objects.DeleteTree(@"\Device\NamedPipe" + session.ObjectDirectory);
            _sessions.Remove(id);
            Trace.Emit(TraceKind.Process, $"deleted session {id}");
            return true;
        }
    }

    /// <summary>The first (root) imagined process, kept for compatibility with single-process callers.</summary>
    public ImaginedProcess? Process
    {
        get { lock (_gate) return _processes.FirstOrDefault(); }
    }

    public ImaginedProcess? PrimaryProcess => Process;

    public IReadOnlyList<ImaginedProcess> Processes
    {
        get { lock (_gate) return _processes.ToArray(); }
    }

    public ImaginedProcess? GetProcessById(int id)
    {
        lock (_gate) return _processes.FirstOrDefault(p => p.Id == id);
    }

    public IReadOnlyList<ProcessInformation> GetProcessInformation()
    {
        lock (_gate)
            return new[] { new ProcessInformation(this, _startTime) }
                .Concat(_processes.Where(p => !p.IsTerminating).Select(p => new ProcessInformation(p))).ToArray();
    }

    public ProcessInformation? GetProcessInformation(int id)
    {
        lock (_gate)
        {
            if (id == ProcessInformation.SystemProcessId) return new ProcessInformation(this, _startTime);
            var process = _processes.FirstOrDefault(p => p.Id == id);
            return process is null ? null : new ProcessInformation(process);
        }
    }

    public ImaginedProcess CreateProcess(string imagePath, string? commandLine = null, string? currentDirectory = null)
    {
        return CreateProcess(new ProcessCreateOptions
        {
            ImagePath = imagePath,
            CommandLine = commandLine,
            CurrentDirectory = currentDirectory
        });
    }

    /// <summary>
    /// Create and register an imagined process.  The image is not loaded yet: callers normally
    /// use <see cref="ImaginedProcess.LoadImage"/> followed by <see cref="ImaginedProcess.Run"/>,
    /// or <see cref="ImaginedProcess.EnsureMainThread"/> for a child process.
    /// </summary>
    public ImaginedProcess CreateProcess(ProcessCreateOptions options) => CreateProcess(options, null);

    /// <summary>创建无需 PE 文件的托管进程；通过 EnsureMainThread/Run 启动，入口返回值作为退出码。</summary>
    public ImaginedProcess CreateImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, Task<int>> entryPoint)
    {
        ArgumentNullException.ThrowIfNull(entryPoint);
        return CreateProcess(options, null, entryPoint);
    }

    public ImaginedProcess CreateImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, int> entryPoint)
    {
        ArgumentNullException.ThrowIfNull(entryPoint);
        return CreateImaginedProcess(options, (context, token) => Task.FromResult(entryPoint(context, token)));
    }

    /// <summary>创建运行时的托管根进程；必须在创建其他进程前调用。</summary>
    public ImaginedProcess CreateRootImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, Task<int>> entryPoint)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(entryPoint);
        if (options.ParentId is not null || options.IsRoot == false)
            throw new ArgumentException("a root process cannot have a parent or IsRoot=false", nameof(options));
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
            if (_processes.Count != 0)
                throw new InvalidOperationException("the root process must be created before other processes");
            return CreateImaginedProcess(options, entryPoint);
        }
    }

    public ImaginedProcess CreateRootImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, int> entryPoint)
    {
        ArgumentNullException.ThrowIfNull(entryPoint);
        return CreateRootImaginedProcess(options, (context, token) => Task.FromResult(entryPoint(context, token)));
    }

    /// <summary>创建并启动运行时的托管根进程；入口完成后退出。</summary>
    public ImaginedProcess StartRootImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, Task<int>> entryPoint) =>
        StartImaginedProcess(CreateRootImaginedProcess(options, entryPoint));

    public ImaginedProcess StartRootImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, int> entryPoint)
    {
        ArgumentNullException.ThrowIfNull(entryPoint);
        return StartRootImaginedProcess(options, (context, token) => Task.FromResult(entryPoint(context, token)));
    }

    /// <summary>创建并启动托管进程；Terminate 只请求取消，入口完成后才退出。</summary>
    public ImaginedProcess StartImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, Task<int>> entryPoint) =>
        StartImaginedProcess(CreateImaginedProcess(options, entryPoint));

    private static ImaginedProcess StartImaginedProcess(ImaginedProcess process)
    {
        if (process.EnsureMainThread(suspended: false).HasStarted) return process;
        process.Dispose();
        throw new InvalidOperationException("imagined process entry point could not be started");
    }

    public ImaginedProcess StartImaginedProcess(ProcessCreateOptions options,
        Func<ImaginedProcessContext, CancellationToken, int> entryPoint)
    {
        ArgumentNullException.ThrowIfNull(entryPoint);
        return StartImaginedProcess(options, (context, token) => Task.FromResult(entryPoint(context, token)));
    }

    /// <summary>创建来宾进程；非空 processId 指定固定 PID，否则随机分配。</summary>
    internal ImaginedProcess CreateProcess(ProcessCreateOptions options, int? processId,
        Func<ImaginedProcessContext, CancellationToken, Task<int>>? entryPoint = null)
    {
        ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
        ArgumentNullException.ThrowIfNull(options);
        if (processId is <= 0 or ProcessInformation.SystemProcessId)
            throw new ArgumentOutOfRangeException(nameof(processId));
        var fullPath = Path.GetFullPath(options.ImagePath);
        if (entryPoint is null && !HostFileSystem.FileExists(fullPath))
            throw new FileNotFoundException($"image not found: {fullPath}", fullPath);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
            ImaginedProcess? parent = null;
            if (options.ParentId is int parentId)
            {
                parent = _processes.FirstOrDefault(p => p.Id == parentId)
                         ?? throw new InvalidOperationException($"parent process {parentId} does not exist in this runtime");
            }

            var sessionId = options.SessionId ?? parent?.SessionId ?? Options.DefaultSessionId;
            var session = _sessions.GetValueOrDefault(sessionId)
                ?? throw new InvalidOperationException($"session {sessionId} does not exist in this runtime");
            var token = (options.Token ?? parent?.Token)?.Clone() ?? Security.SystemToken;
            token.SessionId = sessionId;
            var desktop = WindowStations.ResolveStartupDesktop(sessionId, parent, options.Desktop);
            if ((desktop.Security is { } ds && !ds.Allows(token, 0x00020003)) ||
                (desktop.WindowStation.Security is { } ws && !ws.Allows(token, 0x00020003)))
                throw new UnauthorizedAccessException("process token cannot access the startup desktop");

            var pid = processId ?? 0;
            if (processId.HasValue)
            {
                if (_processes.Any(p => p.Id == pid))
                    throw new InvalidOperationException($"process {pid} already exists in this runtime");
            }
            else
            {
                var usedPids = _processes.Select(p => p.Id).Append(ProcessInformation.SystemProcessId).Order().ToArray();
                var occupied = usedPids.Count(id => id <= _maximumVirtualPid);
                while (occupied == _maximumVirtualPid)
                {
                    if (_maximumVirtualPid == int.MaxValue)
                        throw new InvalidOperationException("virtual process IDs exhausted");
                    _maximumVirtualPid = (int)Math.Min((long)_maximumVirtualPid * 2 + 1, int.MaxValue);
                    occupied = usedPids.Count(id => id <= _maximumVirtualPid);
                    Trace.Emit(TraceKind.Process, $"expanded virtual PID limit to {_maximumVirtualPid}");
                }

                // 随机选择空闲 PID 的序号，再跳过已占用的 ID，避免范围接近用满时反复碰撞。
                pid = RandomNumberGenerator.GetInt32(_maximumVirtualPid - occupied) + 1;
                foreach (var id in usedPids)
                {
                    if (id > pid) break;
                    pid++;
                }
            }
            var sandboxRoot = options.SandboxRoot ?? parent?.FileSystem.Root ?? Options.EffectiveSandboxRoot(pid);
            // Win32 guests expect a drive-qualified current directory (cmd.exe builds paths from
            // it); the sandbox maps C:\ to its root.
            var currentDirectory = options.CurrentDirectory ?? parent?.CurrentDirectory ?? "C:\\";
            var environment = options.Environment ?? (parent is not null && parent.Token.User.Sid == token.User.Sid
                ? parent.GetEnvironmentVariables() : VirtualEnvironment.Create(this, sandboxRoot, token.User.Sid));
            var isRoot = options.IsRoot ?? _processes.Count == 0;
            var commandLine = options.CommandLine ?? $"\"{fullPath}\"";
            var process = new ImaginedProcess(this, pid, fullPath, commandLine, currentDirectory,
                options.ParentId, sandboxRoot, environment, isRoot, session, desktop,
                token, entryPoint, options.StandardInput, options.StandardOutput, options.StandardError);
            _processes.Add(process);
            Trace.Emit(TraceKind.Process,
                $"runtime now owns {_processes.Count} imagined process(es); pid={pid} parent={(options.ParentId?.ToString() ?? "host")}", pid);
            return process;
        }
    }

    internal void RemoveProcess(ImaginedProcess process)
    {
        lock (_gate) _processes.Remove(process);
    }

    /// <summary>Raised once when a virtual process signals its exit, before its resources are disposed.</summary>
    public event Action<ImaginedProcess>? ProcessExited;
    public event Action<ImaginedThread>? ThreadExited;
    public event Action<ImaginedProcess, ImageImportException>? ImageLoadFailed;

    internal void ReportImageLoadFailure(ImaginedProcess process, ImageImportException error)
    {
        if (ImageLoadFailed is not { } handlers) return;
        foreach (Action<ImaginedProcess, ImageImportException> handler in handlers.GetInvocationList())
            try { handler(process, error); }
            catch (Exception ex) { Trace.Warn($"image load error notification failed: {ex}", process.Id); }
    }

    internal void OnThreadExited(ImaginedThread thread)
    {
        if (ThreadExited is not { } exited) return;
        foreach (Action<ImaginedThread> handler in exited.GetInvocationList())
            try { handler(thread); }
            catch (Exception ex) { Trace.Warn($"thread {thread.Id} exit cleanup failed: {ex}", thread.Process.Id, thread.Id); }
    }

    internal void OnProcessExited(ImaginedProcess process)
    {
        if (ProcessExited is not { } exited) return;
        foreach (Action<ImaginedProcess> handler in exited.GetInvocationList())
            try { handler(process); }
            catch (Exception ex) { Trace.Warn($"process {process.Id} exit cleanup failed: {ex}", process.Id); }
    }

    // --- host thread / guest process routing ---------------------------------------

    internal int NextThreadId() => Interlocked.Increment(ref _nextVirtualThreadId);

    public void RegisterThread(ImaginedThread thread)
    {
        if (thread.NativeId != 0) _threadsByNativeId[thread.NativeId] = thread;
    }

    public void UnregisterThread(ImaginedThread thread)
    {
        if (thread.NativeId == 0) return;
        if (_threadsByNativeId.TryGetValue(thread.NativeId, out var current) && ReferenceEquals(current, thread))
            _threadsByNativeId.TryRemove(thread.NativeId, out _);
    }

    public ImaginedThread? FindThreadByNativeId(uint nativeId) =>
        _threadsByNativeId.TryGetValue(nativeId, out var thread) ? thread : null;

    /// <summary>Resolve the guest thread executing on the current host thread.</summary>
    public ImaginedThread? GetCurrentThread()
    {
        var thread = FindThreadByNativeId(Native.NativeMethods.GetCurrentThreadId());
        if (thread is { IsManagedHosted: true, IsImaginedEntry: false, IsFinished: false }) return thread;
        return _imaginedThread.Value is { IsFinished: false } current ? current : thread;
    }

    internal void SetImaginedThread(ImaginedThread? thread) => _imaginedThread.Value = thread;

    private ImaginedThread? ResolveThread()
    {
        if (GetCurrentThread() is { } thread) return thread;
        var nativeId = Native.NativeMethods.GetCurrentThreadId();
        if (_disposed) return null;

        // A callback from a native forwarded API can arrive on a thread the runtime did not
        // create.  Attribute it to the root process, matching the old single-process behavior.
        var primary = PrimaryProcess;
        return primary?.GetOrRegisterHostThread(nativeId);
    }

    /// <summary>Resolve one import according to the configured policy.</summary>
    public ImportResolution ResolveImport(PeImport import) =>
        ResolveImport(import, GetCurrentThread()?.Process ?? PrimaryProcess);

    internal ImportResolution ResolveImport(PeImport import, ImaginedProcess? process, string? importingPath = null)
    {
        if (_disposed || IsBugChecked || process?.DisposalRequested == true || process?.IsTerminating == true)
            throw new OperationCanceledException("runtime or process is stopping during import resolution");
        try
        {
            if (TryResolveImport(import, process: process, importingPath: importingPath) is { } resolved) return resolved;
        }
        catch (FileNotFoundException ex)
        {
            throw new ImageImportException(Path.GetFileName(ex.FileName ?? import.ModuleName),
                import.DisplayName, true, ex.Message);
        }

        var message = $"unresolved import {import.ModuleName}!{import.DisplayName} " +
                      $"(policy={Options.ImportPolicy}, nativeForwarding={Options.AllowNativeForwarding}, " +
                      $"nativeFallback={Options.AllowUnimplementedApiForwarding})";
        if (Options.FailOnUnresolvedImport)
        {
            if (process is not null && Options.AllowNativeForwarding && Options.ImportPolicy != ImportPolicy.ManagedOnly &&
                IsNativeForwardingAllowed(import.ModuleName, import.Name, import.Ordinal))
            {
                var moduleName = ResolveLibraryName(import.ModuleName, importingPath, process);
                var missing = process.FindModuleByName(moduleName) is null &&
                    process.FindLibraryPath(moduleName, importingPath, includeSystem: true) is null &&
                    (Installation is not null || NativeApis.GetModuleHandle(moduleName) == IntPtr.Zero);
                throw new ImageImportException(moduleName, import.DisplayName, missing, message);
            }
            throw new BadImageFormatException(message);
        }
        Trace.Warn(message);
        var failThunk = Thunks.Register(frame =>
        {
            Trace.Warn($"guest called unresolved import {import.ModuleName}!{import.DisplayName} caller=0x{frame->ReturnAddress:X16}");
            return Nt.NtStatus.EntrypointNotFound;
        }, $"unresolved:{import.ModuleName}!{import.DisplayName}");
        return ImportResolution.Failed(failThunk, message);
    }

    public ulong ResolveNativeExport(ulong module, string? name, ushort? ordinal)
    {
        if (module == 0) return 0;
        var moduleName = NativeApis.GetModuleName((IntPtr)(long)module) ?? $"module@0x{module:X}";
        return TryResolveImport(new PeImport
        {
            ModuleName = moduleName,
            Name = name,
            Ordinal = ordinal,
            IatRva = 0,
            Index = 0
        }, module, GetCurrentThread()?.Process ?? PrimaryProcess)?.Address ?? 0;
    }

    /// <summary>
    /// Return the dispatcher address of a registered managed API, creating its thunk on first use.
    /// Useful for embedding hosts and tests that need to call a managed API directly.
    /// </summary>
    public ulong GetManagedApiAddress(string module, string name)
    {
        ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
        if (!Apis.TryGet(module, name, out var registration) || registration is null)
            throw new InvalidOperationException($"managed API is not registered: {module}!{name}");
        return ManagedImport(registration).Address;
    }

    public ulong ResolveExport(ImaginedProcess process, ulong module, string? name, ushort? ordinal = null)
    {
        var mapped = process.FindModule(module);
        if (mapped is null) return ResolveNativeExport(module, name, ordinal);
        return ResolveMappedExport(process, mapped, new PeImport
        {
            ModuleName = mapped.Image.FileName,
            Name = name,
            Ordinal = ordinal,
            IatRva = 0,
            Index = 0
        }, 0)?.Address ?? 0;
    }

    /// <summary>
    /// A delay import of a partially imagined module must bind directly to the managed thunk.
    /// Leaving it to the guest's delay-load helper or the host loader would hand out the native
    /// export entry (or a host module copy) and silently bypass the Partially Imagined override.
    /// </summary>
    internal PeExportRedirector RedirectExports(PeMappedImage mapped, ImaginedProcess process)
    {
        var redirects = new PeExportRedirector(Trace);
        var securityServer = IsSecurityServer(process);
        try
        {
            foreach (var group in mapped.Image.Exports.GroupBy(e => e.Rva))
            {
                if (_disposed || IsBugChecked) throw new OperationCanceledException("runtime is stopping during export redirection");
                var export = group.First();
                var registration = FindExportOverride(process, mapped, export);
                if (registration is null || export.Forwarder is not null) continue;
                if (securityServer && IsLsaClientRegistration(registration)) continue;
                if (!mapped.Image.Sections.Any(s => s.IsExecutable && s.ContainsRva(export.Rva)))
                    throw new BadImageFormatException($"{registration.DisplayName}: runtime override requires a function export");
                redirects.Add(mapped.BaseAddress + export.Rva, ManagedImport(registration).Address);
                Trace.Emit(TraceKind.Import, $"managed export for {Path.GetFileName(process.ImagePath)}: {registration.DisplayName} at 0x{mapped.BaseAddress + export.Rva:X16}");
            }
            return redirects;
        }
        catch
        {
            redirects.Dispose();
            throw;
        }
    }

    /// <summary>
    /// True for guest processes that implement the LSA policy server.  Their own calls to the
    /// Lsa* client helpers must keep using the real sechost implementation: redirecting them to
    /// the runtime's account-backed policy breaks LSASS initialization (and with it SAM/CRYPT32).
    /// </summary>
    internal static bool IsSecurityServer(ImaginedProcess? process) =>
        process is not null && Path.GetFileName(process.ImagePath).Equals("lsass.exe", StringComparison.OrdinalIgnoreCase);

    internal static bool IsLsaClientRegistration(ApiRegistration registration)
    {
        if (!registration.Name.StartsWith("Lsa", StringComparison.Ordinal)) return false;
        var module = ApiRegistry.NormalizeModule(registration.Module);
        return module == "sechost" || module == "lsasrv" || module.StartsWith("api-ms-win-security-lsa", StringComparison.Ordinal) ||
            module.StartsWith("ext-ms-win-security-lsa", StringComparison.Ordinal);
    }

    internal static bool IsLsaModule(string module)
    {
        var normalized = ApiRegistry.NormalizeModule(module);
        return normalized is "sechost" or "lsasrv" || normalized.StartsWith("api-ms-win-security-lsa", StringComparison.Ordinal) ||
            normalized.StartsWith("ext-ms-win-security-lsa", StringComparison.Ordinal);
    }

    private static bool CanRedirectApi(ImaginedProcess? process, ApiRegistration registration)
    {
        if ((((registration.Module is "kernel32" or "kernelbase") && registration.Name == "QueueUserWorkItem") ||
                (registration.Module == "ntdll" && registration.Name == "RtlQueueWorkItem")) &&
            process is not null && process.Runtime.Installation is not null &&
            Path.GetFileName(process.ImagePath).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) &&
            process.CommandLine.EndsWith(" -s gpsvc", StringComparison.OrdinalIgnoreCase))
            return true;
        if (registration.Module == "pdh" ||
            (registration.Module == "kernelbase" && registration.Name is
                ("PcwCreateQuery" or "PcwAddQueryItem" or "PcwCollectData")) ||
            ((registration.Module is "kernel32" or "kernelbase") && registration.Name == "QueueUserWorkItem") ||
            (registration.Module == "ntdll" && registration.Name == "RtlQueueWorkItem"))
            return process is not null && process.Runtime.Installation is not null &&
                string.Equals(Path.GetFileName(process.ImagePath), "Taskmgr.exe", StringComparison.OrdinalIgnoreCase);
        if (registration.Module is not ("sspicli" or "secur32") ||
            registration.Name is not ("LsaConnectUntrusted" or "LsaRegisterLogonProcess" or "LsaDeregisterLogonProcess" or
                "LsaLookupAuthenticationPackage" or "LsaCallAuthenticationPackage" or "LsaLogonUser" or
                "LsaFreeReturnBuffer" or "LsaGetLogonSessionData"))
            return true;
        return process is { SessionId: > 0 } && process.Runtime.Installation is not null &&
            (Path.GetFileName(process.ImagePath).Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase) ||
             Path.GetFileName(process.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// A delay import of a partially imagined module must bind directly to the managed thunk.
    /// Leaving it to the guest's delay-load helper or the host loader would hand out the native
    /// export entry (or a host module copy) and silently bypass the Partially Imagined override.
    /// </summary>
    internal ImportResolution? TryResolvePartialDelayImport(PeImport import, string? importingPath, ImaginedProcess process)
    {
        if (IsSecurityServer(process) && IsLsaModule(import.ModuleName)) return null;
        var resolved = ResolveLibraryName(import.ModuleName, importingPath, process);
        if (!Apis.TryGet(resolved, import.DisplayName, out var managed) || managed is null)
        {
            var nativeImport = new PeImport
            {
                ModuleName = resolved,
                Name = import.Name,
                Ordinal = import.Ordinal,
                IatRva = import.IatRva,
                Index = import.Index
            };
            if (TryResolveDeclaredHostImport(nativeImport) is { } declaredHost) return declaredHost;
        }
        if (!Apis.IsPartiallyImagined(resolved)) return null;
        if (!Apis.TryGetExact(resolved, import.DisplayName, out var registration) || registration is null)
            Apis.TryGet(resolved, import.DisplayName, out registration);
        return registration is { IsPartiallyImagined: true } && CanRedirectApi(process, registration) ? ManagedImport(registration) : null;
    }

    private ImportResolution ManagedImport(ApiRegistration registration)
    {
        lock (_gate)
        {
            if (!_managedThunks.TryGetValue(registration.DisplayName, out var thunk))
            {
                thunk = registration.EntryStub is { } code
                    ? Thunks.RegisterEntryStub(code)
                    : Thunks.Register(frame => DispatchManaged(registration, frame), registration.DisplayName);
                _managedThunks.Add(registration.DisplayName, thunk);
            }
            return ImportResolution.Managed(thunk, $"managed {registration.DisplayName} ({registration.Category})");
        }
    }

    private ApiRegistration? FindExportOverride(ImaginedProcess process, PeMappedImage mapped, PeExport export)
    {
        ApiRegistration? result = null;
        foreach (var e in mapped.Image.Exports.Where(e => e.Rva == export.Rva))
        {
            foreach (var name in e.Name is null ? new[] { $"#{e.Ordinal}" } : new[] { e.Name, $"#{e.Ordinal}" })
            {
                if (!Apis.TryGet(mapped.Image.FileName, name, out var r) || r is null || !CanRedirectApi(process, r)) continue;
                if (result is not null && result.Handler != r.Handler)
                    throw new InvalidOperationException($"conflicting runtime implementations for {mapped.Image.FileName}+0x{export.Rva:X}: {result.Name}, {r.Name}");
                result ??= r;
            }
        }
        return result;
    }

    private ImportResolution? ResolveMappedExport(ImaginedProcess process, PeMappedImage mapped, PeImport import, int depth,
        bool ignoreManagedOverrides = false)
    {
        var export = mapped.Image.Exports.FirstOrDefault(e => import.Name is null
            ? e.Ordinal == import.Ordinal : e.Name == import.Name);
        var registration = ignoreManagedOverrides || export is null ? null : FindExportOverride(process, mapped, export);
        if (registration is not null) return ManagedImport(registration);
        if (!ignoreManagedOverrides && Apis.TryGet(mapped.Image.FileName, import.DisplayName, out registration) &&
            registration is not null && CanRedirectApi(process, registration))
            return ManagedImport(registration);
        if (!ignoreManagedOverrides && TryResolveDeclaredHostImport(import) is { } declaredHost) return declaredHost;
        if (export is null) return null;
        if (export.Forwarder is { } forwarder)
        {
            var dot = forwarder.LastIndexOf('.');
            if (dot <= 0 || dot == forwarder.Length - 1)
                throw new BadImageFormatException($"invalid export forwarder: {mapped.Image.FileName}!{import.DisplayName} -> {forwarder}");
            var name = forwarder[(dot + 1)..];
            ushort? ordinal = null;
            if (name.StartsWith('#'))
            {
                if (!ushort.TryParse(name.AsSpan(1), out var n))
                    throw new BadImageFormatException($"invalid export forwarder ordinal: {forwarder}");
                ordinal = n;
            }
            return TryResolveImport(new PeImport
            {
                ModuleName = forwarder[..dot],
                Name = ordinal is null ? name : null,
                Ordinal = ordinal,
                IatRva = 0,
                Index = 0
            }, process: process, importingPath: mapped.Image.Path, depth: depth + 1);
        }
        // A guest-mapped image's export is guest code, not a host native forward.  It remains
        // callable under managed-only/strict policy (needed by LoadLibraryW + GetProcAddress).
        var target = mapped.BaseAddress + export.Rva;
        if (!mapped.Image.Sections.Any(s => s.IsExecutable && s.ContainsRva(export.Rva)))
            return ImportResolution.Native(target, $"guest data {mapped.Image.FileName}!{import.DisplayName}");
        return ImportResolution.Native(WrapNativeImport(import, target), $"guest native {mapped.Image.FileName}!{import.DisplayName}");
    }

    public static bool IsHostSystemModule(string module)
    {
        var name = ApiRegistry.NormalizeModule(module);
        // CRT API sets keep the same per-guest state as ucrtbase.
        if (name.StartsWith("api-ms-win-", StringComparison.Ordinal))
            return !name.StartsWith("api-ms-win-crt-", StringComparison.Ordinal);
        return name.StartsWith("ext-ms-win-", StringComparison.Ordinal) || name is
            "kernel32" or "kernelbase" or "ntdll" or "msvcrt" or "ucrtbase" or
            "user32" or "advapi32" or "gdi32" or "rpcrt4" or "ole32" or "oleaut32" or
            "shell32" or "shlwapi" or "comctl32" or "ws2_32" or "crypt32" or "sechost" or
            "setupapi" or "version" or "winmm" or "imm32" or "uxtheme" or "dwmapi" or
            "activeds" or "netapi32" or "wintrust" or "combase" or "coml2" or "comcat";
    }

    // Keep the CRT mapped per guest for its startup, environment and stdio state.
    internal bool ShouldLoadLibraryNatively(string path) =>
        Installation is null && Path.GetFullPath(path).StartsWith(Environment.SystemDirectory + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase) &&
        ApiRegistry.NormalizeModule(path) is not ("msvcrt" or "ucrtbase") &&
        FindImportedLibrary(path) is null && !IsDllRedirectPath(path);

    private ImportResolution? TryResolveDeclaredHostImport(PeImport import)
    {
        if (!Options.AllowNativeForwarding || Options.ImportPolicy == ImportPolicy.ManagedOnly) return null;
        foreach (var candidate in ApiRegistry.CandidateModules(import.ModuleName))
        {
            if (!NativeDeclarations.TryGet(candidate, import.DisplayName, out var declaration) ||
                declaration is not { PreferHost: true }) continue;
            // Explicit host declarations do not load guest images and bypass guest drive restrictions.
            var target = _hostNativeApis.Resolve(Path.Combine(Environment.SystemDirectory, declaration.Module + ".dll"),
                declaration.Name, null, out var detail);
            if (target != 0) return ImportResolution.Native(WrapNativeImport(import, target, declaredHost: true), detail);
            Trace.Warn($"declared host API could not be resolved: {import.ModuleName}!{import.DisplayName} -> {declaration.DisplayName}: {detail}");
            return null;
        }
        return null;
    }

    private ImportResolution? TryResolveImport(PeImport import, ulong? module = null, ImaginedProcess? process = null,
        string? importingPath = null, int depth = 0)
    {
        if (depth >= 64) throw new BadImageFormatException($"export forwarder cycle at {import.ModuleName}!{import.DisplayName}");
        var redirected = ResolveLibraryName(import.ModuleName, importingPath, process);
        if (!string.Equals(redirected, import.ModuleName, StringComparison.OrdinalIgnoreCase))
        {
            import = new PeImport
            {
                ModuleName = redirected,
                Name = import.Name,
                Ordinal = import.Ordinal,
                IatRva = import.IatRva,
                Index = import.Index,
                IsDelayLoad = import.IsDelayLoad
            };
            module = null;
        }
        var policy = Options.ImportPolicy;
        if (Installation is not null && import.Name is { } rpcName && ApiRegistry.NormalizeModule(import.ModuleName) == "rpcrt4" &&
            ((rpcName is "RpcBindingCreateW" or "RpcMgmtIsServerListening") && process is { SessionId: > 0 } &&
             string.Equals(Path.GetFileName(importingPath), "winlogon.exe", StringComparison.OrdinalIgnoreCase) ||
             rpcName == "RpcServerUseProtseqExW" &&
             string.Equals(Path.GetFileName(importingPath), "sessenv.dll", StringComparison.OrdinalIgnoreCase)) &&
            Apis.TryGet("imagined.rpc.dll", rpcName, out var rpcBroker) && rpcBroker is not null)
            return ManagedImport(rpcBroker);
        Apis.TryGet(import.ModuleName, import.DisplayName, out var registration);
        // The security server itself must keep the real sechost client helpers.  Its own
        // policy calls are not client traffic for the simulator to answer.
        var blockLsa = IsSecurityServer(process) && IsLsaModule(import.ModuleName);
        if (blockLsa || (registration is not null && !CanRedirectApi(process, registration))) registration = null;
        if (registration is { IsPartiallyImagined: false })
            return ManagedImport(registration);

        if (registration is null && TryResolveDeclaredHostImport(import) is { } declaredHost) return declaredHost;

        // --host-system-dlls: use the host's fully initialized system DLLs for imports that the
        // managed layer does not implement, instead of mapping an uninitialized guest copy of
        // ntdll/kernel32 into the address space (which ReactOS binaries hit quickly).
        if (Options.PreferHostSystemDlls && Options.AllowNativeForwarding && policy != ImportPolicy.ManagedOnly &&
            !blockLsa && IsHostSystemModule(import.ModuleName) &&
            ApiRegistry.NormalizeModule(import.ModuleName) is not ("msvcrt" or "ucrtbase"))
        {
            if (registration is not null) return ManagedImport(registration);
            if (IsNativeForwardingAllowed(import.ModuleName, import.Name, import.Ordinal))
            {
                var hostAddress = NativeApis.Resolve(import.ModuleName, import.Name, import.Ordinal, out var nativeDetail);
                if (hostAddress != 0)
                    return ImportResolution.Native(WrapNativeImport(import, hostAddress), nativeDetail);
            }
        }
        var partial = Apis.IsPartiallyImagined(import.ModuleName);
        var mapped = process?.FindModuleByName(import.ModuleName);
        if (mapped is null && process is not null && Options.AllowNativeForwarding && policy != ImportPolicy.ManagedOnly &&
            (partial || registration is null))
        {
            var path = process.FindLibraryPath(import.ModuleName, importingPath, partial);
            if (path is not null)
            {
                // Windows system DLLs require the host loader's private initialization state.
                if (ShouldLoadLibraryNatively(path))
                {
                    if (registration is not null) return ManagedImport(registration);
                    if (!IsNativeForwardingAllowed(import.ModuleName, import.Name, import.Ordinal)) return null;
                    var address = NativeApis.Resolve(path, import.Name, import.Ordinal, out var detail);
                    return address == 0 ? null : ImportResolution.Native(WrapNativeImport(import, address), detail);
                }
                mapped = process.LoadManagedLibrary(path) ?? throw new BadImageFormatException($"could not load guest DLL '{path}'");
            }
        }
        if (mapped is not null) return ResolveMappedExport(process!, mapped, import, depth, ignoreManagedOverrides: blockLsa);
        if (registration is not null) return ManagedImport(registration);
        if (partial && !NativeDeclarations.IsDeclared(import.ModuleName, import.DisplayName)) return null;

        if (Installation is null && policy != ImportPolicy.ManagedOnly && Options.AllowNativeForwarding &&
            IsNativeForwardingAllowed(import.ModuleName, import.Name, import.Ordinal))
        {
            var native = ResolveNativeImport(import, module, out var detail);
            if (native != 0) return ImportResolution.Native(WrapNativeImport(import, native), detail);
        }
        return null;
    }

    /// <summary>
    /// Whether the configured native forwarding policy permits resolving this export. The default
    /// policy allows undeclared exports only when the unimplemented-API fallback is enabled.
    /// Explicit declarations remain eligible when that fallback is disabled.
    /// </summary>
    public bool IsNativeForwardingAllowed(string moduleName, string? exportName, ushort? ordinal = null)
    {
        if (Options.AllowUnimplementedApiForwarding) return true;
        if (exportName is not null) return NativeDeclarations.IsDeclared(moduleName, exportName);
        // Ordinal-only imports have no stable name to audit. They are accepted only if a
        // declaration explicitly uses the "#ordinal" spelling.
        return ordinal is ushort value && NativeDeclarations.IsDeclared(moduleName, $"#{value}");
    }

    private ulong ResolveNativeImport(PeImport import, ulong? module, out string detail)
    {
        if (module is not ulong handle)
            return NativeApis.Resolve(import.ModuleName, import.Name, import.Ordinal, out detail);
        var address = import.Name is null
            ? NativeApis.GetProcAddress((IntPtr)(long)handle, (IntPtr)(import.Ordinal ?? 0))
            : NativeApis.GetProcAddress((IntPtr)(long)handle, import.Name);
        detail = $"native {import.ModuleName}!{import.DisplayName} @0x{(ulong)(long)address:X16}";
        return (ulong)(long)address;
    }

    private ulong WrapNativeImport(PeImport import, ulong target, bool declaredHost = false)
    {
        var api = $"{ApiRegistry.NormalizeModule(import.ModuleName)}!{import.DisplayName}";
        lock (_gate)
        {
            if (_nativeThunks.TryGetValue((api, target), out var thunk)) return thunk;
            if ((Options.WrapNativeHandles || Options.ExpandManagedHandles) &&
                ApiRegistry.NormalizeModule(import.ModuleName) == "ntdll" && import.Name is null)
            {
                Trace.Warn($"native handle conversion requires a named ntdll export: {api}");
                thunk = Thunks.Register(_ => Nt.NtStatus.NotSupported, $"native-handles:{api}");
                _nativeThunks.Add((api, target), thunk);
                return thunk;
            }
            if ((Options.WrapNativeHandles || Options.ExpandManagedHandles) &&
                (NativeHandleBridge.IsNtApi(import.ModuleName, import.DisplayName) ||
                    NativeApiSignatures.TryGetWin32(import.ModuleName, import.DisplayName, out _)))
            {
                if (NativeHandleBridge.IsNtApi(import.ModuleName, import.DisplayName) &&
                    !NativeApiSignatures.TryGet(import.DisplayName, out _))
                    Trace.Warn($"native handle conversion has no signature for {api}; calls return STATUS_NOT_SUPPORTED");
                thunk = Thunks.Register(frame =>
                {
                    var thread = ResolveThread();
                    return thread is null ? Nt.NtStatus.ProcessIsTerminating :
                        NativeHandleBridge.InvokeFrame(thread.Process, thread, import.ModuleName, import.DisplayName, target, frame);
                }, $"native-handles:{api}");
                _nativeThunks.Add((api, target), thunk);
                return thunk;
            }
            thunk = Thunks.RegisterNativeForwarder(target, frame =>
            {
                var thread = ResolveThread();
                if (thread is { TerminationRequested: true, CanUnwindGuest: true })
                {
                    thread.RequestExit();
                    return ~thread.ExitTrampolineAddress;
                }
                if (!declaredHost && _nativeWarnings.TryAdd((thread?.Process.Id ?? 0, api), 0))
                    Trace.Warn($"API not redirected: {api}; target={thread?.Process.DescribeAddress(target) ?? $"0x{target:X16}"}; " +
                        $"caller={thread?.Process.DescribeAddress(frame->ReturnAddress)}, phase={thread?.InitializationPhase}",
                        thread?.Process.Id ?? 0, thread?.Id ?? 0);
                // RPCRT4 registers named ncalrpc endpoints through this call; the strings tell us
                // which port the component expects to publish (for example LSM's LSMApi).
                if (Trace.VerboseMode && api.Contains("useprotseqep", StringComparison.OrdinalIgnoreCase) && thread is not null)
                {
                    string ReadWide(ulong address)
                    {
                        if (address == 0) return "<null>";
                        try { return thread.Process.Memory.ReadUnicodeString(address); }
                        catch { return $"<bad 0x{address:X}>"; }
                    }
                    Trace.Info($"RPC endpoint registration: protseq='{ReadWide(frame->Rcx)}', maxCalls={frame->Rdx}, " +
                        $"endpoint='{ReadWide(frame->R8)}', security={frame->R9:X}, phase={thread.InitializationPhase}",
                        thread.Process.Id, thread.Id);
                }
                var traceNative = Trace.VerboseMode && (Options.TraceNativeCalls ||
                    (thread?.Process is { } tracedProcess && Options.MatchesTraceCommand(tracedProcess) &&
                     (api.Contains("Wait", StringComparison.OrdinalIgnoreCase) ||
                      api.Contains("Sleep", StringComparison.OrdinalIgnoreCase))));
                if (traceNative)
                {
                    // Logged before the native call: a blocking forward has no completion line.
                    // The guest return address sits at the forwarder frame's original rsp, 0xA8
                    // bytes above the callback frame's StackArgs (forwarder pushes + 0x90 save area).
                    var guestReturn = frame->StackArgs >= 0xA8 ? *(ulong*)(frame->StackArgs + 0xA8) : 0;
                    var extra = string.Empty;
                    if (frame->Rcx != 0 && api.Contains("SRWLock", StringComparison.Ordinal))
                    {
                        try { extra = $" lock=0x{*(ulong*)frame->Rcx:X}"; }
                        catch { extra = " lock=<bad pointer>"; }
                    }
                    Trace.Emit(TraceKind.Api,
                        $"native {api}({frame->Rcx:X},{frame->Rdx:X},{frame->R8:X},{frame->R9:X}){extra} guest=0x{guestReturn:X16} -> @0x{target:X16}",
                        thread?.Process.Id ?? 0, thread?.Id ?? 0);
                }
                return 0;
            }, $"native:{api}");
            _nativeThunks.Add((api, target), thunk);
            return thunk;
        }
    }

    /// <summary>Dispatch a managed API with an argument vector supplied by the syscall trap.</summary>
    internal uint DispatchManagedByName(string module, string name, IReadOnlyList<ulong> args, ulong returnAddress,
        out ulong result, ulong returnAddressSlot = 0)
    {
        result = 0;
        var thread = ResolveThread();
        var process = thread?.Process;
        if (process is null) return Nt.NtStatus.ProcessIsTerminating;
        Apis.TryGet(module, name, out var registration);

        var copied = new ulong[16];
        for (var i = 0; i < copied.Length && i < args.Count; i++) copied[i] = args[i];
        var context = new ApiCallContext(process, thread!, module, name, 0, returnAddress, copied, returnAddressSlot);
        var restoreGuest = thread!.SwitchTebState(false);
        try
        {
            if (thread!.TerminationRequested && !thread.IsImaginedEntry)
                throw new GuestThreadExitException(thread.TerminationExitCode);
            if (registration is null)
            {
                if (Options.AllowNativeForwarding && Options.ImportPolicy != ImportPolicy.ManagedOnly &&
                    NativeDeclarations.TryGet(module, name, out var declaration) && declaration is { PreferHost: true })
                {
                    var target = _hostNativeApis.Resolve(Path.Combine(Environment.SystemDirectory, declaration.Module + ".dll"),
                        declaration.Name, null, out _);
                    result = target == 0 ? Nt.NtStatus.EntrypointNotFound : NativeHandleBridge.Invoke(context, target);
                }
                else
                {
                    if (Installation is not null || !Options.AllowNativeForwarding || Options.ImportPolicy == ImportPolicy.ManagedOnly ||
                        !IsNativeForwardingAllowed(module, name) ||
                        !(Options.WrapNativeHandles || Options.ExpandManagedHandles)) return Nt.NtStatus.NotImplemented;
                    var target = NativeApis.Resolve(module, name, null, out _);
                    result = target == 0 ? Nt.NtStatus.EntrypointNotFound : NativeHandleBridge.Invoke(context, target);
                }
            }
            else result = registration.Handler(context);
            if (thread!.TerminationRequested && !thread.IsImaginedEntry)
                context.PendingThreadExitCode = thread.TerminationExitCode;
            var lastError = ImaginedNT.Core.Native.NativeMethods.GetLastError();
            if (Trace.VerboseMode && lastError == 2 && Options.MatchesTraceCommand(process))
                Trace.Info($"API lastError=2: {registration?.DisplayName ?? module + "!" + name}, result=0x{result:X}", process.Id, thread.Id);
            context.Complete(result);
            ImaginedNT.Core.Native.NativeMethods.SetLastError(lastError);
            if (context.PendingThreadExitCode is int exitCode)
            {
                if (context.TryRedirectThreadExit()) result = unchecked((uint)exitCode);
                else if (!thread!.IsImaginedEntry && Environment.GetEnvironmentVariable("IMAGINEDNT_NO_THREAD_REDIRECT") != "1") ImaginedNT.Core.Native.NativeMethods.ExitThread(unchecked((uint)exitCode));
            }
            // Nt* syscall handlers return an NTSTATUS in rax; that value is the syscall result.
            return (uint)result;
        }
        catch (GuestThreadExitException ex)
        {
            context.PendingThreadExitCode = ex.ExitCode;
            result = unchecked((uint)ex.ExitCode);
            return (uint)result;
        }
        catch (Io.NtFileException ex)
        {
            result = ex.Status;
            Trace.Emit(TraceKind.Syscall, $"{name} failed: {Nt.NtStatus.NameOf(ex.Status)} ({ex.Message})", process.Id, thread!.Id);
            return ex.Status;
        }
        catch (Exception ex)
        {
            Trace.Error($"{name} (syscall dispatch) threw {ex.GetType().Name}: {ex.Message}", process.Id, thread!.Id);
            result = Nt.NtStatus.NotImplemented;
            return Nt.NtStatus.NotImplemented;
        }
        finally
        {
            if (thread!.TerminationRequested && !thread.IsImaginedEntry)
                context.PendingThreadExitCode = thread.TerminationExitCode;
            if (process.FaultExitCode is int code) context.PendingThreadExitCode = code;
            if (context.PendingThreadExitCode is not null) context.TryRedirectThreadExit();
            if (restoreGuest) thread.SwitchTebState(true);
        }
    }

    private ulong DispatchManaged(ApiRegistration registration, NativeCallFrame* frame)
    {
        var thread = ResolveThread();
        var process = thread?.Process;
        if (thread is null || process is null)
        {
            Trace.Error($"managed API {registration.DisplayName} called without a process");
            return Nt.NtStatus.ProcessIsTerminating;
        }

        var args = new ulong[16];
        args[0] = frame->Rcx;
        args[1] = frame->Rdx;
        args[2] = frame->R8;
        args[3] = frame->R9;
        if (frame->StackArgs != 0)
        {
            for (var i = 4; i < args.Length; i++)
            {
                args[i] = *(ulong*)(frame->StackArgs + (ulong)(i - 4) * 8);
            }
        }

        // The universal stub stores the first stack argument at rbp+0x30, i.e. guest rsp+0x28
        // (return address + 32-byte shadow space), so the return-address slot is stackArgs-0x28.
        var returnAddressSlot = frame->StackArgs >= 0x28 ? frame->StackArgs - 0x28 : 0;
        var context = new ApiCallContext(process, thread, registration.Module, registration.Name, frame->ApiId,
            frame->ReturnAddress, args, returnAddressSlot);
        // Guest code cannot be instrumented from outside safely, so diagnostic probes ride on the
        // first API call each thread makes (that is where the thread is known to be in managed code).
        GuestBreakpoints.TryInstall(this, process, thread);
        var previousApi = thread.ActiveApi;
        var previousCaller = thread.ActiveApiCaller;
        thread.ActiveApi = registration;
        thread.ActiveApiCaller = frame->ReturnAddress;
        var incomingError = ImaginedNT.Core.Native.NativeMethods.GetLastError();
        try
        {
            if (registration.Category is ApiCategory.Library or ApiCategory.Process)
            {
                Trace.Emit(TraceKind.Api, $"API enter: {registration.DisplayName}, caller={process.DescribeAddress(frame->ReturnAddress)}, phase={thread.InitializationPhase}",
                    process.Id, thread.Id);
                ImaginedNT.Core.Native.NativeMethods.SetLastError(incomingError);
            }
            if (thread.TerminationRequested && !thread.IsImaginedEntry)
            {
                // TerminateThread is not a supported way to stop a CLR thread.  Unwind the guest
                // through its own stub instead: the next managed call after Terminate returns to
                // the thread exit trampoline and the guest stack is restored normally.
                var requestedExit = thread.TerminationExitCode;
                context.PendingThreadExitCode = requestedExit;
                if (context.TryRedirectThreadExit())
                {
                    Trace.Emit(TraceKind.Thread,
                        $"thread {thread.Id} unwound after termination request (exit={requestedExit})",
                        process.Id, thread.Id);
                    return unchecked((uint)requestedExit);
                }

                Trace.Warn($"thread {thread.Id} cannot redirect its exit; stopping the host thread", process.Id, thread.Id);
                ImaginedNT.Core.Native.NativeMethods.ExitThread(unchecked((uint)requestedExit));
                return unchecked((uint)requestedExit);
            }

            var result = registration.Handler(context);
            if (thread.TerminationRequested && !thread.IsImaginedEntry)
                context.PendingThreadExitCode = thread.TerminationExitCode;
            // Tracing writes files/console and would otherwise clobber the host thread's
            // last-error slot between the handler and the guest's next GetLastError.
            var lastError = ImaginedNT.Core.Native.NativeMethods.GetLastError();
            if (Trace.VerboseMode && lastError == 2 && Options.MatchesTraceCommand(process))
                Trace.Info($"API lastError=2: {registration.DisplayName}, result=0x{result:X}", process.Id, thread.Id);
            if (registration.Category is ApiCategory.Library or ApiCategory.Process)
                Trace.Emit(TraceKind.Api, $"API leave: {registration.DisplayName}, result=0x{result:X}, lastError={lastError}", process.Id, thread.Id);
            var completed = context.Complete(result);
            ImaginedNT.Core.Native.NativeMethods.SetLastError(lastError);
            if (context.PendingThreadExitCode is int exitCode)
            {
                if (context.TryRedirectThreadExit())
                {
                    // The stub will ret into the unmanaged exit trampoline, which uses EAX.
                    return unchecked((uint)exitCode);
                }
                if (!thread.IsImaginedEntry) ImaginedNT.Core.Native.NativeMethods.ExitThread(unchecked((uint)exitCode));
            }
            return completed;
        }
        catch (GuestThreadExitException ex)
        {
            context.PendingThreadExitCode = ex.ExitCode;
            return unchecked((uint)ex.ExitCode);
        }
        catch (Io.NtFileException ex)
        {
            Trace.Emit(TraceKind.Api, $"{registration.DisplayName} failed: {Nt.NtStatus.NameOf(ex.Status)} ({ex.Message})", process.Id, thread!.Id);
            return ex.Status;
        }
        catch (Memory.NtMemoryException ex)
        {
            var stack = Trace.VerboseMode ? ex.StackTrace : null;
            var frames = string.Empty;
            if (!string.IsNullOrEmpty(stack))
            {
                var builder = new System.Text.StringBuilder();
                foreach (var line in stack.Split('\n'))
                {
                    var trimmed = line.Trim();
                    if (trimmed.Length == 0) continue;
                    builder.Append(trimmed).Append(" <- ");
                    if (builder.Length > 320) break;
                }
                frames = " [" + builder.ToString().TrimEnd(' ', '<', '-') + "]";
            }
            Trace.Emit(TraceKind.Api, $"{registration.DisplayName} memory failure: {Nt.NtStatus.NameOf(ex.Status)} ({ex.Message}){frames}", process.Id, thread!.Id);
            return ex.Status;
        }
        catch (Exception ex)
        {
            Trace.Error($"{registration.DisplayName} failed, caller={process.DescribeAddress(context.ReturnAddress)}, phase={thread.InitializationPhase}: {ex}", process.Id, thread.Id);
            return Nt.NtStatus.NotImplemented;
        }
        finally
        {
            if (thread.TerminationRequested && !thread.IsImaginedEntry)
                context.PendingThreadExitCode = thread.TerminationExitCode;
            if (process.FaultExitCode is int code) context.PendingThreadExitCode = code;
            if (context.PendingThreadExitCode is not null) context.TryRedirectThreadExit();
            thread.ActiveApi = previousApi;
            thread.ActiveApiCaller = previousCaller;
        }
    }

    public void WriteDiagnostics(string reason)
    {
        try
        {
            Trace.Error($"diagnostic snapshot: reason={reason}, hostPid={Environment.ProcessId}, source={Options.WindowsInstallationRoot}, trace={Trace.FilePath}");
            foreach (var p in Processes)
            {
                Trace.Error($"process: pid={p.Id}, parent={p.ParentId}, session={p.SessionId}, image={p.ImagePath}, exit={p.ExitCode}, terminating={p.IsTerminating}", p.Id);
                foreach (var t in p.Threads)
                    Trace.Error($"thread: tid={t.Id}, native={t.NativeId}, state={t.State}, phase={t.InitializationPhase}, depth={t.GuestCallDepth}, " +
                        $"guest={p.DescribeAddress(t.GuestCallAddress)}, api={t.ActiveApi?.DisplayName}, caller={p.DescribeAddress(t.ActiveApiCaller)}, exit={t.ExitCode}", p.Id, t.Id);
                foreach (var m in p.LoadedModules)
                    Trace.Error($"module: name={m.Image.FileName}, base=0x{m.BaseAddress:X16}, size=0x{m.Image.SizeOfImage:X}, entry=0x{m.EntryPoint:X16}, path={m.Image.Path}", p.Id);
            }
            Trace.Flush();
        }
        catch (Exception ex)
        {
            try { Trace.Error($"diagnostic snapshot failed: {ex.Message}"); }
            catch { }
        }
    }

    /// <summary>Install instruction handling before the image's entry point or TLS callbacks run.</summary>
    internal SyscallInterceptor? InstallSyscallInterceptor(ImaginedProcess process, PeMappedImage image)
    {
        var interceptSyscalls = Installation is not null || (Options.InterceptSyscalls && ReferenceEquals(image, process.Image));
        var hasStaticTls = image.Image.Tls is { AddressOfIndex: > 0 };
        if (!interceptSyscalls && !hasStaticTls) return null;
        try
        {
            var interceptor = new SyscallInterceptor(process, image, Trace, interceptSyscalls);
            var count = interceptor.PatchedCount;
            if (interceptSyscalls)
                Trace.Emit(TraceKind.Syscall,
                    count == 0
                        ? $"syscall interception armed for process {process.Id}; no syscall opcodes found in executable sections"
                        : $"syscall interception armed for process {process.Id}; patched {count} syscall instruction(s) in {image.Image.FileName}",
                    process.Id);
            return interceptor;
        }
        catch (Exception ex)
        {
            Trace.Warn($"instruction interception failed: image={image.Image.FileName}, pid={process.Id}: {ex}", process.Id);
            if (Installation is not null || hasStaticTls) throw;
            return null;
        }
    }

    /// <summary>ExecuteImage 启用时创建并运行映像，返回退出码；关闭时不创建进程并返回 0。</summary>
    public int Run(string imagePath, TimeSpan? timeout = null, string? commandLine = null, ulong forcedBase = 0)
    {
        ObjectDisposedException.ThrowIf(_disposed || IsBugChecked, this);
        if (!Options.ExecuteImage) return 0;
        var process = CreateProcess(new ProcessCreateOptions
        {
            ImagePath = imagePath,
            CommandLine = commandLine,
            IsRoot = true
        });
        process.LoadImage(imagePath, forcedBase);
        var info = process.Run(timeout);
        return info.ExitCode;
    }

    /// <summary>Exceptions already reported, so a probing loop cannot flood the trace.</summary>
    private static readonly Dictionary<(uint Code, ulong Address), int> ReportedExceptions = new();
    private static readonly Lock ExceptionReportGate = new();

    [UnmanagedCallersOnly]
    private static int TraceGuestFault(SyscallInterceptor.EXCEPTION_POINTERS* pointers)
    {
        try
        {
            var runtime = _diagnosticRuntime;
            var record = pointers->ExceptionRecord;
            var context = pointers->ContextRecord;
            if (runtime is null || record is null || context is null) return 0;
            // Diagnostic hardware breakpoints consume their own single-step exception and let the
            // instrumented instruction run; everything else falls through to the fault tracing.
            if (GuestBreakpoints.TryHandle(runtime, pointers)) return -1; // EXCEPTION_CONTINUE_EXECUTION
            var code = record->ExceptionCode;
            var known = code is 0xC0000005 or 0xC00000FD or 0xC000001D or 0xC0000094 or 0xC0000096;

            var address = (ulong)record->ExceptionAddress;
            var thread = runtime.GetCurrentThread();
            var faultProcess = thread?.Process;
            // Faults that are not the usual crash codes are only interesting while the logon session
            // is being set up: rpcrt4 converts the exceptions its client calls raise into RPC errors,
            // so they never reach a crash handler and would otherwise go unrecorded.
            if (!known)
            {
                var image = faultProcess is null ? null : Path.GetFileName(faultProcess.ImagePath);
                if (image is not ("winlogon.exe" or "LogonUI.exe")) return 0;
                if (code is 0x80000003 or 0x80000004)
                {
                    // Breakpoints are the syscall interceptor's own instrumentation.
                    runtime.Trace.Info($"guest exception 0x{code:X8} at {faultProcess!.DescribeAddress(address)} (interceptor)",
                        faultProcess.Id, thread!.Id);
                    return 0;
                }
                lock (ExceptionReportGate)
                {
                    var key = (code, address);
                    ReportedExceptions.TryGetValue(key, out var count);
                    if (count >= 4) return 0;
                    ReportedExceptions[key] = count + 1;
                }
            }
            runtime.Trace.Emit(TraceKind.Error,
                $"guest fault 0x{code:X8} at {(faultProcess is null ? $"0x{address:X16}" : faultProcess.DescribeAddress(address))} " +
                $"rip=0x{context->Rip:X16} rsp=0x{context->Rsp:X16} " +
                $"rbp=0x{context->Rbp:X16} info0=0x{record->ExceptionInformation[0]:X} info1=0x{record->ExceptionInformation[1]:X}",
                faultProcess?.Id ?? 0, thread?.Id ?? 0);
            if (faultProcess is { } faulting)
            {
                // Faulting stack helps identify the caller that handed a bad pointer to the
                // faulting helper (e.g. a WIL memcpy during LogonUI startup).
                var frames = new System.Text.StringBuilder();
                for (var i = 0; i < 24; i++)
                {
                    try
                    {
                        var frame = faulting.Memory.Read<ulong>(context->Rsp + (ulong)i * 8);
                        frames.Append(' ').Append(frame.ToString("X")).Append('=')
                            .Append(faulting.DescribeAddress(frame));
                    }
                    catch { break; }
                }
                runtime.Trace.Emit(TraceKind.Error, $"guest fault stack:{frames}", faulting.Id, thread!.Id);
            }

            // Keep this handler allocation-light: it runs on the faulting thread and must not
            // rely on LINQ/iterator machinery while the CLR is unwinding an access violation.
        }
        catch
        {
            // Exception diagnostics must never mask the original fault.
        }
        return 0; // EXCEPTION_CONTINUE_SEARCH
    }

    public void StopWithBugCheck(string? message = null)
    {
        ImaginedProcess[] processes;
        lock (_gate)
        {
            if (_disposed || Interlocked.Exchange(ref _bugChecked, 1) != 0) return;
            processes = _processes.ToArray();
        }
        var stack = new System.Diagnostics.StackTrace(1, true).ToString();
        const int exitCode = unchecked((int)0xDEAD0001);
        try
        {
            Trace.Error($"BUGCHECK: {message ?? "Fatal error occurs"}\nCaller stack:\n{stack}");
            var memory = Memory.GetSnapshot();
            Trace.Error($"Kernel: started={_startTime:O}, processes={processes.Length}, APIs={Apis.Count}, " +
                $"virtualBytes={memory.VirtualBytes}, committed={memory.Process.PrivateUsage}");
            foreach (var p in processes)
            {
                Trace.Error($"Process: id={p.Id}, parent={p.ParentId}, session={p.SessionId}, image={p.ImagePath}, exit={p.ExitCode}, terminating={p.IsTerminating}, disposing={p.DisposalRequested}");
                foreach (var t in p.Threads)
                    Trace.Error($"Thread: pid={p.Id}, tid={t.Id}, native={t.NativeId}, state={t.State}, start=0x{t.StartAddress:X}, exit={t.ExitCode}, " +
                        $"phase={t.InitializationPhase}, depth={t.GuestCallDepth}, guest=0x{t.GuestCallAddress:X16}, api={t.ActiveApi?.DisplayName}, caller=0x{t.ActiveApiCaller:X16}");
                if (p.Image is { } image)
                    Trace.Error($"Image: pid={p.Id}, base=0x{image.BaseAddress:X16}, size=0x{image.Image.SizeOfImage:X}, entry=0x{image.EntryPoint:X16}");
                foreach (var m in p.LoadedModules)
                    Trace.Error($"Module: pid={p.Id}, name={m.Image.FileName}, base=0x{m.BaseAddress:X16}, size=0x{m.Image.SizeOfImage:X}, path={m.Image.Path}");
                foreach (var h in p.Handles.Snapshot())
                    Trace.Error($"Handle: pid={p.Id}, value=0x{h.Handle:X}, type={h.Object.TypeName}, access=0x{h.GrantedAccess:X}, name={h.Name ?? h.Object.FullPath ?? h.Object.Name}");
            }
            Trace.Flush();
        }
        finally
        {
            foreach (var p in processes.Reverse())
                try { p.Terminate(exitCode); }
                catch (Exception ex) { Trace.Error($"bugcheck termination failed: pid={p.Id}: {ex}"); }
            try { BugChecked?.Invoke(message ?? "Fatal error occurs"); }
            catch (Exception ex) { Trace.Error($"bugcheck notification failed: {ex}"); }
            Dispose();
        }
    }

    /// <summary>
    /// Show a message to the end user.
    /// </summary>
    /// <param name="message"></param>
    public void SendGlobalMessage(string message)
    {
        GlobalMessageRequired?.Invoke(message);
    }

    public void Dispose()
    {
        ImaginedProcess[] processes;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            processes = _processes.ToArray();
        }

        // Children are disposed first: their memory and threads go away before the root's, and
        // any ProcessObject in a parent handle table only observes an inert process.
        for (var i = processes.Length - 1; i >= 0; i--)
        {
            try { processes[i].Dispose(); } catch { }
        }

        if (processes.Any(p => p.HasRunningThreads))
        {
            Trace.Warn("runtime still has running guest threads; retaining shared resources");
            // A new runtime may reuse this path before the remaining guest threads exit.
            Trace.CloseFile();
            ThreadPool.QueueUserWorkItem(state =>
            {
                try
                {
                    foreach (var thread in processes.SelectMany(p => p.Threads).Where(t => t.IsExecutionActive))
                        thread.Wait(Timeout.InfiniteTimeSpan, out _);
                    if (!processes.Any(p => p.HasRunningThreads)) DisposeResources(processes);
                }
                catch (Exception ex) { Trace.Error($"deferred runtime cleanup failed: {ex}"); }
            });
            return;
        }
        DisposeResources(processes);
    }

    private void DisposeResources(ImaginedProcess[] processes)
    {
        foreach (var process in processes)
            try { process.Dispose(); }
            catch (Exception ex) { Trace.Warn($"process {process.Id} cleanup failed: {ex}", process.Id); }
        _threadsByNativeId.Clear();
        if (_diagnosticHandler != IntPtr.Zero)
        {
            NativeMethods.RemoveVectoredExceptionHandler(_diagnosticHandler);
            _diagnosticHandler = IntPtr.Zero;
        }
        if (ReferenceEquals(_diagnosticRuntime, this)) _diagnosticRuntime = null;
        try { Com.Dispose(); } catch { }
        Csr.Dispose();
        try { Objects.Dispose(); } catch { }
        Thunks.Dispose();
        NativeApis.Dispose();
        ResourceModules.Dispose();
        Trace.Flush();
        Trace.Dispose();
    }
}
