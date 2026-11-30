using System.Collections.Concurrent;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Pe;

namespace ImaginedNT.Core.Runtime;

public sealed record ProcessExitInfo(int ExitCode, bool TimedOut, TimeSpan Duration);

/// <summary>
/// A guest process.  Each process owns a virtual address-space manager, an NT object namespace,
/// a handle table and a sandboxed file-system view.  Guest threads are hosted on C# managed
/// threads, which lets several imagined processes coexist in one host process while keeping
/// their runtime state (and their guest stacks) separate.
/// </summary>
public sealed partial class ImaginedProcess : IDisposable
{
    public (ulong Start, ulong Exit) ThreadPoolCallbacks { get; set; }
    public (ulong Probe, ulong CreateActivationContext, ulong ReleaseActivationContext) ManifestCallbacks { get; set; }
    internal FiberLocalStorage Fls { get; } = new();
    private readonly object _threadGate = new();
    private readonly object _exitGate = new();
    private readonly ManualResetEventSlim _exitSignal = new(false);
    internal nint ExitWaitHandle => _exitSignal.WaitHandle.SafeWaitHandle.DangerousGetHandle();
    private readonly object _disposeGate = new();
    private readonly object _moduleGate = new();
    private readonly System.Threading.AsyncLocal<uint> _librarySearchFlags = new();
    private readonly ConcurrentDictionary<string, Lazy<SideBySideContext>> _sideBySideContexts = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, byte> _sideBySidePaths = new(StringComparer.OrdinalIgnoreCase);
    private SideBySideContext? _applicationContext;

    internal string? ResolveSideBySideLibrary(string name, string? importer)
    {
        if (Path.IsPathRooted(name)) return null;
        var path = ResolveActiveSideBySideLibrary(name);
        if (path is null && importer is not null && !string.Equals(importer, Image?.Image.Path, StringComparison.OrdinalIgnoreCase))
        {
            var context = _sideBySideContexts.GetOrAdd(importer,
                path => new Lazy<SideBySideContext>(() => SideBySideContext.Create(this, path)));
            path = context.Value.Resolve(name);
        }
        path ??= _applicationContext?.Resolve(name);
        if (path is not null) _sideBySidePaths.TryAdd(path, 0);
        return path;
    }

    public IDisposable PushLibrarySearch(uint flags)
    {
        var previous = _librarySearchFlags.Value;
        _librarySearchFlags.Value = flags;
        return new LibrarySearchScope(this, previous);
    }

    private sealed class LibrarySearchScope(ImaginedProcess process, uint previous) : IDisposable
    {
        public void Dispose() => process._librarySearchFlags.Value = previous;
    }
    private readonly object _heapGate = new();
    private readonly object _tlsGate = new();
    private readonly HashSet<int> _tlsSlots = new();
    private readonly Stack<int> _freeTlsSlots = new();
    private int _nextTlsSlot;
    private readonly List<GuestHeap> _heaps = new();
    private readonly List<ImaginedThread> _threads = new();
    private readonly List<NativeWorkerFactory> _workerFactories = new();
    private ImaginedHandle? _traceNotificationEvent;
    private readonly Dictionary<uint, ImaginedThread> _threadsByNativeId = new();
    private readonly List<PeMappedImage> _modules = new();
    private readonly Dictionary<PeMappedImage, PeExportRedirector> _exportRedirectors = new();
    private readonly Dictionary<PeMappedImage, GuestFailFastInterceptor> _failFastInterceptors = new();
    private readonly Dictionary<PeMappedImage, SyscallInterceptor> _syscallInterceptors = new();
    private readonly HashSet<PeMappedImage> _initializedLibraries = new();
    private readonly HashSet<PeMappedImage> _initializingLibraries = new();
    private List<PeMappedImage>? _loadTransaction;
    private int _libraryLoadDepth;
    private volatile ConcurrentDictionary<string, string> _environment = new(StringComparer.OrdinalIgnoreCase);
    private readonly RuntimeOptions _options;
    private readonly Stream _standardInput;
    private readonly Stream _standardOutput;
    private readonly Stream _standardError;
    private readonly int _pid;
    private readonly JobObjectController? _job;
    private readonly bool _isRoot;
    private volatile bool _terminating;
    private bool _exitNotified;
    private ImaginedThread? _mainThread;
    private ulong _commandLineBuffer;
    internal ulong UserPebAddress { get; set; }
    private bool _started;
    private bool _disposed;
    private volatile bool _disposeRequested;
    private readonly Func<ImaginedProcessContext, CancellationToken, Task<int>>? _entryPoint;
    private int? _faultExitCode;
    private DateTimeOffset _startTime;

    internal ImaginedProcess(ImaginedRuntime runtime, int id, string imagePath, string commandLine, string currentDirectory,
        int? parentId, string sandboxRoot, IReadOnlyDictionary<string, string> environment, bool isRoot, SessionInformation session,
        DesktopObject desktop, Security.AccessToken token, Func<ImaginedProcessContext, CancellationToken, Task<int>>? entryPoint = null,
        Stream? standardInput = null, Stream? standardOutput = null, Stream? standardError = null)
    {
        _entryPoint = entryPoint;
        Runtime = runtime;
        Token = token;
        Id = id;
        SessionId = session.Id;
        StartupDesktop = desktop;
        WindowStation = desktop.WindowStation;
        BaseNamedObjectsPath = session.BaseNamedObjectsPath;
        _pid = id;
        _options = runtime.Options;
        _standardInput = standardInput ?? _options.StandardInput;
        _standardOutput = standardOutput ?? _options.StandardOutput;
        _standardError = standardError ?? _options.StandardError;
        PackageIdentity = parentId is int parent
            ? runtime.GetProcessById(parent)?.PackageIdentity
            : _options.IsPackaged ? _options.PackageIdentity ?? throw new ArgumentException("package identity is required") : null;
        PackageIdentity?.Validate();
        _isRoot = isRoot;
        ImagePath = Path.GetFullPath(imagePath);
        CommandLine = commandLine;
        CurrentDirectory = currentDirectory;
        ParentId = parentId;
        StartTime = DateTimeOffset.UtcNow;
        _startTime = StartTime;

        Trace = runtime.Trace;
        Memory = new VirtualMemoryManager(Trace, id, runtime.Memory);
        StaticTls = new GuestStaticTls(this);
        Heap = new GuestHeap(Trace, id, memory: runtime.Memory);
        _heaps.Add(Heap);
        ObjectManager = runtime.Objects;
        Handles = new HandleTable(Trace, id) { TokenProvider = () => EffectiveToken };
        FileSystem = new SandboxFileSystem(sandboxRoot, _options.AllowFileWrites, Trace, id, _options.Drives,
            () => EffectiveToken, runtime.Installation?.Root, _options.RegistryOverlayRoot)
        {
            RestrictImageLoadsToDrives = _options.RestrictImageLoadsToDrives
        };
        foreach (var drive in FileSystem.Drives)
        {
            ObjectManager.EnsureDirectory(drive.DevicePath);
            ObjectManager.CreateSymbolicLink($@"\??\{drive.Letter}:", drive.DevicePath, overwrite: true);
        }

        // The job object is a property of the host process, not of an imagined child.  Only the
        // root process installs it so nested creations do not try to re-assign the host.
        if (_options.LimitJobObject && isRoot)
        {
            _job = new JobObjectController(_options.JobMemoryLimitBytes, _options.JobActiveProcessLimit);
            if (_job.Error is not null)
                Trace.Warn($"job object: {_job.Error}", id);
            else
                Trace.Emit(TraceKind.Security, $"job object active: memory<=0x{_options.JobMemoryLimitBytes:X}, processes<={_options.JobActiveProcessLimit}", id);
        }

        foreach (var pair in environment) _environment[pair.Key] = pair.Value;
        _environment["USERNAME"] = Token.User.Name;
        _environment["USERPROFILE"] = Token.IsSystem ? @"C:\Windows\System32\config\systemprofile" :
            ExpandEnvironmentVariables(RegistryStore.Get(runtime, sandboxRoot).ReadProfilePath(Token.User.Sid) ?? $@"C:\Users\{Token.User.Name}");

        InitializeStandardHandles(_standardInput, _standardOutput, _standardError);
        Trace.Emit(TraceKind.Process,
            $"created imagined process {id} session={SessionId} image='{ImagePath}' sandbox='{FileSystem.Root}' parent={(parentId?.ToString() ?? "<host>")} root={isRoot} package='{PackageIdentity?.FullName ?? "<none>"}' commandLine='{CommandLine}'", id);
    }

    public ImaginedRuntime Runtime { get; }
    public uint Cookie { get; } = System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(
        System.Security.Cryptography.RandomNumberGenerator.GetBytes(4));
    public Security.AccessToken Token { get; }
    public Security.AccessToken EffectiveToken => Runtime.GetCurrentThread() is { } t && t.Process == this ? t.EffectiveToken : Token;
    public PackageIdentity? PackageIdentity { get; }
    public int Id { get; }
    public byte PriorityClass { get; internal set; } = 2;
    public int BasePriority { get; internal set; } = 8;
    public bool IsForeground { get; internal set; }
    public bool StrictHandleChecks { get; internal set; }
    public bool StrictHandleChecksPermanent { get; internal set; }
    public bool DisableExtensionPoints { get; internal set; }
    public bool DisableNonSystemFonts { get; internal set; }
    public bool NoRemoteImages { get; internal set; }
    internal List<ulong> ConsoleControlHandlers { get; } = new();
    internal bool IgnoreControlC { get; set; }
    public uint? ConsoleInputCodePage { get; internal set; }
    public uint? ConsoleOutputCodePage { get; internal set; }
    public uint SessionId { get; }
    public WindowStationObject WindowStation { get; internal set; }
    public ulong WindowStationHandle { get; internal set; }
    public DesktopObject StartupDesktop { get; }
    public string BaseNamedObjectsPath { get; }

    public string GetNamedObjectPath(string name)
    {
        if (name.StartsWith('\\')) return ObjectManager.NormalizePath(name);
        if (name.StartsWith("Global\\", StringComparison.Ordinal))
            return ObjectManager.Combine(@"\BaseNamedObjects", name[7..]);
        if (name.StartsWith("Local\\", StringComparison.Ordinal)) name = name[6..];
        return ObjectManager.Combine(BaseNamedObjectsPath, name);
    }
    public int? ParentId { get; internal set; }
    public bool IsRoot => _isRoot;
    public bool IsImaginedProcess => _entryPoint is not null;
    public bool CancellationRequested => IsImaginedProcess && MainThread?.TerminationRequested == true;
    public string ImagePath { get; }
    public string CommandLine { get; }
    public string CurrentDirectory { get; set; }
    public DateTimeOffset StartTime { get; }
    public TraceLog Trace { get; }
    public VirtualMemoryManager Memory { get; }
    internal GuestStaticTls StaticTls { get; }
    public GuestHeap Heap { get; }

    public GuestHeap? FindHeap(ulong handle)
    {
        return GetHeaps().FirstOrDefault(h => h.MatchesHandle(handle));
    }

    public GuestHeap[] GetHeaps()
    {
        lock (_heapGate) return _heaps.ToArray();
    }

    public GuestHeap? FindHeapContaining(ulong address) => GetHeaps().FirstOrDefault(h => h.Contains(address));

    /// <summary>Allocate a Win32 TLS index; -1 means TLS_OUT_OF_INDEXES.</summary>
    public int AllocateTlsSlot()
    {
        lock (_tlsGate)
        {
            if (_freeTlsSlots.Count > 0)
            {
                var slot = _freeTlsSlots.Pop();
                _tlsSlots.Add(slot);
                return slot;
            }
            if (_nextTlsSlot >= 1088) return -1;
            var next = _nextTlsSlot++;
            _tlsSlots.Add(next);
            return next;
        }
    }

    public bool FreeTlsSlot(int slot)
    {
        lock (_tlsGate)
        {
            if (slot < 0 || slot >= 1088 || !_tlsSlots.Remove(slot)) return false;
            _freeTlsSlots.Push(slot);
            return true;
        }
    }

    public ulong CreateHeap(uint options, ulong initialSize, ulong maximumSize, int threadId, ulong reserveSize = 0)
    {
        GuestHeap? heap = null;
        try
        {
            heap = new GuestHeap(Trace, Id, options, initialSize, maximumSize, Runtime.Memory, reserveSize);
            var handle = heap.GetHandle(threadId);
            lock (_heapGate)
            {
                if (handle == 0 || _disposed)
                {
                    heap.Dispose();
                    return 0;
                }
                _heaps.Add(heap);
            }
            return handle;
        }
        catch (OutOfMemoryException ex)
        {
            heap?.Dispose();
            Trace.Warn($"could not register guest heap: {ex.Message}", Id, threadId);
            return 0;
        }
    }

    public bool DestroyHeap(ulong handle)
    {
        lock (Runtime.Memory.Gate)
        lock (_heapGate)
        {
            var heap = _heaps.FirstOrDefault(h => h.MatchesHandle(handle));
            if (heap is null || ReferenceEquals(heap, Heap) || !heap.Destroy()) return false;
            _heaps.Remove(heap);
            return true;
        }
    }
    public ObjectManager ObjectManager { get; }
    public HandleTable Handles { get; }
    public SandboxFileSystem FileSystem { get; }
    public PeMappedImage? Image { get; private set; }
    public int? ExitCode { get; private set; }
    public bool IsTerminating => _terminating;
    internal int? FaultExitCode
    {
        get { lock (_exitGate) return _faultExitCode; }
    }
    internal bool HasRunningThreads => Threads.Any(t => t.IsExecutionActive);
    internal bool DisposalRequested => _disposeRequested;
    internal object LifecycleGate => _disposeGate;
    public IReadOnlyList<ImaginedThread> Threads
    {
        get { lock (_threadGate) return _threads.ToArray(); }
    }

    public ImaginedThread? MainThread
    {
        get { lock (_threadGate) return _mainThread; }
    }

    public IReadOnlyDictionary<string, string> EnvironmentVariables => _environment;
    public string NtImagePath => "\\??\\" + ImagePath;
    public IReadOnlyList<PeMappedImage> LoadedModules
    {
        get { lock (_threadGate) return _modules.ToArray(); }
    }

    public PeMappedImage? FindModule(ulong baseAddress)
    {
        lock (_moduleGate)
            lock (_threadGate)
            {
                if (Image is not null && (Image.BaseAddress == baseAddress || Image.ContainsAddress(baseAddress))) return Image;
                return _modules.FirstOrDefault(m => m.BaseAddress == baseAddress || m.ContainsAddress(baseAddress));
            }
    }

    internal string DescribeAddress(ulong address)
    {
        var module = FindModule(address);
        return module is null ? $"0x{address:X16}" : $"{module.Image.FileName}+0x{address - module.BaseAddress:X} (0x{address:X16})";
    }

    public PeMappedImage? FindModuleByName(string name)
    {
        name = Runtime.ResolveLibraryName(name, process: this);
        var file = ApiRegistry.NormalizeModule(name);
        lock (_moduleGate)
            lock (_threadGate)
            {
                if (Path.IsPathRooted(name))
                {
                    var path = name;
                    if (!FileSystem.Drives.Any(d =>
                    {
                        var relative = Path.GetRelativePath(d.HostDirectory, name);
                        return relative != ".." && !relative.StartsWith("..\\", StringComparison.Ordinal) && !Path.IsPathRooted(relative);
                    }) && FileSystem.TryMapGuestImagePath(name, CurrentDirectory, out var guestPath) == NtStatus.Success)
                        path = guestPath;
                    path = FileSystem.MapImagePath(path);
                    if (Image is not null && string.Equals(Image.Image.Path, path, StringComparison.OrdinalIgnoreCase)) return Image;
                    return _modules.FirstOrDefault(m => string.Equals(m.Image.Path, path, StringComparison.OrdinalIgnoreCase));
                }
                if (Image is not null && ApiRegistry.NormalizeModule(Image.Image.FileName) == file) return Image;
                return _modules.FirstOrDefault(m => ApiRegistry.NormalizeModule(m.Image.FileName) == file);
            }
    }

    /// <summary>
    /// Load a guest DLL into the managed address space, patch its imports, and call its
    /// DllMain(DLL_PROCESS_ATTACH).  This is the managed equivalent of LoadLibrary.
    /// </summary>
    public PeMappedImage? LoadManagedLibrary(string hostPath)
    {
        lock (_moduleGate)
        {
            ObjectDisposedException.ThrowIf(_disposed || _disposeRequested, this);
            if (IsTerminating || Runtime.IsBugChecked) throw new OperationCanceledException("process is stopping");
            var fullPath = FileSystem.MapImagePath(hostPath);
            if (NoRemoteImages && fullPath.StartsWith(@"\\", StringComparison.Ordinal))
                throw new NtFileException(NtStatus.AccessDenied, fullPath);
            if (FindModuleByName(fullPath) is { } existing)
            {
                if (_libraryLoadDepth == 0 && Runtime.GetCurrentThread()?.Process == this) InitializeLibraries();
                return existing;
            }
            var image = PeImage.Load(fullPath);
            _sideBySideContexts.TryAdd(fullPath, new Lazy<SideBySideContext>(() => SideBySideContext.Create(this, fullPath, image: image)));
            // Some system images are EXEs that also export functions consumed by DLLs: netlogon.dll
            // imports Lsa* helpers from lsass.exe.  Map such providers as modules (DllMain is skipped
            // in InitializeLibrary) so the guest imports can resolve.
            var exportProvider = Path.GetFileName(fullPath).Equals("lsass.exe", StringComparison.OrdinalIgnoreCase);
            if (!image.IsDll && !exportProvider) throw new BadImageFormatException($"{fullPath} is not a DLL image");
            Trace.Emit(TraceKind.Image, $"DLL load begin: path={fullPath}, depth={_libraryLoadDepth}, imports={image.Imports.Count}",
                Id, Runtime.GetCurrentThread()?.Id ?? 0);
            var outer = _libraryLoadDepth++ == 0;
            if (outer) _loadTransaction = new();
            PeMappedImage? mapped = null;
            var loaded = false;
            try
            {
                var loader = new PeLoader(Memory, import => ResolveImageImport(import, fullPath),
                    Trace, _options.ApplySectionProtections, _options.AutoRepairRelocations);
                mapped = loader.Load(image, beforeImports: m =>
                {
                    mapped = m;
                    StaticTls.RegisterImage(m);
                    lock (_threadGate) _modules.Add(m);
                    _loadTransaction!.Add(m);
                    Runtime.Thunks.RegisterGuestImage(m.BaseAddress, m.Image.SizeOfImage);
                    Trace.Emit(TraceKind.Image, $"DLL mapped: {m.Image.FileName}, base=0x{m.BaseAddress:X16}, size=0x{m.Image.SizeOfImage:X}, entry=0x{m.EntryPoint:X16}",
                        Id, Runtime.GetCurrentThread()?.Id ?? 0);
                });
                loaded = true;
                Runtime.Installation?.InitializeNativeState(this, mapped);
                _failFastInterceptors.Add(mapped, new GuestFailFastInterceptor(this, mapped));
                _exportRedirectors.Add(mapped, Runtime.RedirectExports(mapped, this));
                if (Runtime.InstallSyscallInterceptor(this, mapped) is { } interceptor)
                    _syscallInterceptors.Add(mapped, interceptor);
                if (outer && Runtime.GetCurrentThread()?.Process == this) InitializeLibraries();
                Trace.Emit(TraceKind.Image, $"loaded guest module {image.FileName} base=0x{mapped.BaseAddress:X16}", Id);
                if (image.FileName.Equals("logoncontroller.dll", StringComparison.OrdinalIgnoreCase) &&
                    Environment.GetEnvironmentVariable("IMAGINEDNT_DEBUG_WAIT_LOGONCONTROLLER") == "1")
                {
                    Trace.Emit(TraceKind.Image, $"waiting 30s for debugger: logoncontroller base=0x{mapped.BaseAddress:X16}", Id);
                    System.Threading.Thread.Sleep(30000);
                }
                return mapped;
            }
            catch (Exception ex)
            {
                if (!loaded && mapped is not null)
                {
                    StaticTls.UnregisterImage(mapped);
                    lock (_threadGate) _modules.Remove(mapped);
                    Runtime.Thunks.UnregisterGuestImage(mapped.BaseAddress);
                    _loadTransaction!.Remove(mapped); // PeLoader already freed this allocation.
                }
                if (outer)
                {
                    RollbackLibraries();
                    Trace.Error($"loading guest DLL '{fullPath}' failed: {ex}", Id);
                }
                throw;
            }
            finally
            {
                _libraryLoadDepth--;
                if (outer) _loadTransaction = null;
            }
        }
    }

    private ImportResolution ResolveImageImport(PeImport import, string? importingPath)
    {
        if (!import.IsDelayLoad) return Runtime.ResolveImport(import, this, importingPath);
        if (Runtime.TryResolvePartialDelayImport(import, importingPath, this) is { } partial) return partial;
        ulong target = 0;
        var address = Runtime.Thunks.RegisterLazyForwarder(() =>
        {
            lock (_moduleGate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (target == 0)
                {
                    var resolved = Runtime.ResolveImport(import, this, importingPath);
                    if (FindModuleByName(Runtime.ResolveLibraryName(import.ModuleName, importingPath, this)) is { Image.IsDll: true } dependency)
                        InitializeLibrary(dependency);
                    target = resolved.Address;
                }
                return target;
            }
        }, $"{Path.GetFileName(importingPath)} -> {import.ModuleName}!{import.DisplayName}");
        return ImportResolution.Deferred(address, $"delay {import.ModuleName}!{import.DisplayName}");
    }

    private void RollbackLibraries()
    {
        foreach (var mapped in _loadTransaction!.AsEnumerable().Reverse())
        {
            Runtime.Thunks.UnregisterGuestImage(mapped.BaseAddress);
            if (_exportRedirectors.Remove(mapped, out var redirects)) redirects.Dispose();
            if (_failFastInterceptors.Remove(mapped, out var traps)) traps.Dispose();
            if (_syscallInterceptors.Remove(mapped, out var interceptor)) interceptor.Dispose();
            StaticTls.UnregisterImage(mapped);
            lock (_threadGate) _modules.Remove(mapped);
            _initializedLibraries.Remove(mapped);
            Memory.TryFree(mapped.BaseAddress, 0, FreeType.Release);
        }
        _loadTransaction.Clear();
    }

    internal string? FindLibraryPath(string name, string? importingPath = null, bool includeSystem = false)
    {
        name = Runtime.ResolveLibraryName(name, importingPath, this);
        if (Runtime.IsDllRedirectPath(name))
            return HostFileSystem.FileExists(name) ? FileSystem.MapImagePath(name) : throw new FileNotFoundException($"redirected DLL not found: '{name}'", name);
        if (_sideBySidePaths.ContainsKey(name))
            return FileSystem.MapImagePath(name);
        if (Runtime.FindImportedLibrary(name) is { } imported) return FileSystem.MapImagePath(imported);
        var candidates = new List<string>();
        if (!Path.IsPathRooted(name) && (_librarySearchFlags.Value & 0x100) != 0 && importingPath is not null)
            candidates.Add(Path.Combine(Path.GetDirectoryName(importingPath)!, name));
        try
        {
            if (FileSystem.TryMapGuestImagePath(name, CurrentDirectory, out var host) == NtStatus.Success)
                if ((_librarySearchFlags.Value & 0x1000) == 0 || Path.IsPathRooted(name)) candidates.Add(host);
        }
        catch (NtFileException) { }
        if (!Path.IsPathRooted(name))
        {
            if ((_librarySearchFlags.Value & 0x1000) == 0 && importingPath is not null)
                candidates.Add(Path.Combine(Path.GetDirectoryName(importingPath)!, name));
            if ((_librarySearchFlags.Value & 0x1000) == 0 || (_librarySearchFlags.Value & 0x1200) != 0)
                candidates.Add(Path.Combine(Path.GetDirectoryName(ImagePath)!, name));
        }
        if (Runtime.Installation is { } installation)
        {
            candidates.Add(Path.Combine(installation.SystemDirectory, Path.GetFileName(name)));
            candidates.Add(Path.Combine(installation.Root, "Windows", Path.GetFileName(name)));
        }
        else if (includeSystem) candidates.Add(Path.Combine(Environment.SystemDirectory, Path.GetFileName(name)));
        foreach (var path in candidates.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (HostFileSystem.FileExists(path))
                return FileSystem.TryMapImagePath(path, out var mapped) == NtStatus.Success ? mapped : null;
            if (!path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && HostFileSystem.FileExists(path + ".dll"))
                return FileSystem.TryMapImagePath(path + ".dll", out var mappedDll) == NtStatus.Success ? mappedDll : null;
        }
        return null;
    }

    internal void InitializeLibraries()
    {
        lock (_moduleGate)
            foreach (var mapped in LoadedModules) InitializeLibrary(mapped);
    }

    internal unsafe void RunTlsCallbacks(PeMappedImage image, uint reason)
    {
        if (image.TlsCallbacks.Count == 0) return;
        var thread = Runtime.GetCurrentThread();
        foreach (var callback in image.TlsCallbacks)
        {
            if (callback == 0) continue;
            var previousPhase = thread?.InitializationPhase;
            if (thread is not null) thread.InitializationPhase = $"TLS {image.Image.FileName}, reason={reason}";
            Trace.Emit(TraceKind.Image, $"TLS begin: {DescribeAddress(callback)}, reason={reason}", Id, thread?.Id ?? 0);
            try
            {
                if (thread is { IsManagedHosted: true } && thread.Process == this)
                    thread.InvokeGuest(callback, [image.BaseAddress, reason, 0]);
                else
                    ((delegate* unmanaged<nint, uint, nint, int>)(nint)callback)((nint)image.BaseAddress, reason, 0);
                Trace.Emit(TraceKind.Image, $"TLS completed: {DescribeAddress(callback)}", Id, thread?.Id ?? 0);
            }
            finally { if (thread is not null) thread.InitializationPhase = previousPhase; }
        }
    }

    private unsafe void InitializeLibrary(PeMappedImage mapped)
    {
        if (_initializedLibraries.Contains(mapped) || !_initializingLibraries.Add(mapped)) return;
        var thread = Runtime.GetCurrentThread();
        var previousPhase = thread?.InitializationPhase;
        var started = System.Diagnostics.Stopwatch.GetTimestamp();
        if (thread is not null) thread.InitializationPhase = $"initialize {mapped.Image.FileName}";
        Trace.Emit(TraceKind.Image, $"DLL initialization begin: {mapped.Image.FileName}", Id, thread?.Id ?? 0);
        try
        {
            if (!mapped.Image.IsDll)
            {
                // An EXE mapped only as an export provider (lsass.exe): never run its entry point.
                _initializedLibraries.Add(mapped);
                Trace.Emit(TraceKind.Image, $"module initialization skipped for EXE export provider: {mapped.Image.FileName}", Id, thread?.Id ?? 0);
                return;
            }
            foreach (var name in mapped.Image.Imports.Where(i => !i.IsDelayLoad).Select(i => i.ModuleName).Distinct(StringComparer.OrdinalIgnoreCase))
                if (FindModuleByName(Runtime.ResolveLibraryName(name, mapped.Image.Path, this)) is { } dependency && dependency.Image.IsDll) InitializeLibrary(dependency);
            RunTlsCallbacks(mapped, 1 /* DLL_PROCESS_ATTACH */);
            if (mapped.EntryPoint != 0)
            {
                if (thread is not null) thread.InitializationPhase = $"DllMain {mapped.Image.FileName}, reason=1";
                Trace.Emit(TraceKind.Image, $"DllMain begin: {DescribeAddress(mapped.EntryPoint)}, reason=1", Id, thread?.Id ?? 0);
                var result = thread is { IsManagedHosted: true } && thread.Process == this
                    ? thread.InvokeGuest(mapped.EntryPoint, [mapped.BaseAddress, 1, 0])
                    : (ulong)((delegate* unmanaged<nint, uint, nint, int>)(nint)mapped.EntryPoint)((nint)mapped.BaseAddress, 1, 0);
                if ((uint)result == 0)
                    throw new BadImageFormatException($"DllMain returned FALSE for {mapped.Image.FileName}");
                Trace.Emit(TraceKind.Image, $"DllMain completed: {mapped.Image.FileName}, result=0x{result:X}", Id, thread?.Id ?? 0);
            }
            _initializedLibraries.Add(mapped);
            Trace.Emit(TraceKind.Image, $"DLL initialization completed: {mapped.Image.FileName}, elapsed={System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds:F1}ms",
                Id, thread?.Id ?? 0);
        }
        catch (Exception ex)
        {
            Trace.Error($"DLL initialization failed: {mapped.Image.FileName}, phase={thread?.InitializationPhase}, elapsed={System.Diagnostics.Stopwatch.GetElapsedTime(started).TotalMilliseconds:F1}ms: {ex}",
                Id, thread?.Id ?? 0);
            throw;
        }
        finally
        {
            _initializingLibraries.Remove(mapped);
            if (thread is not null) thread.InitializationPhase = previousPhase;
        }
    }

    public void SetEnvironmentVariable(string name, string? value) =>
        SetEnvironmentVariable(name, value, EnvironmentVariableTarget.Process);

    private static string EscapeForErrorMessage(string? value)
    {
        if (value is null) return "<null>";
        var builder = new System.Text.StringBuilder(value.Length);
        foreach (var character in value)
        {
            switch (character)
            {
                case '\\': builder.Append("\\\\"); break;
                case '\"': builder.Append("\\\""); break;
                case '\r': builder.Append("\\r"); break;
                case '\n': builder.Append("\\n"); break;
                case '\t': builder.Append("\\t"); break;
                default:
                    if (character < 0x20) builder.Append($"\\u{(int)character:X4}");
                    else builder.Append(character);
                    break;
            }
        }
        return builder.ToString();
    }

    public void SetEnvironmentVariable(string name, string? value, EnvironmentVariableTarget target)
    {
        // cmd 使用以 = 开头的隐藏变量保存盘符目录和退出码。
        var hidden = target == EnvironmentVariableTarget.Process && name is { Length: > 1 } &&
            name[0] == '=' && name.IndexOf('=', 1) < 0;
        if (string.IsNullOrEmpty(name) || (!hidden && name.Contains('=')) || name.Contains('\0') || name.Length > 32766 ||
            value is { Length: > 32766 } || value?.Contains('\0') == true)
            throw new ArgumentException($"Invalid environment variable name or value. Try to set name {EscapeForErrorMessage(name)} and value {EscapeForErrorMessage(value)}");
        if (target == EnvironmentVariableTarget.Process)
        {
            if (value is null) _environment.TryRemove(name, out _);
            else _environment[name] = value;
            return;
        }
        if (target is not (EnvironmentVariableTarget.User or EnvironmentVariableTarget.Machine))
            throw new ArgumentOutOfRangeException(nameof(target));
        if (!FileSystem.AllowWrites) throw new UnauthorizedAccessException("Registry writes are disabled");
        if (target == EnvironmentVariableTarget.Machine && !EffectiveToken.IsSystem && EffectiveToken.Match("Administrators") < 0)
            throw new UnauthorizedAccessException("machine environment requires an administrator");
        try { RegistryStore.Get(Runtime, FileSystem.Root).SetEnvironment(name, value, target, EffectiveToken.User.Sid); }
        catch (Exception ex)
        {
            Trace.Error($"could not persist virtual environment variable '{name}': {ex}", Id);
            throw;
        }
    }
    public bool TryGetEnvironmentVariable(string name, out string value) => _environment.TryGetValue(name, out value!);

    internal void ReplaceEnvironment(IReadOnlyDictionary<string, string> values) =>
        _environment = new(values, StringComparer.OrdinalIgnoreCase);

    public IReadOnlyDictionary<string, string> GetEnvironmentVariables(EnvironmentVariableTarget target = EnvironmentVariableTarget.Process) =>
        target == EnvironmentVariableTarget.Process ? new Dictionary<string, string>(_environment, StringComparer.OrdinalIgnoreCase)
            : RegistryStore.Get(Runtime, FileSystem.Root).ReadEnvironment(target, EffectiveToken.User.Sid)
                .ToDictionary(p => p.Key, p => p.Value.Value, StringComparer.OrdinalIgnoreCase);

    public string ExpandEnvironmentVariables(string value) => VirtualEnvironment.Expand(value, _environment);

    /// <summary>Copy a UTF-16 string into guest memory and return its address (cached for the command line).</summary>
    public ulong WriteGuestString(string value, bool unicode = true)
    {
        var bytes = unicode ? System.Text.Encoding.Unicode.GetBytes(value + "\0") : System.Text.Encoding.ASCII.GetBytes(value + "\0");
        var status = Memory.TryAllocate(0, (ulong)bytes.Length, MemoryProtection.ReadWrite,
            AllocationType.Commit | AllocationType.Reserve, out var address, out _, "guest string");
        if (status != Nt.NtStatus.Success)
            throw new InvalidOperationException($"cannot allocate guest string: {Nt.NtStatus.NameOf(status)}");
        Memory.WriteBytes(address, bytes);
        return address;
    }

    public ulong GetCommandLineBuffer()
    {
        if (_commandLineBuffer == 0) _commandLineBuffer = WriteGuestString(CommandLine);
        return _commandLineBuffer;
    }

    public ImaginedThread? FindThreadByVirtualId(int id)
    {
        lock (_threadGate) return _threads.FirstOrDefault(t => t.Id == id);
    }

    internal void RegisterThreadHandle(ImaginedThread thread, uint access, out ulong handle)
    {
        var obj = new ThreadObject(thread);
        handle = Handles.Create(obj, access);
        obj.Release();
    }

    internal void BindConsole(Stream input, Stream output) =>
        InitializeStandardHandles(input, output, output, attachInput: true);

    internal void BindConsole(FileObject input, FileObject output, FileObject error)
    {
        Handles.Seed(0, input, 0x0012_019F, inheritable: true);
        Handles.Seed(1, output, 0x0012_019F, inheritable: true);
        Handles.Seed(2, error, 0x0012_019F, inheritable: true);
        Handles.Create(input, 0x0012_019F, inheritable: true);
    }

    private void InitializeStandardHandles(Stream input, Stream output, Stream error, bool attachInput = false)
    {
        var stdin = new ConsoleFileObject("\\Device\\ConDrv\\Input", input, canRead: true, canWrite: false);
        var stdout = new ConsoleFileObject("\\Device\\ConDrv\\Output", output, canRead: false, canWrite: true);
        var stderr = new ConsoleFileObject("\\Device\\ConDrv\\Error", error, canRead: false, canWrite: true);
        Handles.Seed(0, stdin, 0x0012_019F, inheritable: true);
        Handles.Seed(1, stdout, 0x0012_019F, inheritable: true);
        Handles.Seed(2, stderr, 0x0012_019F, inheritable: true);
        if (attachInput) Handles.Create(stdin, 0x0012_019F);
        stdin.Release();
        stdout.Release();
        stderr.Release();
    }

    /// <summary>
    /// Copy the parent's inheritable handles into this process and apply
    /// STARTF_USESTDHANDLES.  Called before the child main thread is released.
    /// </summary>
    public void ApplyStartupHandles(ImaginedProcess? parent, bool inheritHandles, bool useStandardHandles,
        ulong standardInput, ulong standardOutput, ulong standardError, bool skipConsoleHandles = false)
    {
        if (parent is null) return;

        if (inheritHandles)
        {
            foreach (var entry in parent.Handles.Snapshot())
            {
                if (!entry.Inheritable || (skipConsoleHandles && entry.Object is ConDrvFileObject or ConsoleFileObject)) continue;
                Handles.Seed(entry.Handle, entry.Object, entry.GrantedAccess, inheritable: true);
            }
            Trace.Emit(TraceKind.Process, $"inherited {parent.Handles.Snapshot().Count(e => e.Inheritable)} handle(s) from process {parent.Id}", Id);
        }

        if (!useStandardHandles) return;
        SeedStandardHandle(0, parent, standardInput, skipConsoleHandles);
        SeedStandardHandle(1, parent, standardOutput, skipConsoleHandles);
        SeedStandardHandle(2, parent, standardError, skipConsoleHandles);
    }

    private void SeedStandardHandle(ulong childHandle, ImaginedProcess parent, ulong parentHandle, bool skipConsoleHandles)
    {
        if (parentHandle == 0 || parentHandle == unchecked((ulong)(-1)) || parentHandle == unchecked((ulong)(-2))) return;
        if (!parent.Handles.TryGet(parentHandle, out var obj) || obj is null)
        {
            Trace.Warn($"STARTF_USESTDHANDLES: parent handle 0x{parentHandle:X} is not valid; keeping the default", Id);
            return;
        }
        if (!skipConsoleHandles || obj is not (ConDrvFileObject or ConsoleFileObject))
            Handles.Seed(childHandle, obj, 0x0012_019F, inheritable: true);
    }

    public PeMappedImage LoadImage(string path, ulong forcedBase = 0)
    {
        if (IsImaginedProcess) throw new InvalidOperationException("a managed imagined process does not load a main PE image");
        lock (_moduleGate)
        {
            ObjectDisposedException.ThrowIf(_disposed || _disposeRequested, this);
            if (IsTerminating || Runtime.IsBugChecked) throw new OperationCanceledException("process is stopping");
            if (Image is not null) throw new InvalidOperationException("this imagined process already has a main image");
            path = FileSystem.MapImagePath(path);
            var image = PeImage.Load(path);
            if (image.IsDll) throw new BadImageFormatException($"{image.FileName}: a DLL cannot be used as a process image");
            Trace.Emit(TraceKind.Image, $"parsing {image}", Id);
            _libraryLoadDepth++;
            _loadTransaction = new();
            try
            {
                _applicationContext = SideBySideContext.Create(this, path, image: image);
                RegisterDefaultActivationContext();
                var loader = new PeLoader(Memory, import => ResolveImageImport(import, image.Path),
                    Trace, _options.ApplySectionProtections, _options.AutoRepairRelocations);
                Image = loader.Load(image, forcedBase, mapped =>
                {
                    Image = mapped;
                    StaticTls.RegisterImage(mapped);
                    Runtime.Thunks.RegisterGuestImage(mapped.BaseAddress, mapped.Image.SizeOfImage);
                });
                Runtime.Installation?.InitializeNativeState(this, Image);
                _failFastInterceptors.Add(Image, new GuestFailFastInterceptor(this, Image));
                if (Runtime.InstallSyscallInterceptor(this, Image) is { } interceptor)
                    _syscallInterceptors.Add(Image, interceptor);
                return Image;
            }
            catch (Exception ex)
            {
                Trace.Error($"loading guest image '{path}' failed: {ex}", Id);
                if (ex is ImageImportException importError) Runtime.ReportImageLoadFailure(this, importError);
                if (Image is not null) Runtime.Thunks.UnregisterGuestImage(Image.BaseAddress);
                if (Image is not null && _failFastInterceptors.Remove(Image, out var traps)) traps.Dispose();
                if (Image is not null && _syscallInterceptors.Remove(Image, out var interceptor)) interceptor.Dispose();
                if (Image is not null) StaticTls.UnregisterImage(Image);
                Image = null;
                RollbackLibraries();
                throw;
            }
            finally
            {
                _libraryLoadDepth--;
                _loadTransaction = null;
            }
        }
    }

    /// <summary>Create (but do not start) the main guest thread.  Idempotent.</summary>
    public ImaginedThread EnsureMainThread(bool suspended = true)
    {
        lock (_disposeGate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            lock (_threadGate)
            {
                if (_mainThread is not null) return _mainThread;
                ObjectDisposedException.ThrowIf(_disposeRequested, this);
                if (IsTerminating || Runtime.IsBugChecked) throw new OperationCanceledException("process is stopping");
                if (_entryPoint is not null)
                {
                    var thread = new ImaginedThread(this, Runtime.NextThreadId(), 0, IntPtr.Zero,
                        0, 0, true, "imagined-main", managedHosted: true, entryPoint: _entryPoint);
                    _threads.Add(thread);
                    _mainThread = thread;
                    if (!suspended) thread.Start();
                    return thread;
                }
            }
            if (Image is null) throw new InvalidOperationException("no image has been loaded");
            return CreateThreadAt(Image.EntryPoint, 0, isMain: true, name: "main", suspended: suspended);
        }
    }

    public bool StartMainThread()
    {
        var main = MainThread;
        return main is not null && main.Start();
    }

    /// <summary>Create the main guest thread and wait for the process to exit.</summary>
    public ProcessExitInfo Run(TimeSpan? timeout = null)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (Image is null && !IsImaginedProcess) throw new InvalidOperationException("no image has been loaded");
        if (_started) throw new InvalidOperationException("the imagined process has already run");
        _started = true;
        _startTime = DateTimeOffset.UtcNow;

        Runtime.Trace.Emit(TraceKind.Process, $"starting main thread at 0x{Image?.EntryPoint ?? 0:X16}", Id);
        var main = EnsureMainThread();
        if (main.State == ThreadState.Created && !main.Start())
        {
            ExitCode ??= -1;
            SignalExit(ExitCode.Value);
            Trace.Error($"main thread for process {Id} could not be started", Id);
            return new ProcessExitInfo(ExitCode.Value, false, DateTimeOffset.UtcNow - _startTime);
        }

        var effectiveTimeout = timeout ?? _options.ExecutionTimeout;
        if (!_exitSignal.Wait(effectiveTimeout))
        {
            Runtime.Trace.Error($"process {Id} timed out after {effectiveTimeout.TotalSeconds:0.##}s; terminating", Id);
            if (IsImaginedProcess)
            {
                Terminate(124);
                return new ProcessExitInfo(ExitCode ?? 124, true, DateTimeOffset.UtcNow - _startTime);
            }
            ExitCode ??= 124; // conventional timeout exit code, distinct from guest statuses
            SignalExit(ExitCode.Value);
            main.Terminate(ExitCode.Value);
            if (!main.Wait(TimeSpan.FromSeconds(2), out _))
                Runtime.Trace.Warn($"timed-out main thread {main.Id} did not stop cooperatively", Id);
            TerminateOtherThreads(main);
            Runtime.Trace.Flush();
            return new ProcessExitInfo(ExitCode.Value, true, DateTimeOffset.UtcNow - _startTime);
        }

        TerminateOtherThreads(main);
        Runtime.Trace.Emit(TraceKind.Process,
            $"process {Id} exited with code {ExitCode} after {(DateTimeOffset.UtcNow - _startTime).TotalMilliseconds:0}ms", Id);
        Runtime.Trace.Flush();
        return new ProcessExitInfo(ExitCode ?? 0, false, DateTimeOffset.UtcNow - _startTime);
    }

    internal void OnThreadExited(ImaginedThread thread)
    {
        var code = thread.ReadExitCode() ?? 0;
        lock (_disposeGate)
        {
            if (_terminating) return;
            if (!(IsImaginedProcess && thread.IsMain) && Threads.Any(t => t != thread && t.IsManagedHosted &&
                t.State is ThreadState.Created or ThreadState.Running)) return;
            lock (_exitGate)
            {
                ExitCode ??= code;
                _terminating = true;
            }
        }
        SignalExit(ExitCode ?? code);
        if (IsImaginedProcess) TerminateOtherThreads(thread);
        Runtime.Trace.Emit(TraceKind.Process,
            $"process {Id} exit signalled by thread {thread.Id} (code {ExitCode})", Id, thread.Id);
    }

    private void TerminateOtherThreads(ImaginedThread? except)
    {
        foreach (var thread in Threads)
        {
            if (ReferenceEquals(thread, except)) continue;
            if (thread.State is ThreadState.Exited or ThreadState.Terminated) continue;
            if (FaultExitCode is int fault) thread.RequestTermination(fault);
            else thread.Terminate(ExitCode ?? 0);
        }
    }

    public ImaginedThread CreateThreadAt(ulong startAddress, ulong parameter, bool isMain = false, string name = "guest-thread", bool suspended = false,
        ulong[]? arguments = null)
    {
        lock (_disposeGate)
        {
            ObjectDisposedException.ThrowIf(_disposed || _disposeRequested, this);
            if (IsTerminating || Runtime.IsBugChecked) throw new OperationCanceledException("process is stopping");
            if (startAddress == 0) throw new ArgumentException("start address is zero");

            var thread = new ImaginedThread(this, Runtime.NextThreadId(), 0, IntPtr.Zero,
                startAddress, parameter, isMain, name, managedHosted: true, startArguments: arguments);
            lock (_threadGate)
            {
                _threads.Add(thread);
                if (isMain) _mainThread = thread;
            }

            Trace.Emit(TraceKind.Thread,
                $"created managed thread {thread.Id} start=0x{startAddress:X16} param=0x{parameter:X16} main={isMain} suspended={suspended}", Id, thread.Id);

            if (!suspended && !thread.Start())
            {
                Trace.Error($"managed thread {thread.Id} could not be started", Id, thread.Id);
                thread.Terminate(-1);
                throw new InvalidOperationException($"guest thread at 0x{startAddress:X} could not be started");
            }

            return thread;
        }
    }

    internal void AttachThread(ImaginedThread thread, uint nativeId)
    {
        thread.NativeId = nativeId;
        lock (_threadGate) _threadsByNativeId[nativeId] = thread;
        Runtime.RegisterThread(thread);
    }

    internal void AddWorkerFactory(NativeWorkerFactory factory)
    {
        lock (_disposeGate)
        {
            ObjectDisposedException.ThrowIf(_disposed || _disposeRequested, this);
            if (IsTerminating || Runtime.IsBugChecked) throw new OperationCanceledException("process is stopping");
            _workerFactories.Add(factory);
        }
    }

    internal void RemoveWorkerFactory(NativeWorkerFactory factory)
    {
        lock (_disposeGate) _workerFactories.Remove(factory);
    }

    internal void RunWorkerThread(ulong start, ulong parameter)
    {
        ImaginedThread thread;
        lock (_disposeGate)
        {
            if (_disposed || _disposeRequested || IsTerminating || Runtime.IsBugChecked) return;
            thread = new ImaginedThread(this, Runtime.NextThreadId(), 0, IntPtr.Zero,
                start, parameter, false, "worker-factory", attached: true);
            lock (_threadGate) _threads.Add(thread);
        }
        thread.RunAttachedGuest();
    }

    internal bool SetTraceNotificationEvent(ImaginedHandle? ev)
    {
        lock (_disposeGate)
        {
            if (_disposed || _disposeRequested || IsTerminating) return false;
            _traceNotificationEvent?.Release();
            _traceNotificationEvent = ev;
            return true;
        }
    }

    internal void DetachThread(ImaginedThread thread)
    {
        ReleaseThreadActivationContexts(thread.Id);
        lock (_threadGate)
        {
            if (thread.NativeId != 0 &&
                _threadsByNativeId.TryGetValue(thread.NativeId, out var current) &&
                ReferenceEquals(current, thread))
            {
                _threadsByNativeId.Remove(thread.NativeId);
            }
        }
        Runtime.UnregisterThread(thread);
    }

    public ImaginedThread? FindThreadByNativeId(uint nativeId)
    {
        lock (_threadGate) return _threadsByNativeId.TryGetValue(nativeId, out var t) ? t : null;
    }

    public ImaginedThread GetOrRegisterHostThread(uint nativeId)
    {
        lock (_threadGate)
        {
            if (_threadsByNativeId.TryGetValue(nativeId, out var existing)) return existing;
            var thread = new ImaginedThread(this, Runtime.NextThreadId(), nativeId, IntPtr.Zero, 0, 0, false, "host-callback");
            _threads.Add(thread);
            _threadsByNativeId[nativeId] = thread;
            Runtime.RegisterThread(thread);
            return thread;
        }
    }

    /// <summary>Wait until the process has signalled its exit event.</summary>
    public bool WaitForExit(int milliseconds)
    {
        lock (_exitGate)
        {
            if (_terminating) return true;
            if (milliseconds == Timeout.Infinite)
            {
                while (!_terminating) Monitor.Wait(_exitGate);
                return true;
            }

            var deadline = Environment.TickCount64 + Math.Max(0, milliseconds);
            while (!_terminating)
            {
                var remaining = deadline - Environment.TickCount64;
                if (remaining <= 0) return false;
                Monitor.Wait(_exitGate, (int)Math.Min(remaining, int.MaxValue));
            }
            return true;
        }
    }

    private void SignalExit(int exitCode)
    {
        bool notify;
        lock (_exitGate)
        {
            ExitCode ??= exitCode;
            notify = !_exitNotified;
            _exitNotified = true;
            _terminating = true;
            _exitSignal.Set();
            Monitor.PulseAll(_exitGate);
        }
        if (notify)
        {
            NativeAlpcPort[] ports;
            lock (Runtime.StateGate) ports = Runtime.AlpcPorts.Where(p => p.Owner == this).ToArray();
            foreach (var port in ports) port.Disconnect();
            NativeWorkerFactory[] factories;
            lock (_disposeGate) factories = _workerFactories.ToArray();
            foreach (var factory in factories) factory.Shutdown(out _);
            Runtime.OnProcessExited(this);
        }
    }

    internal void FailFast(uint code, ulong address, string source, uint status = NtStatus.StackBufferOverrun)
    {
        if (IsImaginedProcess)
        {
            Trace.Error($"imagined process fail-fast: code={code} status=0x{status:X8} ({source})", Id);
            Terminate(unchecked((int)status));
            return;
        }
        lock (_exitGate)
        {
            if (_faultExitCode is not null) return;
            _faultExitCode = unchecked((int)status);
            ExitCode = _faultExitCode;
        }
        SignalExit(unchecked((int)status));
        foreach (var thread in Threads) thread.RequestTermination(unchecked((int)status));
        Trace.Error($"guest fail-fast: code={code} status=0x{status:X8} at 0x{address:X16} ({source}); stopping virtual process",
            Id, Runtime.GetCurrentThread()?.Id ?? 0);

        var message = code switch
        {
            0 => "a legacy GS security check failed",
            1 => "a VTGuard virtual call check failed",
            2 => "a stack cookie check failed",
            3 => "a doubly linked list entry was corrupted",
            4 => "the stack is in an incorrect state",
            5 => "an invalid argument was detected",
            6 => "the GS security cookie could not be initialized",
            7 => "the application reported a fatal error",
            8 => "a range check failed",
            9 => "unsafe registry access was detected",
            10 => "a guarded indirect call check failed",
            11 => "a guarded write check failed",
            12 => "an invalid fiber switch was requested",
            13 => "an invalid CPU context was supplied",
            14 => "an invalid reference count was detected",
            18 => "an invalid jump buffer was detected",
            19 => "read-only module data was modified",
            20 => "a module certification check failed",
            21 => "an invalid exception chain was detected",
            22 => "a cryptographic library failure occurred",
            23 => "an invalid call occurred during a DLL callout",
            24 => "the image was loaded at an invalid base address",
            25 => "a delay-load protection check failed",
            26 => "an unsafe extension call was detected",
            27 => "a deprecated service was invoked",
            28 => "an invalid buffer access was detected",
            29 => "a balanced tree was corrupted",
            30 => "an invalid next-thread pointer was detected",
            31 => "a guarded indirect call check was suppressed",
            32 => "APCs were unexpectedly disabled",
            33 => "an invalid idle state was detected",
            34 => "read-only module data protection failed",
            35 => "an unexpected heap exception occurred",
            36 => "an invalid lock state was detected",
            37 => "a guarded jump-table check failed",
            38 => "an invalid long-jump target was detected",
            39 => "an invalid dispatch context was detected",
            40 => "an invalid thread was detected",
            41 => "an invalid system-call number was used",
            42 => "an invalid file operation was requested",
            43 => "access to a low-privilege app container was denied",
            44 => "a guard shadow-stack check failed",
            45 => "loader continuity validation failed",
            46 => "guard export suppression validation failed",
            47 => "the control stack is invalid",
            48 => "setting the thread context was denied",
            49 => "the import address table is invalid",
            50 => "heap metadata was corrupted",
            51 => "a payload restriction was violated",
            52 => "low-integrity access was denied",
            53 => "an enclave call failed",
            54 => "an unhandled lightweight syscall exception occurred",
            55 => "adminless access was denied",
            56 => "an unexpected call was made",
            57 => "an invalid control return address was detected",
            58 => "the host behaved unexpectedly",
            59 => "processor flags were corrupted",
            60 => "a vectored exception handler was corrupted",
            61 => "event tracing state was corrupted",
            62 => "a Registered I/O operation was aborted",
            63 => "an invalid page frame number was detected",
            64 => "an XFG guarded indirect call check failed",
            65 => "a cast guard check failed",
            66 => "a host visibility change was detected",
            67 => "a kernel CET shadow-stack operation failed",
            68 => "a patch callback failed",
            69 => "a patch to NTDLL failed",
            70 => "invalid fiber-local storage data was detected",
            71 => "AddressSanitizer detected an error",
            72 => "a CLR ahead-of-time exception occurred",
            73 => "a pointer authentication return-address check failed",
            74 => "an invalid thread state was detected",
            75 => "the WOW64 state was corrupted",
            76 => "invalid extended processor state was detected",
            77 => "a kernel pointer was expected but not supplied",
            int.MaxValue => "ImaginedNT Specific failfast code",
            _ => $"a fatal error has occurred (code={code})"
        };

        if (IsRoot)
        {
            if(_options.WrapFailFast) Environment.FailFast($"The root process has called fail-fast because '{message}' (status=0x{status:X8} at 0x{address:X16}, from {source})");
            Runtime.StopWithBugCheck($"The root process exited unexpectedly with code {status} because '{message}' (status=0x{status:X8} at 0x{address:X16}, from {source})");
        }

        _standardError.Write(System.Text.Encoding.UTF8.GetBytes(
            $"ImaginedNT: Guest process {Path.GetFileName(ImagePath) ?? "<unknown>"} called a fail-fast because '{message}' (status=0x{status:X8} at 0x{address:X16}, from {source})\r\n"));
    }

    /// <summary>Terminate the process from the outside (TerminateProcess on a child handle).</summary>
    public void Terminate(int exitCode)
    {
        if (IsImaginedProcess)
        {
            lock (_disposeGate)
            {
                if (_disposed || IsTerminating || CancellationRequested) return;
                if (MainThread is null && (_disposeRequested || Runtime.IsBugChecked))
                    SignalExit(exitCode);
                else
                {
                    Trace.Emit(TraceKind.Process, $"requesting cancellation of imagined process {Id} with code {exitCode}", Id);
                    EnsureMainThread().Terminate(exitCode);
                }
            }
            return;
        }
        SignalExit(exitCode);
        Trace.Emit(TraceKind.Process, $"terminating process {Id} with code {exitCode}", Id);
        foreach (var thread in Threads)
        {
            if (thread.State is ThreadState.Exited or ThreadState.Terminated) continue;
            if (FaultExitCode is int fault) thread.RequestTermination(fault);
            else thread.Terminate(exitCode);
        }
    }

    /// <summary>Called by ExitProcess.  Root processes follow the configured termination policy.</summary>
    public int RequestProcessExit(int exitCode, ApiCallContext? context = null)
    {
        if (IsImaginedProcess)
        {
            Terminate(exitCode);
            return ExitCode ?? exitCode;
        }
        lock (_exitGate) ExitCode ??= exitCode;
        var code = ExitCode ?? exitCode;
        var currentNativeId = Native.NativeMethods.GetCurrentThreadId();
        var current = FindThreadByNativeId(currentNativeId);
        var canRedirect = context is not null && context.CanRedirectThreadExit;

        if (_terminating)
        {
            // Re-entrant ExitProcess (for example a cleanup callback): keep the original code.
            if (IsRoot && _options.TerminationMode == ProcessTerminationMode.ReturnToHost) return code;
            if (canRedirect)
            {
                context!.PendingThreadExitCode = code;
                return code;
            }
            if (!IsRoot) Native.NativeMethods.ExitThread(unchecked((uint)code));
            return code;
        }

        Trace.Emit(TraceKind.Process, $"ExitProcess({code}) requested", Id, current?.Id ?? 0);
        var returnToHostRoot = IsRoot && _options.TerminationMode == ProcessTerminationMode.ReturnToHost;
        if (!returnToHostRoot) current?.MarkExited(code, ThreadState.Exited);
        SignalExit(code);
        if (!IsRoot || _options.TerminationMode == ProcessTerminationMode.HostExit)
            TerminateOtherThreads(current);

        if (IsRoot)
        {
            switch (_options.TerminationMode)
            {
                case ProcessTerminationMode.HostExit:
                    Trace.Flush();
                    Environment.Exit(code);
                    return code;
                case ProcessTerminationMode.ReturnToHost:
                    // Test-only mode: return to the guest so it can run its own epilogue.  The
                    // thread stays registered until the managed wrapper completes.
                    return code;
                case ProcessTerminationMode.ThreadExit:
                    if (canRedirect)
                    {
                        context!.PendingThreadExitCode = code;
                        return code;
                    }
                    Native.NativeMethods.ExitThread(unchecked((uint)code));
                    return code;
            }
        }

        // An imagined child process must never terminate the host.  Prefer unwinding through the
        // guest's own return address to the unmanaged exit trampoline; that avoids calling
        // ExitThread from inside a managed dispatch frame.
        if (canRedirect)
        {
            context!.PendingThreadExitCode = code;
            return code;
        }
        Native.NativeMethods.ExitThread(unchecked((uint)code));
        return code;
    }

    /// <summary>Called by ExitThread; the process survives while other guest threads remain.</summary>
    public uint ExitCurrentThread(int exitCode, ApiCallContext? context = null)
    {
        if (Runtime.GetCurrentThread() is { IsImaginedEntry: true } imagined && ReferenceEquals(imagined.Process, this))
            throw new GuestThreadExitException(exitCode);
        var nativeId = Native.NativeMethods.GetCurrentThreadId();
        var thread = FindThreadByNativeId(nativeId) ?? GetOrRegisterHostThread(nativeId);
        Trace.Emit(TraceKind.Thread, $"ExitThread({exitCode})", Id, thread.Id);

        if (context is not null && context.CanRedirectThreadExit)
        {
            context.PendingThreadExitCode = exitCode;
            return 0;
        }

        thread.MarkExited(exitCode, ThreadState.Exited);
        // Fallback when no guest return-address slot is available (for example a direct syscall
        // path): stop the host thread immediately.
        Native.NativeMethods.ExitThread(unchecked((uint)exitCode));
        return 0;
    }

    public async Task<ProcessExitInfo> RunAsync(TimeSpan? timeout = null) => await Task.Run(() => Run(timeout));

    public event Action? Disposing;

    public void Dispose()
    {
        lock (_disposeGate)
        {
            if (_disposed) return;
            _disposeRequested = true;
        }
        Trace.Emit(TraceKind.Process, $"process cleanup requested: loadingDepth={Volatile.Read(ref _libraryLoadDepth)}, exit={ExitCode}", Id);
        if (IsImaginedProcess)
            Terminate(0);
        else
            SignalExit(0);

        var currentNativeId = Native.NativeMethods.GetCurrentThreadId();
        foreach (var thread in Threads)
        {
            try
            {
                if (thread.NativeId == currentNativeId || ReferenceEquals(thread, Runtime.GetCurrentThread())) continue;
                if (thread.State is ThreadState.Running or ThreadState.Created)
                {
                    if (FaultExitCode is int fault) thread.RequestTermination(fault);
                    else thread.Terminate(ExitCode ?? 0);
                }
                // Never free the address space while a managed guest thread can still touch it.
                if (!thread.Wait(TimeSpan.FromSeconds(2), out _)) continue;
                thread.Dispose();
            }
            catch { }
        }

        if (HasRunningThreads)
        {
            Trace.Warn($"process {Id} still has running guest threads; retaining its resources", Id);
            return;
        }
        // 宿主加载任务不属于来宾线程；释放映像前也必须等待加载和导出修补结束。
        lock (_moduleGate)
        lock (_disposeGate)
        {
            if (_disposed) return;
            if (HasRunningThreads)
            {
                Trace.Warn($"process {Id} still has running guest threads; retaining its resources", Id);
                return;
            }
            _disposed = true;
            Trace.Emit(TraceKind.Process, "process cleanup begin: loader idle, guest threads stopped", Id);
            DisposeResources();
        }
    }

    private void DisposeResources()
    {
        // COM objects hold guest-visible interface blocks and host references; release them before
        // the process address space and sandbox go away.
        try { Runtime.Com.ReleaseProcess(Id); }
        catch (Exception ex) { Trace.Warn($"process {Id} COM cleanup: {ex.Message}", Id); }
        if (Disposing is { } disposing)
        {
            Disposing = null;
            foreach (Action dispose in disposing.GetInvocationList())
                try { dispose(); }
                catch (Exception ex) { Trace.Warn($"process {Id} resource cleanup: {ex}", Id); }
        }
        foreach (var interceptor in _syscallInterceptors.Values) interceptor.Dispose();
        _syscallInterceptors.Clear();
        foreach (var redirects in _exportRedirectors.Values) redirects.Dispose();
        _exportRedirectors.Clear();
        foreach (var traps in _failFastInterceptors.Values) traps.Dispose();
        _failFastInterceptors.Clear();
        try { Handles.Dispose(); } catch { }
        _traceNotificationEvent?.Release();
        _traceNotificationEvent = null;
        _workerFactories.Clear();
        // The runtime owns the shared object namespace.
        lock (Runtime.Memory.Gate)
        lock (_heapGate)
        {
            foreach (var heap in _heaps) heap.Dispose();
            _heaps.Clear();
        }
        Runtime.Memory.ForgetHostAllocations(Id);
        if (Image is not null) Runtime.Thunks.UnregisterGuestImage(Image.BaseAddress);
        foreach (var module in LoadedModules) Runtime.Thunks.UnregisterGuestImage(module.BaseAddress);
        try { Memory.Dispose(); } catch { }
        try { _job?.Dispose(); } catch { }
        Runtime.RemoveProcess(this);
        Trace.Emit(TraceKind.Process, $"process {Id} disposed", Id);
    }

    public override string ToString() => $"ImaginedProcess {Id} {ImagePath}";
}
