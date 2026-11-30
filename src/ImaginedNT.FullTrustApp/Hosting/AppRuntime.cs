using System.Text.Json;
using System.Security.Cryptography;
using System.Text;
using ImaginedNT.Core.Io;
using ImaginedNT.AppShared.Settings;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Runtime;
using ImaginedNT.AppShared;

namespace ImaginedNT.FullTrustApp.Hosting;

internal static class AppRuntime
{
    internal const string DefaultWindowsRoot = @"D:\code\playground\ImaginedNT\OSRoot";
    private static readonly string ConfigPath;
    private static Task? _stop;
    private static Task? _shutdown;
    private static readonly VirtualDiskFileAccess DiskAccess = new(Path.Combine(Microsoft.Windows.Storage.ApplicationData.GetDefault().LocalPath, "virtual-disks"));
    private static readonly Dictionary<char, FileStream> ImageStreams = new();

    public static TraceLog Log { get; }
    public static RuntimeSettings Settings { get; }
    /// <summary>LocalState folder that holds the trace logs and file-based diagnostic switches.</summary>
    public static string DiagnosticDirectory { get; }
    public static Dictionary<char, string> Drives { get; } = new();
    public static string SandboxRoot { get; set; }
    public static string RootProcessPath { get; private set; } = "";
    public static string RootProcessArguments { get; private set; } = "";
    public static Dictionary<char, string> DriveYaml { get; } = new();
    public static Dictionary<char, string> DriveImages { get; } = new();
    public static HostSession? Session { get; private set; }
    public static string TerminalOutput { get; private set; } = "";
    public static string Status { get; private set; } = "就绪";
    public static string Error { get; private set; } = "";
    public static bool IsClosed { get; private set; }
    public static bool IsStopping { get; private set; }
    public static bool IsInitializing { get; private set; }
    public static bool HasAttemptedStart { get; private set; }
    public static bool CanConfigure => Session is null && !IsClosed && !IsStopping;
    public static bool IsRunning => Session is not null && !IsClosed && !IsStopping;
    public static event Action<string>? BugChecked;
    public static event Action? Changed;
    public static event Action<string>? NavigationRequested;

    static AppRuntime()
    {
        var data = Microsoft.Windows.Storage.ApplicationData.GetDefault().LocalPath;
        Directory.CreateDirectory(data);
        DiagnosticDirectory = data;
        Log = new TraceLog(filePath: Path.Combine(data, "app.jsonl"));
        Log.Info($"application start: hostPid={Environment.ProcessId}, framework={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}, " +
            $"hostOS={Environment.OSVersion}, architecture={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}, base={AppContext.BaseDirectory}");
        ConfigPath = Path.Combine(data, "sandbox-drives.json");
        SandboxRoot = DefaultWindowsRoot;
        LoadConfig();
        Settings = new RuntimeSettings(Path.Combine(data, "runtime-settings.json"), Log, () => new RuntimeOptions
        {
            TerminationMode = ProcessTerminationMode.ThreadExit,
            TraceFile = Path.Combine(data, "runtime.jsonl"),
            CopyrightText = "Powered by ImaginedNT NT Simulator"
        });
        Settings.Load();
    }

    private static void LoadConfig()
    {
        try
        {
            var map = File.Exists(ConfigPath)
                ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(ConfigPath)) ?? []
                : new Dictionary<string, string>();
            foreach (var p in map.Where(p => p.Key.StartsWith("yaml:") && p.Key.Length == 6)) DriveYaml[char.ToUpperInvariant(p.Key[5])] = Path.GetFullPath(p.Value);
            foreach (var p in map.Where(p => p.Key.StartsWith("image:") && p.Key.Length == 7)) DriveImages[char.ToUpperInvariant(p.Key[6])] = Path.GetFullPath(p.Value);
            if (map.TryGetValue("C", out var root)) SandboxRoot = root;
            if (map.TryGetValue("rootProcess", out var image) && !IsLegacyConsoleHost(image)) RootProcessPath = image;
            if (map.TryGetValue("rootArguments", out var arguments)) RootProcessArguments = arguments;
            foreach (var p in map.Where(p => p.Key.Length == 1 && char.IsAsciiLetter(p.Key[0]) && char.ToUpperInvariant(p.Key[0]) != 'C' && Path.IsPathFullyQualified(p.Value)))
                Drives[char.ToUpperInvariant(p.Key[0])] = Path.GetFullPath(p.Value);
            foreach (var p in DriveYaml)
            {
                var table = DriveMapTable.Load(p.Value);
                if (p.Key == 'C') SandboxRoot = table.Options.HostDirectory;
                else Drives[p.Key] = table.Options.HostDirectory;
            }
        }
        catch (Exception ex) { ReportError("读取配置", ex); }
    }

    private static bool IsLegacyConsoleHost(string path) =>
        path.Equals(Path.Combine(AppContext.BaseDirectory, "conhost.exe"), StringComparison.OrdinalIgnoreCase) ||
        (Path.IsPathFullyQualified(path) && Path.GetFileName(path).Equals("conhost.exe", StringComparison.OrdinalIgnoreCase) &&
            !File.Exists(path));

    public static Dictionary<char, string> GetDrivePaths() =>
        Drives.Keys.Concat(DriveImages.Keys).Where(letter => letter != 'C').Append('C').Distinct().ToDictionary(letter => letter, letter => letter == 'C' ? ConfiguredRoot : DriveImages.ContainsKey(letter) ? DiskAccess.DriveRoot(letter) : Drives[letter]);

    private static string ConfiguredRoot => DriveImages.ContainsKey('C') ? DiskAccess.DriveRoot('C') : SandboxRoot;

    private static void MountImages()
    {
        foreach (var pair in DriveImages.OrderBy(p => p.Key))
        {
            if (DiskAccess.GetImage(pair.Key) is not null) continue;
            var stream = new FileStream(pair.Value, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
            try
            {
                var image = DiskAccess.OpenImage(stream, Path.GetFileName(pair.Value), Path.GetFullPath(pair.Value), pair.Key == 'C');
                DiskAccess.Mount(pair.Key, image);
                ImageStreams[pair.Key] = stream;
                Log.Info($"virtual drive mounted: {pair.Key}: -> {pair.Value}");
            }
            catch { stream.Dispose(); throw; }
        }
        HostFileSystem.GrantedAccess = DiskAccess;
    }

    private static void UnmountImages()
    {
        HostFileSystem.GrantedAccess = null;
        foreach (var letter in ImageStreams.Keys.ToArray())
        {
            try { DiskAccess.Unmount(letter); }
            catch (Exception ex) { Log.Error($"virtual drive unmount failed: {letter}: {ex}"); }
            ImageStreams.Remove(letter);
        }
    }

    public static void SaveConfig(string? rootProcessPath = null, string? rootProcessArguments = null)
    {
        var root = DriveImages.ContainsKey('C') ? DriveImages['C'] : Path.GetFullPath(SandboxRoot.Trim());
        var mappings = Drives.Where(p => !DriveImages.ContainsKey(p.Key)).ToDictionary(p => p.Key.ToString(), p => p.Value);
        if (!DriveImages.ContainsKey('C')) mappings["C"] = root; else mappings.Remove("C");
        mappings["windowsSourceConfigured"] = "true";
        mappings["rootProcess"] = rootProcessPath ?? RootProcessPath;
        mappings["rootArguments"] = rootProcessArguments ?? RootProcessArguments;
        foreach (var p in DriveYaml) mappings[$"yaml:{p.Key}"] = p.Value;
        foreach (var p in DriveImages) mappings[$"image:{p.Key}"] = p.Value;
        File.WriteAllText(ConfigPath + ".tmp", JsonSerializer.Serialize(mappings, new JsonSerializerOptions { WriteIndented = true }));
        File.Move(ConfigPath + ".tmp", ConfigPath, true);
        if (!DriveImages.ContainsKey('C')) SandboxRoot = root;
        RootProcessPath = mappings["rootProcess"];
        RootProcessArguments = mappings["rootArguments"];
        Log.Info($"sandbox configuration saved: {root}");
        SetMessage("配置已保存");
    }

    public static Task StartAsync() => StartAsync(null, null);
    public static async Task StartAsync(string? imagePath = null, string? arguments = null)
    {
        if (!CanConfigure) return;
        HasAttemptedStart = true;
        IsInitializing = true;
        Changed?.Invoke();
        // Every guest thread blocks in await-based API emulation, and the scheduler runs guest
        // code from thread-pool continuations.  With the default minimum (one per core) a busy
        // boot starved such continuations for hundreds of milliseconds, which is longer than the
        // session manager's CSRSS handshake window; keep a generous pool instead.
        ThreadPool.GetMinThreads(out var minWorkers, out var minIo);
        if (minWorkers < 64) ThreadPool.SetMinThreads(64, Math.Max(minIo, 64));
        HostSession? session = null;
        var fatal = false;
        try
        {
            imagePath = (imagePath ?? RootProcessPath).Trim();
            arguments ??= RootProcessArguments;
            SaveConfig();
            SetMessage(""); //cleanup message from SaveConfig()
            MountImages();
            var options = Settings.CreateOptions(ConfiguredRoot, GetDrivePaths().Where(p => p.Key != 'C').ToDictionary(p => p.Key, p => p.Value));
            // Per-call argument tracing is useful when diagnosing a specific failure but the
            // Windows image boot performs millions of calls; keep it off by default so the
            // runtime log remains navigable and startup is not I/O bound.
            options.TraceApiArguments = false;
            if (Environment.GetEnvironmentVariable("IMAGINEDNT_TRACE_API_MODULES") is { Length: > 0 } modules)
                foreach (var module in modules.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    options.TraceApiModules.Add(module);
            if (Environment.GetEnvironmentVariable("IMAGINEDNT_TRACE_API_IMAGES") is { Length: > 0 } images)
            {
                options.TraceApiFailures = Environment.GetEnvironmentVariable("IMAGINEDNT_TRACE_API_FAILURES") == "1";
                foreach (var imageName in images.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    options.TraceApiImages.Add(imageName);
            }
            if (Environment.GetEnvironmentVariable("IMAGINEDNT_TRACE_API_CALL_IMAGES") is { Length: > 0 } callImages &&
                Environment.GetEnvironmentVariable("IMAGINEDNT_TRACE_API_CALL_MODULES") is { Length: > 0 } callModules)
            {
                foreach (var imageName in callImages.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    options.TraceApiCallImages.Add(imageName);
                foreach (var moduleName in callModules.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    options.TraceApiCallModules.Add(moduleName);
            }
            if (Environment.GetEnvironmentVariable("IMAGINEDNT_TRACE_FILE_CMD") is { Length: > 0 } fileCommand)
                options.TraceFileCommand = fileCommand;
            // The packaged host is activated by the AppX launcher, so IMAGINEDNT_* variables are
            // not always inherited from the launching shell.  A marker file next to the trace log
            // switches per-call tracing on regardless: first line = images, second line = modules.
            var diagnosticDirectory = Path.GetDirectoryName(options.TraceFile);
            if (diagnosticDirectory is { Length: > 0 } &&
                File.Exists(Path.Combine(diagnosticDirectory, "trace-api-calls.txt")))
            {
                var lines = File.ReadAllLines(Path.Combine(diagnosticDirectory, "trace-api-calls.txt"));
                foreach (var imageName in (lines.ElementAtOrDefault(0) ?? "").Split(',',
                    StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    options.TraceApiCallImages.Add(imageName);
                foreach (var moduleName in (lines.ElementAtOrDefault(1) ?? "").Split(',',
                    StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    options.TraceApiCallModules.Add(moduleName);
                if ((lines.ElementAtOrDefault(2) ?? "").Trim() is { Length: > 0 } markerFileCommand)
                    options.TraceFileCommand = markerFileCommand.Trim();
                if ((lines.ElementAtOrDefault(3) ?? "").Trim().Equals("failures", StringComparison.OrdinalIgnoreCase))
                {
                    // Fourth line: log every failing managed API call of the listed images, which
                    // pinpoints the step that aborts a component's startup without per-call noise.
                    options.TraceApiFailures = true;
                    foreach (var imageName in (lines.ElementAtOrDefault(0) ?? "").Split(',',
                        StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        options.TraceApiImages.Add(imageName);
                }
                Log.Info($"per-call API tracing enabled by marker file: images=[{string.Join(",", options.TraceApiCallImages)}], " +
                    $"modules=[{string.Join(",", options.TraceApiCallModules)}], fileCommand='{options.TraceFileCommand}'");
            }
            foreach (var p in DriveYaml)
            {
                var table = DriveMapTable.Load(p.Value);
                options.Drives[p.Key] = (Settings.Options.Drives.GetValueOrDefault(p.Key) ?? table.Options) with
                { HostDirectory = table.Options.HostDirectory, MapTablePath = p.Value };
                if (p.Key == 'C') options.SandboxRoot = table.Options.HostDirectory;
            }
            if (!DriveImages.ContainsKey('C') && !DriveYaml.ContainsKey('C') && (SandboxRoot.Equals(DefaultWindowsRoot, StringComparison.OrdinalIgnoreCase) ||
                File.Exists(Path.Combine(SandboxRoot, "Windows", "System32", "winlogon.exe"))))
                options.WindowsInstallationRoot = Path.GetFullPath(SandboxRoot);
            if (options.WindowsInstallationRoot is not null)
            {
                options.WindowsInstallationRoot = Path.GetFullPath(options.WindowsInstallationRoot);
                options.SandboxRoot = options.WindowsInstallationRoot;
                var key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(options.WindowsInstallationRoot.ToUpperInvariant())))[..16];
                options.RegistryOverlayRoot ??= Path.Combine(AppRuntime.DiagnosticDirectory, "Windows", key, "registry");
                Log.Info($"Using Windows installation root: {options.WindowsInstallationRoot}, registry overlay: {options.RegistryOverlayRoot}");
            }
            var image = !options.ExecuteImage || imagePath.Length == 0 ? "" : Path.IsPathFullyQualified(imagePath) ? Path.GetFullPath(imagePath)
                : DriveYaml.ContainsKey('C') || DriveImages.ContainsKey('C') ? imagePath
                : Path.GetFullPath(imagePath, SandboxRoot);
            Log.Info($"runtime start requested: root={options.SandboxRoot}, source={options.WindowsInstallationRoot}, registry={options.RegistryOverlayRoot}, trace={options.TraceFile}, image={image}, execute={options.ExecuteImage}, policy={options.ImportPolicy}");
            session = new HostSession(options, Log);
            session.Runtime.BugChecked += message => BugChecked?.Invoke(message);
            Session = session;
            Status = session.System.UsesWindowsImages ? "Windows 安装会话初始化中" :
                options.ExecuteImage ? $"运行中 · {Path.GetFileName(image)}" : "环境运行中";
            Changed?.Invoke();
            var exit = await session.RunAsync(image, arguments);
            if (ReferenceEquals(Session, session) && !IsClosed)
            {
                DrainOutput();
                Status = $"来宾已退出（{exit.ExitCode}）";
                Changed?.Invoke();
            }
        }
        catch (OperationCanceledException) when (IsStopping || IsClosed || session?.Runtime.IsBugChecked == true) { }
        catch (Exception ex)
        {
            fatal = true;
            ReportUnhandled("runtime start/run", ex);
            ReportError("启动或运行来宾", ex);
        }
        finally
        {
            if (Session is null) UnmountImages();
            try
            {
                if (ReferenceEquals(Session, session) && !IsStopping) await StopAsync();
                if (fatal && !File.Exists(Path.Combine(AppRuntime.DiagnosticDirectory, "no-runtime_error-auto-exit")))
                {
                    // A runtime that stopped on an unhandled exception is not recoverable: close the host
                    // exactly like a bugcheck does so `dotnet run` returns and the app does not linger on
                    // a dead session holding the deployment directory.
                    try
                    {
                        Log.Error($"runtime stopped on an unhandled exception; closing host with exitCode=1");
                        Log.Flush();
                    }
                    catch { }
#if DEBUG
                    Environment.Exit(1);
#endif
                }
            }
            finally
            {
                IsInitializing = false;
                Changed?.Invoke();
            }
        }
    }

    public static void DrainOutput()
    {
        if (Session?.ReadOutput() is not { Length: > 0 } text) return;
        TerminalOutput += text;
        if (TerminalOutput.Length > 200_000) TerminalOutput = TerminalOutput[^160_000..];
    }

    public static void ClearOutput() => TerminalOutput = "";

    public static void SendCommand(string command)
    {
        if (IsRunning) Session!.Send(command);
    }

    public static void UpdateStatus()
    {
        var runtime = Session?.Runtime;
        Status = $"{(runtime is null ? "就绪" : "运行中")}　·　进程 {runtime?.Processes.Count(p => p.ExitCode is null) ?? 0}/{runtime?.Processes.Count ?? 0} · 内存使用 {Environment.WorkingSet / 1024 / 1024} MB";
        Changed?.Invoke();
    }

    public static void SetMessage(string message)
    {
        Error = message;
        Changed?.Invoke();
    }

    public static void ReportError(string action, Exception ex)
    {
        Log.Error($"{action}: {ex}");
        SetMessage($"{action} 失败：{ex.Message}");
    }

    internal static void ReportUnhandled(string source, Exception ex)
    {
        try
        {
            Log.Error($"unhandled exception: source={source}, hostPid={Environment.ProcessId}: {ex}");
            Session?.Runtime.WriteDiagnostics(source);
            Log.Flush();
        }
        catch { } // 保留原异常，诊断失败不能改变异常处理流程。
    }

    public static void Navigate(string page) => NavigationRequested?.Invoke(page);

    public static Task StopAsync()
    {
        if (_stop is not null) return _stop;
        if (Session is not { } session) return Task.CompletedTask;
        IsStopping = true;
        return _stop = StopCoreAsync(session);
    }

    private static async Task StopCoreAsync(HostSession session)
    {
        await Task.Yield();
        Changed?.Invoke();
        try { await session.DisposeAsync(); }
        catch (Exception ex) { ReportError("停止来宾", ex); }
        finally
        {
            DrainOutput();
            Session = null;
            UnmountImages();
            _stop = null;
            IsStopping = false;
            Status = "已停止";
            Changed?.Invoke();
        }
    }

    public static Task ShutdownAsync() => _shutdown ??= ShutdownCoreAsync();

    private static async Task ShutdownCoreAsync()
    {
        IsClosed = true;
        Changed?.Invoke();
        try { await StopAsync(); }
        finally { Log.Dispose(); }
    }
}
