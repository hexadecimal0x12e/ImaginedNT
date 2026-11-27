using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Runtime;
using Windows.Storage;

namespace ImaginedNT.FullTrustApp.Hosting;

internal static class AppRuntime
{
    private static Task? _stop;
    private static Task? _shutdown;
    private static TaskCompletionSource? _initialization;
    private static int _startGeneration;
    public static string DiagnosticDirectory { get; } = ApplicationData.Current.LocalFolder.Path;
    public static TraceLog Log { get; } = new(filePath: Path.Combine(DiagnosticDirectory, "desktop.jsonl"));
    public static Func<Task<RuntimeOptions>> CreateOptions { private get; set; } = null!;
    public static HostSession? Session { get; private set; }
    public static string TerminalOutput { get; private set; } = "";
    public static string Error { get; private set; } = "";
    public static bool IsClosed { get; private set; }
    public static bool IsStopping { get; private set; }
    public static bool IsInitializing { get; private set; }
    public static bool HasAttemptedStart { get; private set; }
    public static bool CanConfigure => Session is null && !IsClosed && !IsStopping && !IsInitializing;
    public static bool IsRunning => Session is not null && !IsClosed && !IsStopping;
    public static event Action? Changed;
    public static event Action<string>? NavigationRequested;
    public static void Navigate(string page) => NavigationRequested?.Invoke(page);

    public static async Task StartAsync()
    {
        if (!CanConfigure) return;
        var generation = ++_startGeneration;
        var initialization = _initialization = new(TaskCreationOptions.RunContinuationsAsynchronously);
        HasAttemptedStart = IsInitializing = true;
        Error = TerminalOutput = "";
        Changed?.Invoke();
        HostSession? session = null;
        try
        {
            var options = await CreateOptions();
            if (generation != _startGeneration || IsClosed) return;
            ThreadPool.GetMinThreads(out var workers, out var io);
            if (workers < 64) ThreadPool.SetMinThreads(64, Math.Max(io, 64));
            options.TraceFile = Path.Combine(DiagnosticDirectory, "desktop-runtime.jsonl");
            session = await Task.Run(() => new HostSession(options, Log));
            if (generation != _startGeneration || IsClosed)
            {
                await session.DisposeAsync();
                return;
            }
            Session = session;
            session.Runtime.BugChecked += SetMessage;
            IsInitializing = false;
            initialization.TrySetResult();
            var running = session.RunAsync();
            Changed?.Invoke();
            await running;
        }
        catch (OperationCanceledException) when (IsStopping || IsClosed) { }
        catch (Exception ex) { ReportError("启动或运行虚拟 Windows 会话", ex); }
        finally
        {
            IsInitializing = false;
            initialization.TrySetResult();
            if (session is not null && ReferenceEquals(Session, session) && !IsStopping) await StopAsync();
            Changed?.Invoke();
        }
    }

    public static void DrainOutput()
    {
        if (Session?.ReadOutput() is not { Length: > 0 } text) return;
        TerminalOutput += text;
        if (TerminalOutput.Length > 200_000) TerminalOutput = TerminalOutput[^160_000..];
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

    public static Task StopAsync()
    {
        if (_stop is not null) return _stop;
        if (Session is not { } session)
        {
            _startGeneration++;
            return _initialization?.Task ?? Task.CompletedTask;
        }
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
            _stop = null;
            IsStopping = false;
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
