using System.Diagnostics;
using ImaginedNT.AppShared.Settings;
using ImaginedNT.Core.Runtime;
using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.FullTrustApp.MockWindows;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;

namespace ImaginedNT.FullTrustApp;

public partial class App : Application
{
    private MainWindow? _window;
    private VirtualWindowsSession? _desktopWindow;
    private HostSession? _desktopSession;
    private readonly DispatcherQueue _dispatcher = DispatcherQueue.GetForCurrentThread();
    private bool _launched;
    private bool _mainWindowShown;
    private bool _shuttingDown;
    private bool _shutdownComplete;
    internal Window? MainWindow => _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) => AppRuntime.ReportUnhandled("XAML", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex) AppRuntime.ReportUnhandled($"AppDomain terminating={e.IsTerminating}", ex);
        };
        TaskScheduler.UnobservedTaskException += (_, e) => AppRuntime.ReportUnhandled("unobserved task", e.Exception);
    }

    protected override async void OnLaunched(LaunchActivatedEventArgs args)
    {
        if (_shuttingDown) return;
        if (_launched) return;
        _launched = true;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => AppRuntime.Log.Flush();
        AppRuntime.BugChecked += OnBugChecked;
        AppRuntime.Changed += UpdateDesktop;
        bool autostart = !File.Exists(Path.Combine(AppRuntime.DiagnosticDirectory, "no-auto-boot"));
        try
        {
            var data = Microsoft.Windows.Storage.ApplicationData.GetDefault().LocalPath;
            Directory.CreateDirectory(data);
            var option = new RuntimeSettings(Path.Combine(data, "runtime-settings.json"), new Core.Diagnostics.TraceLog(), () => new RuntimeOptions
            {
                TerminationMode = ProcessTerminationMode.ThreadExit,
                TraceFile = Path.Combine(data, "runtime.jsonl"),
                CopyrightText = "Powered by ImaginedNT NT Simulator"
            });
            option.Load();
            autostart = option.Options.ExecuteImage;
        }
        catch { }
        if (autostart && !Debugger.IsAttached)
        {
            ShowDesktop();
            _ = Task.Run(AppRuntime.StartAsync);
        }
        else
        {
            ShowMainWindow();
        }
        if (Debugger.IsAttached)
        {
            AppRuntime.SetMessage("调试器与 ImaginedNT 不兼容，请在不附加调试器的情况下运行。");
        }
    }

    internal void ShowMainWindow(string? page = null)
    {
        if (_shuttingDown) return;
        if (_window is null)
        {
            _mainWindowShown = true;
            _window = new MainWindow();
            TrackWindow(_window, () => _window = null);
        }
        if (page is not null) AppRuntime.Navigate(page);
        _window.Activate();
    }

    internal void ShowDesktop()
    {
        if (_shuttingDown) return;
        if (_desktopWindow is null)
        {
            _desktopWindow = new VirtualWindowsSession(!_mainWindowShown);
            TrackWindow(_desktopWindow, () => _desktopWindow = null);
        }
        _desktopWindow.Activate();
    }

    private void UpdateDesktop()
    {
        if (!_dispatcher.HasThreadAccess)
        {
            _dispatcher.TryEnqueue(UpdateDesktop);
            return;
        }

        if (AppRuntime.Session is null) _desktopSession = null;
        if (!AppRuntime.IsRunning || AppRuntime.Session is not { } session || ReferenceEquals(_desktopSession, session)) return;
        _desktopSession = session;
        ShowDesktop();
    }

    private void TrackWindow(Window window, Action release)
    {
        window.Closed += (_, _) => release();
        window.AppWindow.Closing += async (_, args) =>
        {
            if (_shutdownComplete || (_window is not null && _desktopWindow is not null)) return;
            args.Cancel = true;
            await ExitAsync();
        };
    }

    internal async Task ExitAsync()
    {
        if (_shuttingDown) return;
        _shuttingDown = true;
        try { await AppRuntime.ShutdownAsync(); }
        finally
        {
            _shutdownComplete = true;
            _desktopWindow?.Close();
            _window?.Close();
        }
    }

    private void OnBugChecked(string message) => _dispatcher.TryEnqueue(() =>
    {
        if (!File.Exists(Path.Combine(AppRuntime.DiagnosticDirectory, "no-bsod-auto-exit")))
        {
            AppRuntime.Log.Error($"runtime bugcheck; closing host with exitCode=1: {message}");
            AppRuntime.Log.Flush();
#if DEBUG
            Environment.Exit(1);
#endif
        }
    });
}
