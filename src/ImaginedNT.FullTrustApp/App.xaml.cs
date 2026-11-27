using ImaginedNT.AppShared.Settings;
using ImaginedNT.Core.Runtime;
using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.FullTrustApp.MockWindows;
using Microsoft.UI.Dispatching;
using Microsoft.UI.Xaml;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using Windows.UI.StartScreen;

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
        if (Program.IsPackaged())
        {
            var jumpList = await JumpList.LoadCurrentAsync();
            if (jumpList.Items.Count == 0)
            {
                var task = JumpListItem.CreateWithArguments("--no-auto-boot", "Start app but not start runtime");
                task.Description = "Start app but not start runtime";
                task.Logo = new Uri("ms-appx:///Assets/Tiles/AppIcon.png");
                jumpList.Items.Add(task);
                await jumpList.SaveAsync();
            }
        }
        _launched = true;
        AppDomain.CurrentDomain.ProcessExit += (_, _) => AppRuntime.Log.Flush();
        AppRuntime.BugChecked += OnBugChecked;
        AppRuntime.Changed += UpdateDesktop;
        bool autostart = !File.Exists(Path.Combine(AppRuntime.DiagnosticDirectory, "no-auto-boot")) && !Environment.GetCommandLineArgs().Contains("--no-auto-boot");
        if (autostart)
        {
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
        }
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


public static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        if (IsPackaged())
        {
            try
            {
                var options = new Microsoft.Windows.ApplicationModel.WindowsAppRuntime.DeploymentInitializeOptions()
                {
                    OnErrorShowUI = true
                };
                var deploymentResult = Microsoft.Windows.ApplicationModel.WindowsAppRuntime.DeploymentManager.Initialize(options);
                if (deploymentResult.Status != Microsoft.Windows.ApplicationModel.WindowsAppRuntime.DeploymentStatus.Ok)
                {
                    Environment.FailFast($"Cannot initialize Windows App SDK but application was packaged.", Marshal.GetExceptionForHR(deploymentResult.ExtendedError.HResult));
                }
            }
            catch (Exception ex)
            {
                Environment.FailFast($"Cannot initialize Windows App SDK but application was packaged.", ex);
            }
        }
        else
        {
            try
            {
                Microsoft.Windows.ApplicationModel.DynamicDependency.Bootstrap.Initialize(0x00020007);
            }
            catch (Exception ex)
            {
                //ignore, worker mode
                //Environment.FailFast($"Cannot initialize Windows App SDK", ex);
            }
        }
        XamlGeneratedProgram.XamlGeneratedMain();
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int GetPackageFullName(IntPtr hProcess, ref int packageFullNameLength, StringBuilder packageFullName);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int GetPackageFamilyName(IntPtr hProcess, ref int packageFamilyNameLength, StringBuilder packageFamilyName);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetCurrentProcess();

    private const int APPMODEL_ERROR_NO_PACKAGE = 15700;

    public static bool IsPackaged()
    {
        try
        {
            IntPtr h = GetCurrentProcess();
            int length = 0;
            int rc = GetPackageFullName(h, ref length, null);
            if (rc == APPMODEL_ERROR_NO_PACKAGE)
                return false;
            if (length <= 0)
                return false;

            var sb = new StringBuilder(length);
            rc = GetPackageFullName(h, ref length, sb);
            return rc == 0 && sb.Length > 0;
        }
        catch
        {
            return false;
        }
    }
}