using ImaginedNT.AppShared.Settings;
using ImaginedNT.Core.Runtime;
using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.FullTrustApp.MockWindows;
using ImaginedNT.FullTrustApp.Pages;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Serilog;
using System.Diagnostics;
using YamlDotNet.Serialization;
using static System.Runtime.InteropServices.JavaScript.JSType;

namespace ImaginedNT.FullTrustApp;

public sealed partial class MainPage : Page
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(100) };
    private readonly Dictionary<string, Page> _pages;
    private bool _loaded;
    private int _ticks;
    private VirtualWindowsSession? _desktopWindow;
    private HostSession? _desktopSession;


    public MainPage()
    {
        InitializeComponent();
        _pages = new()
        {
            ["stations"] = new WindowStationsPage(),
            ["processes"] = new ProcessesPage(),
            ["objects"] = new ObjectsPage(),
            ["files"] = new FilesPage(),
            ["registry"] = new RegistryPage(),
            ["logs"] = new LogsPage(),
            ["events"] = new EtwEventsPage(),
            ["sandbox"] = new SandboxPage(),
            ["settings"] = new RuntimeSettingsPage()
        };
        AppRuntime.BugChecked += OnBugChecked;
        AppRuntime.Changed += UpdateHeader;
        AppRuntime.NavigationRequested += Navigate;
        _timer.Tick += OnTick;
        Navigation.SelectedItem = Navigation.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == "processes");
        UpdateHeader();
    }

    private async void OnLoaded(object sender, RoutedEventArgs args)
    {
        if (_loaded) return;
        _loaded = true;
        _timer.Start();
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
            await AppRuntime.StartAsync(null, null);
        }
        if (Debugger.IsAttached)
        {
            AppRuntime.SetMessage("调试器与 ImaginedNT 不兼容，请在不附加调试器的情况下运行。");
        }
    }

    private void Navigate(string page)
    {
        if (page == "desktop") { ShowDesktop(); return; }
        Navigation.SelectedItem = Navigation.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == page);
    }

    private void ShowDesktop()
    {
        if (_desktopWindow is null)
        {
            _desktopWindow = new VirtualWindowsSession();
            _desktopWindow.Closed += (_, _) => _desktopWindow = null;
        }
        _desktopWindow.Activate();
    }

    private void OnNavigationChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected)
        {
            PageHost.Content = _pages["settings"];
            AppRuntime.SetMessage("");
            _ = RefreshPageAsync();
            return;
        }
        if (args.SelectedItem is not NavigationViewItem item || _pages is null) return;
        if ((string)item.Tag == "desktop")
        {
            ShowDesktop();
            Navigation.SelectedItem = Navigation.MenuItems.OfType<NavigationViewItem>().First(i =>
                _pages.TryGetValue((string)i.Tag, out var page) && ReferenceEquals(page, PageHost.Content));
            return;
        }
        PageHost.Content = _pages[(string)item.Tag];
        AppRuntime.SetMessage("");
        _ = RefreshPageAsync();
    }

    private void OnTick(object? sender, object args)
    {
        try
        {
            RunningBadge.Style = (Style)Application.Current.Resources[_ticks % 2 == 0 ? "InformationalDotInfoBadgeStyle" : "AttentionDotInfoBadgeStyle"];
            AppRuntime.DrainOutput();
            if (++_ticks < 10) return;
            _ticks = 0;
            _ = RefreshPageAsync();
            AppRuntime.UpdateStatus();
        }
        catch (Exception ex) { AppRuntime.ReportError("刷新宿主界面", ex); }
    }

    private async Task RefreshPageAsync()
    {
        if (AppRuntime.IsClosed || AppRuntime.IsStopping) return;
        try
        {
            switch (PageHost.Content)
            {
                case ProcessesPage processes:
                    if (processes.IsAutoRefreshEnabled) processes.Refresh();
                    break;
                case WindowStationsPage stations: stations.Refresh(); break;
                case ObjectsPage objects: objects.Refresh(); break;
                case FilesPage files: await files.RefreshAsync(); break;
                case RegistryPage registry: await registry.RefreshAsync(); break;
                case LogsPage logs: logs.Refresh(); break;
                case EtwEventsPage events: events.Refresh(); break;
            }
        }
        catch (Exception ex) { AppRuntime.ReportError("读取运行时状态", ex); }
    }

    private void OnBugChecked(string message) => DispatcherQueue.TryEnqueue(() =>
    {
        if (!File.Exists(Path.Combine(AppRuntime.DiagnosticDirectory, "no-bsod-auto-exit")))
        {
            AppRuntime.Log.Error($"runtime bugcheck; closing host with exitCode=1: {message}");
            AppRuntime.Log.Flush();
            Environment.Exit(1);
        }
    });

    private void UpdateHeader()
    {
        StatusText.Text = AppRuntime.Status;
        PageError.Text = AppRuntime.Error;
        if (AppRuntime.Session is null) _desktopSession = null;
        if (!AppRuntime.IsStopping && !AppRuntime.IsClosed && AppRuntime.Session is { } session && !ReferenceEquals(_desktopSession, session))
        {
            _desktopSession = session;
            ShowDesktop();
        }
    }

    public async Task ShutdownAsync()
    {
        _timer.Stop();
        try { await AppRuntime.ShutdownAsync(); }
        finally
        {
            _desktopWindow?.Close();
            _desktopWindow = null;
            AppRuntime.BugChecked -= OnBugChecked;
            AppRuntime.Changed -= UpdateHeader;
            AppRuntime.NavigationRequested -= Navigate;
        }
    }
}
