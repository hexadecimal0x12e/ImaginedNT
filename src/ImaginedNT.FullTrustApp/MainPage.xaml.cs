using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.FullTrustApp.Pages;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace ImaginedNT.FullTrustApp;

public sealed partial class MainPage : Page
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(100) };
    private readonly Dictionary<string, Page> _pages;
    private bool _loaded;
    private int _ticks;
    private string? _pendingPage;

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
        AppRuntime.Changed += UpdateHeader;
        AppRuntime.NavigationRequested += Navigate;
        _timer.Tick += OnTick;
        Navigation.SelectedItem = Navigation.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == "processes");
        UpdateHeader();
    }

    private void OnLoaded(object sender, RoutedEventArgs args)
    {
        if (_loaded) return;
        _loaded = true;
        _timer.Start();
        if (_pendingPage is { } page)
        {
            _pendingPage = null;
            Navigate(page);
        }
    }

    private void Navigate(string page)
    {
        if (page == "desktop") { ((App)Application.Current).ShowDesktop(); return; }
        if (!_loaded)
        {
            _pendingPage = page;
            return;
        }
        Navigation.SelectedItem = page == "settings" ? Navigation.SettingsItem :
            NavigationItems().First(i => (string)i.Tag == page);
    }

    private IEnumerable<NavigationViewItem> NavigationItems() =>
        Navigation.MenuItems.Concat(Navigation.FooterMenuItems).OfType<NavigationViewItem>();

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
            ((App)Application.Current).ShowDesktop();
            Navigation.SelectedItem = ReferenceEquals(PageHost.Content, _pages["settings"]) ? Navigation.SettingsItem :
                NavigationItems().First(i =>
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

    private void UpdateHeader()
    {
        StatusText.Text = AppRuntime.Status;
        PageError.Text = AppRuntime.Error;
    }

    internal void Detach()
    {
        _timer.Stop();
        AppRuntime.Changed -= UpdateHeader;
        AppRuntime.NavigationRequested -= Navigate;
    }
}
