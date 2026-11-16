using Microsoft.UI.Xaml;
using ImaginedNT.FullTrustApp.Hosting;

namespace ImaginedNT.FullTrustApp;

public partial class App : Application
{
    private Window? _window;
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

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new MainWindow();
        _window.Activate();
    }
}
