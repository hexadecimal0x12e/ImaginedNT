using Windows.ApplicationModel;
using Windows.ApplicationModel.Activation;
using Windows.Storage;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Core;
using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.App.MockWindows;

namespace ImaginedNT.App;

public sealed partial class App : Application
{
    internal MainPage? MainPage { get; private set; }

    public App()
    {
        ImaginedNT.Core.Io.HostFileSystem.SetDirectAccessRoots(Package.Current.InstalledLocation.Path,
            ApplicationData.Current.LocalFolder.Path, ApplicationData.Current.TemporaryFolder.Path);
        ImaginedNT.Core.Io.HostFileSystem.UseAppContainerApis = true;
        ImaginedNT.Core.Io.HostFileSystem.NativeCacheDirectory = Path.Combine(ApplicationData.Current.TemporaryFolder.Path, "native-files");
        InitializeComponent();
        Suspending += OnSuspending;
        RequiresPointerMode = ApplicationRequiresPointerMode.WhenRequested;
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        if (Window.Current.Content is not Frame)
        {
            var frame = new Frame();
            Window.Current.Content = frame;
            frame.Navigate(typeof(MainPage));
            MainPage = (MainPage)frame.Content;
            AppRuntime.CreateOptions = MainPage.CreateDesktopOptionsAsync;
            var navigation = SystemNavigationManager.GetForCurrentView();
            frame.Navigated += (_, _) => navigation.AppViewBackButtonVisibility = frame.CanGoBack
                ? AppViewBackButtonVisibility.Visible : AppViewBackButtonVisibility.Collapsed;
            navigation.BackRequested += (_, e) =>
            {
                if (!frame.CanGoBack || e.Handled) return;
                e.Handled = true;
                frame.GoBack();
            };
            Window.Current.Closed += async (_, _) => await MainPage.ShutdownAsync();
            frame.Navigate(typeof(VirtualWindowsSession));
        }
        Window.Current.Activate();
    }

    private async void OnSuspending(object sender, SuspendingEventArgs args)
    {
        var deferral = args.SuspendingOperation.GetDeferral();
        try
        {
            if (MainPage is not null) await AppRuntime.StopAsync();
        }
        finally
        {
            deferral.Complete();
        }
    }
}
