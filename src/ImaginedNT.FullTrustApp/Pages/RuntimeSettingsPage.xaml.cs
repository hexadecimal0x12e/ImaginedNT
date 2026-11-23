using ImaginedNT.AppShared.Views;
using ImaginedNT.FullTrustApp.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace ImaginedNT.FullTrustApp.Pages;

public sealed partial class RuntimeSettingsPage : Page
{
    private readonly RuntimeSettingsView _view;

    public RuntimeSettingsPage()
    {
        InitializeComponent();
        _view = new RuntimeSettingsView(AppRuntime.Settings, AppRuntime.Log,
            AppRuntime.GetDrivePaths, () => AppRuntime.Navigate("sandbox"));
        SettingsHost.Content = _view;
    }

    private void OnLoaded(object sender, RoutedEventArgs args) => _view.RefreshSandbox();
}
