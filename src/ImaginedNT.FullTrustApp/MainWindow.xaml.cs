using Microsoft.UI.Xaml;

namespace ImaginedNT.FullTrustApp;

public sealed partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.SetIcon(Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico"));
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1280, 900));
        RootFrame.Navigate(typeof(MainPage));
        if (RootFrame.Content is MainPage page) Closed += (_, _) => page.Detach();
    }
}
