using Windows.UI.Xaml.Controls;

namespace ImaginedNT.App.Pages;

public sealed partial class LogsPage : Page
{
    public LogsPage() => InitializeComponent();
    internal ListView LogListControl => LogList;
}
