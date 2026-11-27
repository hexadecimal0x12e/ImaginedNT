using Windows.UI.Xaml.Controls;

namespace ImaginedNT.App.Pages;

public sealed partial class ProcessesPage : Page
{
    public ProcessesPage() => InitializeComponent();
    internal ListView ProcessListControl => ProcessList;
    internal TextBox ProcessDetailsControl => ProcessDetails;
}
