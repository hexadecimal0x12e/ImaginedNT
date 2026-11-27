using Windows.UI.Xaml.Controls;

namespace ImaginedNT.App.Pages;

public sealed partial class RegistryPage : Page
{
    public RegistryPage() => InitializeComponent();
    internal ComboBox RootControl => Root;
    internal Button UpButtonControl => UpButton;
    internal Button GoButtonControl => GoButton;
    internal TextBox PathInputControl => PathInput;
    internal ListView KeysControl => Keys;
    internal TextBlock ValueHeaderControl => ValueHeader;
    internal ListView ValuesControl => Values;
}
