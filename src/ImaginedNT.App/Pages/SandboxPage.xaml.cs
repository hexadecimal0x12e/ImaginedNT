using Windows.UI.Xaml.Controls;

namespace ImaginedNT.App.Pages;

public sealed partial class SandboxPage : Page
{
    public SandboxPage() => InitializeComponent();
    internal ContentControl ControlsControl => Controls;
    internal TextBox RootInputControl => RootInput;
    internal Button ChooseRootButtonControl => ChooseRootButton;
    internal ListView DriveListControl => DriveList;
    internal ComboBox DriveLetterInputControl => DriveLetterInput;
    internal Button AddDriveButtonControl => AddDriveButton;
    internal Button RemoveDriveButtonControl => RemoveDriveButton;
}
