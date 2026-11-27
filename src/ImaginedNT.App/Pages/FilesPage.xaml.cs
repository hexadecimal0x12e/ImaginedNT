using Windows.UI.Xaml.Controls;

namespace ImaginedNT.App.Pages;

public sealed partial class FilesPage : Page
{
    public FilesPage() => InitializeComponent();
    internal Button UpButtonControl => UpButton;
    internal Button GoButtonControl => GoButton;
    internal TextBox PathInputControl => PathInput;
    internal TextBlock SandboxPathTextControl => SandboxPathText;
    internal ListView FileListControl => FileList;
    internal TextBox FilePreviewControl => FilePreview;
}
