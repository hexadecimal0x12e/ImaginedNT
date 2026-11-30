using ImaginedNT.FullTrustApp.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;
using ImaginedNT.Core.Io;
using ImaginedNT.AppShared.Views;
using CommunityToolkit.WinUI.Controls;

namespace ImaginedNT.FullTrustApp.Pages;

public sealed partial class SandboxPage : Page
{
    private sealed class DriveDraft(char letter, string kind, string path, string root)
    {
        public char Letter { get; } = letter;
        public string Kind { get; set; } = kind;
        public string Path { get; set; } = path;
        public string Root { get; set; } = root;
        public SettingsExpander Expander { get; } = new() { Header = kind switch { "image" => "VHDX", "yaml" => "YAML 定义", "folder" => "文件夹", _ => kind } + (letter == 'C' ? "根卷" : "卷") + $" {letter}:\\", IsExpanded = false };
        public Func<VirtualDriveOptions> ReadVolume { get; set; } = null!;
    }

    private readonly Dictionary<char, DriveDraft> _drives = new();

    public SandboxPage()
    {
        InitializeComponent();
        foreach (var d in AppRuntime.GetDrivePaths().OrderBy(p => p.Key))
        {
            var kind = AppRuntime.DriveImages.ContainsKey(d.Key) ? "image" : AppRuntime.DriveYaml.ContainsKey(d.Key) ? "yaml" : "folder";
            AddDrive(d.Key, kind, AppRuntime.DriveImages.GetValueOrDefault(d.Key) ?? AppRuntime.DriveYaml.GetValueOrDefault(d.Key) ?? d.Value, d.Value);
        }
        UpdateDriveControls();
    }

    private void OnLoaded(object sender, RoutedEventArgs args)
    {
        AppRuntime.Changed += UpdateState;
        UpdateState();
    }

    private void OnUnloaded(object sender, RoutedEventArgs args) => AppRuntime.Changed -= UpdateState;

    private void UpdateState()
    {
        SandboxControls.IsEnabled = AppRuntime.CanConfigure;
        AddDriveButtons.IsEnabled = DriveLetterInput.SelectedIndex >= 0;
    }

    private void UpdateDriveControls()
    {
        DrivePanels.Children.Clear();
        foreach (var d in _drives.Values.OrderBy(d => d.Letter)) DrivePanels.Children.Add(d.Expander);
        DriveLetterInput.ItemsSource = Enumerable.Range('A', 26).Select(c => (char)c)
            .Where(c => !_drives.ContainsKey(c)).Select(c => c.ToString()).ToArray();
        DriveLetterInput.SelectedIndex = DriveLetterInput.Items.Count == 0 ? -1 : 0;
        UpdateState();
    }

    private void AddDrive(char letter, string kind, string path, string root)
    {
        var d = new DriveDraft(letter, kind, path, root);
        d.Expander.Description = path;
        var sources = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        foreach (var source in new[] { ("folder", "选择文件夹…"), ("yaml", "选择 YAML 定义…"), ("image", "选择 VHDX…") })
        {
            var button = new Button { Content = source.Item2 };
            button.Click += async (_, _) => await ConfigureDriveAsync(letter, source.Item1);
            sources.Children.Add(button);
        }
        d.Expander.Items.Add(new SettingsCard { Header = "变更卷来源", Content = sources });
        var volume = AppRuntime.Settings.Options.Drives.GetValueOrDefault(letter)
            ?? (kind == "yaml" ? DriveMapTable.Load(path).Options : new VirtualDriveOptions(root));
        var editor = RuntimeSettingsView.CreateVolumeEditor(volume, out var read);
        d.ReadVolume = read;
        while (editor.Children.Count > 0)
        {
            var child = editor.Children[0];
            editor.Children.RemoveAt(0);
            d.Expander.Items.Add(child);
        }
        if (letter != 'C')
        {
            var remove = new Button { Content = "移除驱动器" };
            remove.Click += (_, _) =>
            {
                if (!AppRuntime.CanConfigure) return;
                _drives.Remove(letter);
                UpdateDriveControls();
            };
            d.Expander.Items.Add(new SettingsCard { Header = "移除驱动器", Content = remove });
        }
        _drives[letter] = d;
    }

    private void OnSaveConfigClicked(object sender, RoutedEventArgs args)
    {
        if (!AppRuntime.CanConfigure) { AppRuntime.SetMessage("请先停止来宾。"); return; }
        try
        {
            var options = AppRuntime.Settings.Clone();
            options.Drives.Clear();
            foreach (var d in _drives.Values)
                options.Drives[d.Letter] = d.ReadVolume() with { HostDirectory = d.Root, MapTablePath = d.Kind == "yaml" ? d.Path : null };
            AppRuntime.Settings.Save(options);
            AppRuntime.Drives.Clear();
            AppRuntime.DriveYaml.Clear();
            AppRuntime.DriveImages.Clear();
            foreach (var d in _drives.Values)
            {
                if (d.Kind == "image") AppRuntime.DriveImages[d.Letter] = d.Path;
                else
                {
                    if (d.Letter == 'C') AppRuntime.SandboxRoot = d.Root;
                    else AppRuntime.Drives[d.Letter] = d.Root;
                    if (d.Kind == "yaml") AppRuntime.DriveYaml[d.Letter] = d.Path;
                }
            }
            AppRuntime.SaveConfig();
        }
        catch (Exception ex) { AppRuntime.ReportError("保存配置", ex); }
    }

    private async void OnAddDriveClicked(object sender, RoutedEventArgs args)
    {
        if (DriveLetterInput.SelectedItem is string letter && sender is Button button)
            await ConfigureDriveAsync(letter[0], button.Tag as string ?? "image");
    }

    private async Task ConfigureDriveAsync(char letter, string kind)
    {
        if (!AppRuntime.CanConfigure) return;
        try
        {
            string? path;
            if (kind == "folder") path = await PickFolderAsync();
            else
            {
                var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.ComputerFolder };
                picker.FileTypeFilter.Add(kind == "yaml" ? ".yaml" : ".vhdx");
                if (kind == "yaml") picker.FileTypeFilter.Add(".yml");
                InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(((App)Application.Current).MainWindow!));
                path = (await picker.PickSingleFileAsync())?.Path;
            }
            if (path is null || !AppRuntime.CanConfigure) return;
            path = Path.GetFullPath(path);
            var root = kind == "yaml" ? DriveMapTable.Load(path).Options.HostDirectory : path;
            if (_drives.TryGetValue(letter, out var d))
            {
                d.Kind = kind;
                d.Path = path;
                d.Root = root;
                d.Expander.Description = path;
            }
            else AddDrive(letter, kind, path, root);
            UpdateDriveControls();
        }
        catch (Exception ex) { AppRuntime.ReportError($"配置虚拟驱动器 {letter}:", ex); }
    }

    private async void OnOpenSandboxClicked(object sender, RoutedEventArgs args)
    {
        try
        {
            var d = _drives['C'];
            if (d.Kind == "image") await Windows.System.Launcher.LaunchFileAsync(await StorageFile.GetFileFromPathAsync(d.Path));
            else await Windows.System.Launcher.LaunchFolderAsync(await StorageFolder.GetFolderFromPathAsync(d.Root));
        }
        catch (Exception ex) { AppRuntime.ReportError("打开沙盒目录", ex); }
    }

    private static async Task<string?> PickFolderAsync()
    {
        var picker = new FolderPicker { SuggestedStartLocation = PickerLocationId.ComputerFolder };
        picker.FileTypeFilter.Add("*");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(((App)Application.Current).MainWindow!));
        return (await picker.PickSingleFolderAsync())?.Path;
    }

    private async void OnExportLocalStateClicked(object sender, RoutedEventArgs args)
    {
        try
        {
            var destination = await PickFolderAsync();
            if (destination is null) return;

            var source = Path.GetFullPath(AppRuntime.DiagnosticDirectory);
            destination = Path.GetFullPath(destination);
            if (IsSameOrDescendantPath(destination, source))
            {
                AppRuntime.SetMessage("目标文件夹不能是 LocalState 或其子文件夹。");
                return;
            }

            ExportLocalStateButton.IsEnabled = false;
            var sourceFolder = await StorageFolder.GetFolderFromPathAsync(source);
            var (filesCopied, foldersCopied, failures) = await CopyFolderContentsAsync(sourceFolder, destination);

            if (failures.Count == 0)
            {
                AppRuntime.SetMessage($"LocalState 导出完成：已复制 {filesCopied} 个文件和 {foldersCopied} 个文件夹。");
                AppRuntime.Log.Info($"LocalState exported: source={source}, destination={destination}, files={filesCopied}, folders={foldersCopied}");
            }
            else
            {
                foreach (var failure in failures) AppRuntime.Log.Error($"LocalState export item failed: {failure}");
                AppRuntime.SetMessage($"LocalState 部分导出完成：已复制 {filesCopied} 个文件和 {foldersCopied} 个文件夹，{failures.Count} 项失败。");
            }
        }
        catch (Exception ex) { AppRuntime.ReportError("导出 LocalState", ex); }
        finally { ExportLocalStateButton.IsEnabled = true; }
    }

    private static async Task<(int FilesCopied, int FoldersCopied, List<string> Failures)> CopyFolderContentsAsync(
        StorageFolder source, string destination)
    {
        Directory.CreateDirectory(destination);
        var filesCopied = 0;
        var foldersCopied = 0;
        var failures = new List<string>();

        foreach (var file in await source.GetFilesAsync())
        {
            var targetPath = Path.Combine(destination, file.Name);
            try
            {
                await using var input = await file.OpenStreamForReadAsync();
                await using var output = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None);
                await input.CopyToAsync(output);
                filesCopied++;
            }
            catch (Exception ex)
            {
                failures.Add($"{file.Path}: {ex.Message}");
            }
        }

        foreach (var folder in await source.GetFoldersAsync())
        {
            var targetPath = Path.Combine(destination, folder.Name);
            try
            {
                Directory.CreateDirectory(targetPath);
                foldersCopied++;
                var result = await CopyFolderContentsAsync(folder, targetPath);
                filesCopied += result.FilesCopied;
                foldersCopied += result.FoldersCopied;
                failures.AddRange(result.Failures);
            }
            catch (Exception ex)
            {
                failures.Add($"{folder.Path}: {ex.Message}");
            }
        }

        return (filesCopied, foldersCopied, failures);
    }

    private static bool IsSameOrDescendantPath(string candidate, string parent)
    {
        var parentWithSeparator = Path.TrimEndingDirectorySeparator(parent) + Path.DirectorySeparatorChar;
        return candidate.Equals(parent, StringComparison.OrdinalIgnoreCase) ||
            candidate.StartsWith(parentWithSeparator, StringComparison.OrdinalIgnoreCase);
    }
}
