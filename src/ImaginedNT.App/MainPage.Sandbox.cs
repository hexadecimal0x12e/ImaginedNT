using ImaginedNT.FullTrustApp.Hosting;
using Windows.Storage;
using Windows.Storage.AccessCache;
using Windows.Storage.Pickers;
using Windows.UI.Xaml;

namespace ImaginedNT.App;

public sealed partial class MainPage
{
    private bool _choosingImage;
    private readonly VirtualDiskFileAccess _diskAccess;
    private Task? _restoreImages;

    private static string ImageToken(char letter) => $"SandboxImage{letter}";

    private Task RestoreImagesAsync() => _restoreImages ??= RestoreImagesCoreAsync();

    private async Task RestoreImagesCoreAsync()
    {
        var access = StorageApplicationPermissions.FutureAccessList;
        for (var letter = 'A'; letter <= 'Z' && !_closed; letter++)
        {
            var token = ImageToken(letter);
            if (!access.ContainsItem(token)) continue;
            try
            {
                var file = await access.GetFileAsync(token);
                var image = await OpenImageAsync(file, letter);
                if (_closed) { image.Dispose(); return; }
                _diskAccess.Mount(letter, image)?.Dispose();
                if (letter != 'C') _drives[letter] = _diskAccess.DriveRoot(letter);
                _log.Info($"sandbox image restored: {letter}: -> {image.Name}");
            }
            catch (Exception ex) { ReportError($"恢复 {letter}: 磁盘镜像", ex); }
        }
        if (!_closed) UpdateSandboxSettings();
    }

    private async Task<VirtualDiskFileAccess.Image> OpenImageAsync(StorageFile file, char letter)
    {
        var identity = string.IsNullOrEmpty(file.Path) ? file.Name + "|" + file.DateCreated.UtcDateTime.Ticks : file.Path;
        for (var drive = 'A'; drive <= 'Z'; drive++)
            if (_diskAccess.GetImage(drive) is { } mounted &&
                string.Equals(mounted.Identity, identity, StringComparison.OrdinalIgnoreCase))
                throw new IOException($"此镜像已挂载到 {drive}:。");

        var randomAccess = await file.OpenAsync(FileAccessMode.ReadWrite);
        Stream stream;
        try { stream = randomAccess.AsStream(); }
        catch { randomAccess.Dispose(); throw; }
        return await Task.Run(() => VirtualDiskFileAccess.OpenImage(stream, file.Name, identity, letter == 'C'));
    }

    private void UpdateSandboxSettings()
    {
        SandboxRootInput.Text = _diskAccess.GetImage('C')?.Name ?? "";
        DriveList.ItemsSource = _drives.Keys.Order().Select(d => $"{d}:\\ → {_diskAccess.GetImage(d)?.Name}").ToArray();
        DriveLetterInput.ItemsSource = Enumerable.Range('A', 26).Select(c => (char)c)
            .Where(c => c != 'C' && !_drives.ContainsKey(c)).Select(c => c.ToString()).ToArray();
        DriveLetterInput.SelectedIndex = DriveLetterInput.Items.Count > 0 ? 0 : -1;
        SandboxPathText.Text = _diskAccess.GetImage('C') is { } image ? $"C:\\ → {image.Name}" : "请为 C: 选择磁盘镜像";
    }

    private async void OnChooseSandboxRootClicked(object sender, RoutedEventArgs args) => await ChooseDriveImageAsync('C');

    private async void OnAddDriveClicked(object sender, RoutedEventArgs args)
    {
        if (DriveLetterInput.SelectedItem is string letter) await ChooseDriveImageAsync(letter[0]);
    }

    private async Task ChooseDriveImageAsync(char letter)
    {
        if (_closed || _choosingImage || !AppRuntime.CanConfigure) return;
        _choosingImage = true;
        SandboxControls.IsEnabled = false;
        try
        {
            await RestoreImagesAsync();
            if (_closed) return;
            var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.ComputerFolder };
            picker.FileTypeFilter.Add(".vhd");
            picker.FileTypeFilter.Add(".vhdx");
            var file = await picker.PickSingleFileAsync();
            if (file is null || _closed) return;
            var image = await OpenImageAsync(file, letter);
            VirtualDiskFileAccess.Image? previous;
            try
            {
                if (_closed) throw new OperationCanceledException();
                StorageApplicationPermissions.FutureAccessList.AddOrReplace(ImageToken(letter), file);
                previous = _diskAccess.Mount(letter, image);
            }
            catch
            {
                image.Dispose();
                throw;
            }

            if (letter != 'C') _drives[letter] = _diskAccess.DriveRoot(letter);
            UpdateSandboxSettings();
            PageError.Text = "";
            _log.Info($"sandbox image mounted: {letter}: -> {image.Name}");
            previous?.Dispose();
        }
        catch (OperationCanceledException) when (_closed) { }
        catch (Exception ex) { ReportError("挂载磁盘镜像", ex); }
        finally
        {
            _choosingImage = false;
            SandboxControls.IsEnabled = !_closed && AppRuntime.CanConfigure;
        }
    }

    private void OnRemoveDriveClicked(object sender, RoutedEventArgs args)
    {
        if (_closed || _choosingImage ||
            !AppRuntime.CanConfigure || DriveList.SelectedItem is not string selected) return;
        var letter = selected[0];
        _choosingImage = true;
        try
        {
            if (_closed) return;
            StorageApplicationPermissions.FutureAccessList.Remove(ImageToken(letter));
            _drives.Remove(letter);
            _diskAccess.Unmount(letter);
            UpdateSandboxSettings();
            PageError.Text = "";
            _log.Info($"sandbox image unmounted: {letter}:");
        }
        catch (Exception ex) { ReportError("卸载磁盘镜像", ex); }
        finally { _choosingImage = false; }
    }
}
