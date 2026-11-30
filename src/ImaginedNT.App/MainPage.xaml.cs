using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.App.MockWindows;
using ImaginedNT.AppShared.Settings;
using ImaginedNT.AppShared.Views;
using ImaginedNT.AppShared;
using ImaginedNT.Core.Io;
using System.Text;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Runtime;
using Windows.Storage;
using Windows.System;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Input;
using ImaginedNT.App.Pages;

namespace ImaginedNT.App;

public sealed partial class MainPage : Page
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private readonly string _sandboxRoot;
    private readonly Dictionary<char, string> _drives = new();
    private readonly TraceLog _log = new(filePath: Path.Combine(ApplicationData.Current.LocalFolder.Path, "app.jsonl"));
    private readonly RuntimeSettings _runtimeSettings;
    private readonly RuntimeSettingsView _runtimeSettingsView;
    private readonly Dictionary<string, Page> _managerPages;
    private ProcessesPage ProcessView => (ProcessesPage)_managerPages["processes"];
    private FilesPage FileView => (FilesPage)_managerPages["files"];
    private RegistryPage RegistryView => (RegistryPage)_managerPages["registry"];
    private SandboxPage SandboxView => (SandboxPage)_managerPages["sandbox"];
    private LogsPage LogsView => (LogsPage)_managerPages["logs"];
    private ListView ProcessList => ProcessView.ProcessListControl;
    private TextBox ProcessDetails => ProcessView.ProcessDetailsControl;
    private TextBox FilePathInput => FileView.PathInputControl;
    private TextBlock SandboxPathText => FileView.SandboxPathTextControl;
    private ListView FileList => FileView.FileListControl;
    private TextBox FilePreview => FileView.FilePreviewControl;
    private ComboBox RegistryRoot => RegistryView.RootControl;
    private TextBox RegistryPathInput => RegistryView.PathInputControl;
    private ListView RegistryKeys => RegistryView.KeysControl;
    private ListView RegistryValues => RegistryView.ValuesControl;
    private TextBlock RegistryValueHeader => RegistryView.ValueHeaderControl;
    private ContentControl SandboxControls => SandboxView.ControlsControl;
    private TextBox SandboxRootInput => SandboxView.RootInputControl;
    private ListView DriveList => SandboxView.DriveListControl;
    private ComboBox DriveLetterInput => SandboxView.DriveLetterInputControl;
    private ListView LogsPage => LogsView.LogListControl;
    private ImaginedProcess[] _processes = [];
    private FileEntry[] _files = [];
    private string _filePath = "C:\\";
    private string _registryPath = "HKEY_CURRENT_USER";
    private string _page = "processes";
    private bool _loaded;
    private bool _refreshing;
    private bool _closed;

    public MainPage()
    {
        _diskAccess = new(Path.Combine(ApplicationData.Current.LocalFolder.Path, "virtual-disks"));
        _sandboxRoot = _diskAccess.DriveRoot('C');
        HostFileSystem.GrantedAccess = _diskAccess;
        InitializeComponent();
        NavigationCacheMode = Windows.UI.Xaml.Navigation.NavigationCacheMode.Required;
        _runtimeSettings = new RuntimeSettings(Path.Combine(ApplicationData.Current.LocalFolder.Path, "runtime-settings.json"), _log);
        _runtimeSettings.Load();
        _runtimeSettingsView = new RuntimeSettingsView(_runtimeSettings, _log,
            () => _drives.Append(new KeyValuePair<char, string>('C', _sandboxRoot)).ToDictionary(d => d.Key, d => d.Value),
            () => Navigation.SelectedItem = Navigation.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == "sandbox"));
        _managerPages = new()
        {
            ["processes"] = new ProcessesPage(),
            ["files"] = new FilesPage(),
            ["registry"] = new RegistryPage(),
            ["sandbox"] = new SandboxPage(),
            ["logs"] = new LogsPage(),
            ["stations"] = new WindowStationsPage(),
            ["objects"] = new ObjectsPage(),
            ["events"] = new EtwEventsPage()
        };
        SandboxView.ChooseRootButtonControl.Click += OnChooseSandboxRootClicked;
        SandboxView.AddDriveButtonControl.Click += OnAddDriveClicked;
        SandboxView.RemoveDriveButtonControl.Click += OnRemoveDriveClicked;
        FileView.UpButtonControl.Click += OnFileUpClicked;
        FileView.GoButtonControl.Click += OnFileGoClicked;
        FilePathInput.KeyDown += OnFilePathKeyDown;
        FileList.DoubleTapped += OnFileOpened;
        FileList.SelectionChanged += OnFileSelected;
        RegistryView.UpButtonControl.Click += OnRegistryUpClicked;
        RegistryView.GoButtonControl.Click += OnRegistryGoClicked;
        RegistryRoot.SelectionChanged += OnRegistryRootChanged;
        RegistryPathInput.KeyDown += OnRegistryPathKeyDown;
        RegistryKeys.DoubleTapped += OnRegistryKeyOpened;
        ProcessList.SelectionChanged += OnProcessSelected;
        AppRuntime.NavigationRequested += Navigate;
        _timer.Tick += OnTick;
        Navigation.SelectedItem = Navigation.MenuItems[0];
        UpdateSandboxSettings();
    }

    internal async Task<RuntimeOptions> CreateDesktopOptionsAsync()
    {
        if (_choosingImage) throw new InvalidOperationException("请先完成磁盘镜像配置。");
        await RestoreImagesAsync();
        if (_closed) throw new OperationCanceledException();
        var image = _diskAccess.GetImage('C') ?? throw new InvalidOperationException("请为 C: 选择磁盘镜像。");
        var options = _runtimeSettings.CreateOptions(_sandboxRoot, _drives);
        if (image.HasWindows)
        {
            options.WindowsInstallationRoot = _sandboxRoot;
            var key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                Encoding.UTF8.GetBytes(image.Identity.ToUpperInvariant())))[..16];
            options.RegistryOverlayRoot ??= Path.Combine(AppRuntime.DiagnosticDirectory, "Windows", key, "registry");
        }
        return options;
    }

    internal void OpenRuntimeSettings() => Navigation.SelectedItem = Navigation.SettingsItem;

    private async void OnLoaded(object sender, RoutedEventArgs args)
    {
        if (_closed) return;
        _loaded = true;
        _timer.Start();
        UpdateStatus();
        await RefreshPageAsync();
    }

    private void OnUnloaded(object sender, RoutedEventArgs args)
    {
        _loaded = false;
        _timer.Stop();
    }

    public async Task ShutdownAsync()
    {
        if (_closed) return;
        _closed = true;
        _timer.Stop();
        AppRuntime.NavigationRequested -= Navigate;
        try
        {
            await AppRuntime.ShutdownAsync();
            if (_restoreImages is not null) await _restoreImages;
        }
        catch (Exception ex) { _log.Error($"session cleanup failed: {ex}"); }
        finally
        {
            try { _diskAccess.Dispose(); }
            catch (Exception ex) { _log.Error($"virtual disk cleanup failed: {ex}"); }
            finally
            {
                HostFileSystem.GrantedAccess = null;
                _log.Dispose();
            }
        }
    }

    private async void OnTick(object? sender, object args)
    {
        AppRuntime.DrainOutput();
        UpdateStatus();
        await RefreshPageAsync();
    }

    private void UpdateStatus()
    {
        var runtime = AppRuntime.Session?.Runtime;
        var processes = runtime?.Processes ?? [];
        var state = AppRuntime.IsStopping ? "正在停止会话" : AppRuntime.IsInitializing ? "正在初始化会话"
            : AppRuntime.IsRunning ? "会话运行中" : "会话未启动";
        SandboxControls.IsEnabled = !_choosingImage && AppRuntime.CanConfigure;
        RuntimeStatus.Text = $"{state}　·　进程 {processes.Count(p => p.ExitCode is null)}/{processes.Count}　·　托管 API {runtime?.Apis.Count ?? 0}";
    }

    private async void OnNavigationChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected) { SelectPage("settings"); return; }
        if (args.SelectedItem is not NavigationViewItem item) return;
        if ((string)item.Tag == "desktop")
        {
            Navigation.SelectedItem = Navigation.MenuItems.OfType<NavigationViewItem>().First(i => (string)i.Tag == _page);
            Frame.Navigate(typeof(VirtualWindowsSession));
            return;
        }
        SelectPage((string)item.Tag);
        if (_loaded) await RefreshPageAsync();
    }

    private void Navigate(string page)
    {
        if (page == "desktop") { Frame.Navigate(typeof(VirtualWindowsSession)); return; }
        var item = Navigation.MenuItems.Concat(Navigation.MenuItems).OfType<NavigationViewItem>()
            .FirstOrDefault(i => (string)i.Tag == page);
        if (item is not null) Navigation.SelectedItem = item;
    }

    private void SelectPage(string page)
    {
        _page = page;
        PageHost.Content = _page == "settings" ? _runtimeSettingsView : _managerPages.GetValueOrDefault(_page);
        if (_page == "settings") _runtimeSettingsView.RefreshSandbox();
        PageError.Text = "";
    }

    private async Task RefreshPageAsync()
    {
        if (_refreshing || _closed) return;
        _refreshing = true;
        try
        {
            switch (_page)
            {
                case "processes": RefreshProcesses(); break;
                case "files": await RefreshFilesAsync(); break;
                case "registry": await RefreshRegistryAsync(); break;
                case "logs": RefreshLogs(); break;
                case "stations": (PageHost.Content as WindowStationsPage)?.Refresh(); break;
                case "objects": (PageHost.Content as ObjectsPage)?.Refresh(); break;
                case "events": (PageHost.Content as EtwEventsPage)?.Refresh(); break;
            }
        }
        catch (Exception ex) { ReportError("读取运行时状态", ex); }
        finally { _refreshing = false; }
    }

    private void RefreshProcesses()
    {
        var selected = ProcessList.SelectedIndex >= 0 && ProcessList.SelectedIndex < _processes.Length
            ? _processes[ProcessList.SelectedIndex].Id : -1;
        _processes = AppRuntime.Session?.Runtime.Processes.ToArray() ?? [];
        SetRows(ProcessList, _processes.Select(p =>
            $"{p.Id}　{Path.GetFileName(p.ImagePath)}　·　{ProcessState(p)}\n父进程 {p.ParentId?.ToString() ?? "宿主"}　线程 {p.Threads.Count}　句柄 {p.Handles.Count}"));
        ProcessList.SelectedIndex = _processes.Length == 0 ? -1
            : Math.Max(0, Array.FindIndex(_processes, p => p.Id == selected));
        ShowProcessDetails();
    }

    private static string ProcessState(ImaginedProcess p) => p.ExitCode is int code ? $"已退出 ({code})"
        : p.MainThread?.State.ToString() ?? "正在加载";

    private void OnProcessSelected(object sender, SelectionChangedEventArgs args) => ShowProcessDetails();

    private void ShowProcessDetails()
    {
        if (ProcessList.SelectedIndex < 0 || ProcessList.SelectedIndex >= _processes.Length)
        {
            ProcessDetails.Text = "暂无进程";
            return;
        }
        var p = _processes[ProcessList.SelectedIndex];
        var regions = p.Memory.Regions;
        var text = new StringBuilder()
            .AppendLine($"PID: {p.Id}    {ProcessState(p)}")
            .AppendLine($"映像: {p.ImagePath}")
            .AppendLine($"命令行: {p.CommandLine}")
            .AppendLine($"工作目录: {p.CurrentDirectory}")
            .AppendLine($"启动时间: {p.StartTime:yyyy-MM-dd HH:mm:ss}")
            .AppendLine($"已跟踪内存: {regions.Sum(r => (double)r.RegionSize) / 1048576:0.00} MiB")
            .AppendLine("\n线程");
        foreach (var t in p.Threads)
            text.AppendLine($"  {t.Id}  native={t.NativeId}  {t.State}  {t.Name}  exit={t.ExitCode?.ToString() ?? "-"}");
        text.AppendLine("\n模块");
        foreach (var m in p.LoadedModules) text.AppendLine($"  {m.Image.FileName}  0x{m.BaseAddress:X16}  {m.SizeOfImage:N0} B");
        text.AppendLine("\n句柄");
        foreach (var h in p.Handles.Snapshot())
            text.AppendLine($"  0x{h.Handle:X}  {h.Object.ObjectType}  {h.Object.FullPath ?? h.Name}");
        text.AppendLine("\n内存区域");
        foreach (var r in regions) text.AppendLine($"  {r}");
        ProcessDetails.Text = text.ToString();
    }

    private async Task RefreshFilesAsync()
    {
        var session = AppRuntime.Session;
        var fs = session?.System.GetShell(session.Windows.DisplayDesktop)?.FileSystem
            ?? session?.Runtime.Processes.FirstOrDefault(p => p.ExitCode is null)?.FileSystem;
        if (fs is null)
        {
            _files = [];
            FileList.ItemsSource = null;
            FilePreview.Text = "";
            return;
        }
        var path = _filePath;
        var result = await Task.Run(() =>
        {
            var host = fs.MapPath(path);
            var files = HostFileSystem.EnumerateInfos(host)
                .Select(f => new FileEntry(f.Name, f.FullName, (f.Attributes & System.IO.FileAttributes.Directory) != 0,
                    f.IsDirectory ? 0 : f.Length, f.LastWriteTime))
                .OrderByDescending(f => f.IsDirectory).ThenBy(f => f.Name, StringComparer.OrdinalIgnoreCase).ToArray();
            return (Files: files, Path: fs.GetFullPath(path));
        });
        if (_closed || session != AppRuntime.Session || path != _filePath) return;
        _files = result.Files;
        _filePath = result.Path;
        SandboxPathText.Text = string.Join("　·　", fs.Drives.Select(d => $"{d.RootPath} → {_diskAccess.GetImage(d.RootPath[0])?.Name ?? d.HostDirectory}"));
        if (FilePathInput.FocusState != FocusState.Keyboard) FilePathInput.Text = _filePath;
        SetRows(FileList, _files.Select(f => $"{(f.IsDirectory ? "[目录]" : "[文件]")} {f.Name}\n{(f.IsDirectory ? "" : f.Length.ToString("N0") + " B　")}{f.Modified:yyyy-MM-dd HH:mm:ss}"));
        PageError.Text = "";
    }

    private async void OnFileGoClicked(object sender, RoutedEventArgs args) => await GoToFilePathAsync();

    private async Task GoToFilePathAsync()
    {
        _filePath = FilePathInput.Text;
        _files = [];
        FileList.ItemsSource = null;
        FilePreview.Text = "";
        await RefreshPageAsync();
    }

    private async void OnFilePathKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key != VirtualKey.Enter) return;
        args.Handled = true;
        await GoToFilePathAsync();
    }

    private async void OnFileUpClicked(object sender, RoutedEventArgs args)
    {
        FilePathInput.Text = _filePath.TrimEnd('\\').Length == 2 ? _filePath : _filePath.TrimEnd('\\') + "\\..";
        await GoToFilePathAsync();
    }

    private async void OnFileOpened(object sender, DoubleTappedRoutedEventArgs args)
    {
        if (FileList.SelectedIndex < 0 || FileList.SelectedIndex >= _files.Length) return;
        var file = _files[FileList.SelectedIndex];
        if (!file.IsDirectory) return;
        FilePathInput.Text = _filePath.TrimEnd('\\') + "\\" + file.Name;
        await GoToFilePathAsync();
    }

    private async void OnFileSelected(object sender, SelectionChangedEventArgs args)
    {
        if (FileList.SelectedIndex < 0 || FileList.SelectedIndex >= _files.Length) return;
        var file = _files[FileList.SelectedIndex];
        if (file.IsDirectory)
        {
            FilePreview.Text = "双击打开目录";
            return;
        }
        try
        {
            var text = await Task.Run(() =>
            {
                if (Path.GetExtension(file.Name).ToLowerInvariant() is ".exe" or ".dll") return "PE 二进制文件";
                using var stream = HostFileSystem.Open(file.HostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
                var chars = new char[8192];
                var count = reader.ReadBlock(chars, 0, chars.Length);
                return chars.AsSpan(0, count).Contains('\0') ? "二进制文件"
                    : new string(chars, 0, count) + (reader.EndOfStream ? "" : "\n[仅预览前 8192 个字符]");
            });
            if (!_closed && FileList.SelectedIndex >= 0 && FileList.SelectedIndex < _files.Length &&
                _files[FileList.SelectedIndex].HostPath == file.HostPath) FilePreview.Text = text;
        }
        catch (Exception ex) { ReportError("预览文件", ex); }
    }

    private async Task RefreshRegistryAsync()
    {
        var runtime = AppRuntime.Session?.Runtime;
        if (runtime?.Options.SandboxRoot is not { } root)
        {
            RegistryKeys.ItemsSource = null;
            RegistryValues.ItemsSource = null;
            return;
        }
        var path = _registryPath;
        var key = await Task.Run(() => ImaginedRegistry.GetSnapshot(runtime, root, path));
        if (_closed || runtime != AppRuntime.Session?.Runtime || path != _registryPath) return;
        if (key is null) throw new DirectoryNotFoundException($"注册表项不存在：{path}");
        SetRows(RegistryKeys, key.SubKeys);
        SetRows(RegistryValues, key.Values.Select(v =>
            $"{(v.Name.Length == 0 ? "(默认)" : v.Name)}　[{RegistryType(v.Type)}]\n{FormatRegistryValue(v)}"));
        RegistryValueHeader.Text = $"值 · {key.Values.Count} 项 · 名称 / 类型 / 数据";
        PageError.Text = "";
    }

    private static string RegistryType(uint type) => type switch
    {
        0 => "REG_NONE",
        1 => "REG_SZ",
        2 => "REG_EXPAND_SZ",
        3 => "REG_BINARY",
        4 => "REG_DWORD",
        5 => "REG_DWORD_BIG_ENDIAN",
        7 => "REG_MULTI_SZ",
        11 => "REG_QWORD",
        _ => type.ToString()
    };

    private static string FormatRegistryValue(RegistryValueSnapshot value)
    {
        var data = value.Data;
        if (value.Type is 1 or 2 or 7)
            return Encoding.Unicode.GetString(data, 0, Math.Min(data.Length, 4096) & ~1)
                .TrimEnd('\0').Replace("\0", " · ") + (data.Length > 4096 ? "…" : "");
        if (value.Type == 4 && data.Length == 4) return $"0x{BitConverter.ToUInt32(data):X8} ({BitConverter.ToUInt32(data)})";
        if (value.Type == 5 && data.Length == 4)
            return System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(data).ToString();
        if (value.Type == 11 && data.Length == 8) return $"0x{BitConverter.ToUInt64(data):X16} ({BitConverter.ToUInt64(data)})";
        return Convert.ToHexString(data.AsSpan(0, Math.Min(data.Length, 64))) + (data.Length > 64 ? $"… ({data.Length:N0} B)" : "");
    }

    private async void OnRegistryRootChanged(object sender, SelectionChangedEventArgs args)
    {
        if (!_loaded) return;
        RegistryPathInput.Text = ((ComboBoxItem)RegistryRoot.SelectedItem).Content.ToString();
        await GoToRegistryPathAsync();
    }

    private async Task GoToRegistryPathAsync()
    {
        _registryPath = RegistryPathInput.Text.Trim().TrimEnd('\\');
        RegistryKeys.ItemsSource = null;
        RegistryValues.ItemsSource = null;
        await RefreshPageAsync();
    }

    private async void OnRegistryGoClicked(object sender, RoutedEventArgs args) => await GoToRegistryPathAsync();

    private async void OnRegistryPathKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key != VirtualKey.Enter) return;
        args.Handled = true;
        await GoToRegistryPathAsync();
    }

    private async void OnRegistryUpClicked(object sender, RoutedEventArgs args)
    {
        var index = _registryPath.LastIndexOf('\\');
        if (index < 0) return;
        RegistryPathInput.Text = _registryPath[..index];
        await GoToRegistryPathAsync();
    }

    private async void OnRegistryKeyOpened(object sender, DoubleTappedRoutedEventArgs args)
    {
        if (RegistryKeys.SelectedItem is not string name) return;
        RegistryPathInput.Text = _registryPath + "\\" + name;
        await GoToRegistryPathAsync();
    }

    private void RefreshLogs()
    {
        SetRows(LogsPage, (AppRuntime.Session?.Runtime.Trace.Snapshot() ?? []).Concat(AppRuntime.Log.Snapshot()).Concat(_log.Snapshot())
            .OrderBy(e => e.Timestamp).TakeLast(300)
            .Select(e => $"{e.Timestamp:HH:mm:ss.fff} [{e.Kind}] p{e.ProcessId}:t{e.ThreadId} {e.Message}"));
    }

    private static void SetRows(ListView list, IEnumerable<string> rows)
    {
        var items = rows.ToArray();
        if (list.ItemsSource is string[] old && old.SequenceEqual(items)) return;
        var selected = list.SelectedIndex;
        list.ItemsSource = items;
        if (selected >= 0 && selected < items.Length) list.SelectedIndex = selected;
    }

    private void ReportError(string action, Exception ex)
    {
        var message = $"{action}：{ex.Message}";
        if (PageError.Text != message) _log.Error($"{action}: {ex}");
        PageError.Text = message;
    }

    private sealed record FileEntry(string Name, string HostPath, bool IsDirectory, long Length, DateTime Modified);
}
