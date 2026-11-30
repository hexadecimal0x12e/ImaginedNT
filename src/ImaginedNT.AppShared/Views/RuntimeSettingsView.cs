using System.Globalization;
using ImaginedNT.AppShared.Settings;
using System.Reflection;
using System.Text.Json;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Runtime;
using CommunityToolkit.WinUI.Controls;
#if FULL_TRUST_APP
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media.Imaging;
#else
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media.Imaging;
using ImageIcon = Microsoft.UI.Xaml.Controls.ImageIcon;
#endif

namespace ImaginedNT.AppShared.Views;

internal sealed class RuntimeSettingsView : UserControl
{
    private readonly RuntimeSettings _settings;
    private readonly TraceLog _log;
    private readonly Func<Dictionary<char, string>> _getPaths;
    private readonly StackPanel _panel = new() { Spacing = 12, MaxWidth = 800, HorizontalAlignment = HorizontalAlignment.Left };
    private readonly StackPanel _options = new() { Spacing = 12 };
    private readonly StackPanel _volumes = new() { Spacing = 12 };
    private readonly TextBlock _status = new() { TextWrapping = TextWrapping.Wrap, IsTextSelectionEnabled = true };
    private readonly TextBlock _root = new() { TextWrapping = TextWrapping.Wrap };
    private readonly List<(PropertyInfo Property, Func<object?> Read)> _fields = [];
    private readonly List<(PropertyInfo Property, Func<object?> Read)> _packageFields = [];
    private readonly Dictionary<char, List<(PropertyInfo Property, Func<object?> Read)>> _driveFields = [];
    private Dictionary<char, string> _paths = [];

    public RuntimeSettingsView(RuntimeSettings settings, TraceLog log, Func<Dictionary<char, string>> getPaths, Action openSandbox)
    {
        _settings = settings;
        _log = log;
        _getPaths = getPaths;
#if FULL_TRUST_APP
        HorizontalContentAlignment = HorizontalAlignment.Stretch;
        _panel.MaxWidth = double.PositiveInfinity;
        _panel.HorizontalAlignment = HorizontalAlignment.Stretch;
        _panel.Spacing = _options.Spacing = _volumes.Spacing = 4;
        Content = _panel;
#else
        Content = new ScrollViewer { Content = _panel, HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled };
#endif
        _panel.Children.Add(new TextBlock { Text = "保存后在下次启动会话时生效。", TextWrapping = TextWrapping.Wrap });
        var actions = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 8 };
        var save = new Button { Content = "保存设置" };
        save.Click += (_, _) => Save();
        var reset = new Button { Content = "恢复默认值" };
        reset.Click += (_, _) =>
        {
            Build(_settings.GetDefaults());
            _status.Text = "已恢复默认值，点击“保存设置”后生效。";
        };
        actions.Children.Add(save);
        actions.Children.Add(reset);
        _panel.Children.Add(actions);
        _panel.Children.Add(_status);
        var sandbox = new Button { Content = "配置沙盒目录和驱动器…" };
        sandbox.Click += (_, _) => openSandbox();
#if FULL_TRUST_APP
        AddHeading(_panel, "虚拟文件系统");
        _panel.Children.Add(new SettingsCard { Header = "沙盒目录与驱动器", Description = _root, Content = sandbox });
#else
        _panel.Children.Add(_root);
        _panel.Children.Add(sandbox);
#endif
        _panel.Children.Add(_options);
        Build(_settings.Options);
        _status.Text = _settings.LoadError ?? "";
    }

    private void Build(RuntimeOptions options)
    {
        _options.Children.Clear();
        _fields.Clear();
        _packageFields.Clear();
        _status.Text = "";
        string? group = null;
        foreach (var p in RuntimeSettings.Properties.OrderBy(p => Describe(p.Name).Group switch
        {
            "虚拟 Windows 会话" => 0, "运行与身份" => 1, "DLL 与本机 API" => 2, "资源与访问" => 3, "诊断与日志" => 4, _ => 5
        }))
        {
            if (p.Name is nameof(RuntimeOptions.PackageIdentity) // not applicable in runtime level
                or nameof(RuntimeOptions.Drives) // in another page
                or nameof(RuntimeOptions.WindowsInstallationRoot) // in volume config page
                or nameof(RuntimeOptions.ExecutionTimeout) // not applicable to the sandboxed full os
                or nameof(RuntimeOptions.AllowProcessCreation) // not applicable to the sandboxed full os
                or nameof(RuntimeOptions.IsPackaged) // not applicable to the sandboxed full os
                or nameof(RuntimeOptions.TraceToConsole) // not applicable in gui app
                or nameof(RuntimeOptions.WrapFailFast) // not applicable in gui app
                or nameof(RuntimeOptions.TerminationMode) // useless
                or nameof(RuntimeOptions.SimulatedWindowsVersion) // runtime will set this to simulated target OS version
                or nameof(RuntimeOptions.SandboxRoot) // set by runtime itself, and not applicable in full os (smss is imagined)
               ) continue;
            var info = Describe(p.Name);
            if (group != info.Group)
            {
                group = info.Group;
                AddHeading(_options, group);
            }
            _fields.Add((p, AddEditor(_options, p, p.GetValue(options), info.Label, info.Hint)));
        }
#if !FULL_TRUST_APP
        AddHeading(_options, "驱动器卷信息");
        _options.Children.Add(_volumes);
        BuildDrives(options);
#endif
        AddHeading(_options, "关于 ImaginedNT");

        try
        {
            var asb = Assembly.GetEntryAssembly();
            var version = typeof(ImaginedRuntime).Assembly.GetName().Version;
            var edition = asb?.GetName().Name == "ImaginedNT.FullTrustApp" ? "FullTrust" : "UWP";
            var config = asb?.GetCustomAttribute<AssemblyConfigurationAttribute>()?.Configuration;
            var commit = (asb?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.1.2+unknown commit").Split('+').Last();
            _options.Children.Add(new SettingsExpander
            {
                Header = $"ImaginedNT {edition} Edition",
                Description = $"{config} build, {commit}",
                HeaderIcon = new ImageIcon { Source = new BitmapImage(new Uri("ms-appx:///Assets/logo.png")) },
                Content = new TextBlock { Text = version?.ToString() ?? "unknown" },
                Items =
                {
                    new SettingsCard
                    {
                        Header =
                        """
                        ImaginedNT 是一个用户态 NT 内核模拟器，和真实的 NT 内核无关。
                        版权所有 hexadecimal0x12e 2026
                        https://github.com/hexadecimal0x12e/ImaginedNT
                        """
                    }
                }
            });
        }
        catch
        {
            _options.Children.Add(new SettingsExpander
            {
                Header = "ImaginedNT",
                Items =
                {
                    new SettingsCard
                    {
                        Header =
                        """
                        ImaginedNT 是一个用户态 NT 内核模拟器，和真实的 NT 内核无关。
                        版权所有 hexadecimal0x12e 2026
                        https://github.com/hexadecimal0x12e/ImaginedNT
                        """
                    }
                }
            });
        }

    }

    public void RefreshSandbox()
    {
        var paths = _getPaths();
        _root.Text = $"沙盒根目录（SandboxRoot）：{paths['C']}";
        if (_paths.Count != paths.Count || _paths.Any(d => !paths.TryGetValue(d.Key, out var path) || path != d.Value))
            BuildDrives(_settings.Options);
    }

    private void BuildDrives(RuntimeOptions options)
    {
        _paths = _getPaths();
        _root.Text = $"沙盒根目录（SandboxRoot）：{_paths['C']}";
        _volumes.Children.Clear();
        _driveFields.Clear();
        foreach (var d in _paths.OrderBy(d => d.Key))
        {
            AddHeading(_volumes, $"{d.Key}:\\ → {d.Value}");
            var volume = options.Drives.GetValueOrDefault(d.Key) ?? new VirtualDriveOptions(d.Value);
            var fields = new List<(PropertyInfo, Func<object?>)>();
            foreach (var p in typeof(VirtualDriveOptions).GetProperties().Where(p => p.Name != "HostDirectory"))
            {
                var label = p.Name switch
                {
                    "MapTablePath" => "卷 YAML 路径（留空不使用）",
                    "Label" => "卷标", "SerialNumber" => "卷序列号（十进制，留空自动生成）",
                    "TotalBytes" => "总容量（字节）", "FreeBytes" => "空闲容量（字节）", _ => p.Name
                };
                fields.Add((p, AddEditor(_volumes, p, p.GetValue(volume), label, "")));
            }
            _driveFields[d.Key] = fields;
        }
    }

#if FULL_TRUST_APP
    internal static StackPanel CreateVolumeEditor(VirtualDriveOptions volume, out Func<VirtualDriveOptions> read)
    {
        var panel = new StackPanel { Spacing = 4 };
        var fields = new List<(PropertyInfo Property, Func<object?> Read)>();
        foreach (var p in typeof(VirtualDriveOptions).GetProperties().Where(p => p.Name is not "HostDirectory" and not "MapTablePath"))
        {
            var label = p.Name switch
            {
                "Label" => "卷标", "SerialNumber" => "卷序列号（十进制，留空自动生成）",
                "TotalBytes" => "总容量（字节）", "FreeBytes" => "空闲容量（字节）", _ => p.Name
            };
            fields.Add((p, AddEditor(panel, p, p.GetValue(volume), label, "")));
        }
        read = () =>
        {
            var updated = new VirtualDriveOptions(volume.HostDirectory);
            foreach (var field in fields) field.Property.SetValue(updated, field.Read());
            return updated;
        };
        return panel;
    }
#endif

    private static void AddHeading(StackPanel panel, string text) => panel.Children.Add(new TextBlock
    {
#if FULL_TRUST_APP
        Text = text, Style = (Style)Application.Current.Resources["BodyStrongTextBlockStyle"],
        Margin = new Thickness(0, 24, 0, 4), TextWrapping = TextWrapping.Wrap
#else
        Text = text, FontSize = 20, Margin = new Thickness(0, 16, 0, 0), TextWrapping = TextWrapping.Wrap
#endif
    });

    private static Func<object?> AddEditor(StackPanel panel, PropertyInfo p, object? value, string label, string hint)
    {
        var title = $"{label} · {p.Name}";
        FrameworkElement editor;
        Func<object?> read;
        if (p.PropertyType == typeof(bool))
        {
#if FULL_TRUST_APP
            var toggle = new ToggleSwitch { IsOn = value is true };
            editor = toggle;
            read = () => toggle.IsOn;
#else
            var check = new CheckBox { Content = title, IsChecked = (bool?)value };
            editor = check;
            read = () => check.IsChecked == true;
#endif
        }
        else if (p.PropertyType.IsEnum)
        {
            var combo = new ComboBox
            {
#if !FULL_TRUST_APP
                Header = title,
#endif
                ItemsSource = Enum.GetValues(p.PropertyType), SelectedItem = value, MinWidth = 260
            };
            editor = combo;
            read = () => combo.SelectedItem ?? throw new ArgumentException($"请选择{label}。");
        }
        else
        {
            var type = Nullable.GetUnderlyingType(p.PropertyType) ?? p.PropertyType;
            var collection = p.Name is nameof(RuntimeOptions.DllRedirects) or nameof(RuntimeOptions.ComServerPaths);
            var text = new TextBox
            {
#if !FULL_TRUST_APP
                Header = title,
#endif
                HorizontalAlignment = HorizontalAlignment.Stretch, MinWidth = 260,
                Text = value switch
                {
                    TimeSpan timeout => timeout == Timeout.InfiniteTimeSpan ? "-1" : timeout.TotalSeconds.ToString(CultureInfo.InvariantCulture),
                    Dictionary<string, string> redirects => JsonSerializer.Serialize(redirects, new JsonSerializerOptions { WriteIndented = true }),
                    List<string> servers => string.Join(Environment.NewLine, servers),
                    _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? ""
                },
                AcceptsReturn = collection, TextWrapping = collection ? TextWrapping.Wrap : TextWrapping.NoWrap,
                MaxHeight = collection ? 240 : double.PositiveInfinity
            };
            editor = text;
            read = () =>
            {
                try
                {
                    if (p.Name == nameof(RuntimeOptions.DllRedirects))
                        return new Dictionary<string, string>(JsonSerializer.Deserialize<Dictionary<string, string>>(text.Text)
                            ?? throw new ArgumentException("请输入 JSON 对象。"), StringComparer.OrdinalIgnoreCase);
                    if (p.Name == nameof(RuntimeOptions.ComServerPaths))
                        return text.Text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
                    if (type == typeof(string))
                        return string.IsNullOrWhiteSpace(text.Text) && (p.DeclaringType == typeof(RuntimeOptions) ||
                            p.Name is "PublisherId" or nameof(VirtualDriveOptions.MapTablePath)) ? null : text.Text;
                    if (string.IsNullOrWhiteSpace(text.Text) && (Nullable.GetUnderlyingType(p.PropertyType) is not null ||
                        (type == typeof(Version) && p.DeclaringType == typeof(RuntimeOptions)))) return null;
                    if (type == typeof(Version)) return Version.Parse(text.Text.Trim());
                    if (type == typeof(TimeSpan))
                    {
                        var seconds = double.Parse(text.Text, CultureInfo.InvariantCulture);
                        if (!double.IsFinite(seconds) || (seconds < 0 && seconds != -1))
                            throw new ArgumentException("请输入非负秒数或 -1（无限）。");
                        return seconds == -1 ? Timeout.InfiniteTimeSpan : TimeSpan.FromSeconds(seconds);
                    }
                    return Convert.ChangeType(text.Text, type, CultureInfo.InvariantCulture);
                }
                catch (Exception ex) { throw new ArgumentException($"{label}（{p.Name}）：{ex.Message}", ex); }
            };
        }
#if FULL_TRUST_APP
        Microsoft.UI.Xaml.Automation.AutomationProperties.SetName(editor, title);
        panel.Children.Add(new SettingsCard
        {
            Header = title, Description = hint, Content = editor,
            ContentAlignment = editor is TextBox ? ContentAlignment.Vertical : ContentAlignment.Right,
            HorizontalContentAlignment = HorizontalAlignment.Stretch
        });
#else
        panel.Children.Add(editor);
        if (hint.Length > 0) panel.Children.Add(new TextBlock { Text = hint, TextWrapping = TextWrapping.Wrap, Opacity = 0.7 });
#endif
        return read;
    }

    private void Save()
    {
        try
        {
            var options = _settings.Clone();
            foreach (var field in _fields)
            {
                if (field.Property.Name == nameof(RuntimeOptions.ComServerPaths))
                {
                    options.ComServerPaths.Clear();
                    options.ComServerPaths.AddRange((List<string>)field.Read()!);
                }
                else field.Property.SetValue(options, field.Read());
            }
            var package = new PackageIdentity();
            foreach (var field in _packageFields) field.Property.SetValue(package, field.Read());
            options.PackageIdentity = package;
#if !FULL_TRUST_APP
            options.Drives.Clear();
            foreach (var d in _getPaths())
            {
                var volume = new VirtualDriveOptions(d.Value);
                if (_driveFields.TryGetValue(d.Key, out var fields))
                    foreach (var field in fields) field.Property.SetValue(volume, field.Read());
                options.Drives[d.Key] = volume;
            }
#endif
            _settings.Save(options);
            _status.Text = "设置已保存，下次启动来宾时生效。";
        }
        catch (Exception ex)
        {
            _status.Text = $"保存失败：{ex.Message}";
            _log.Error($"save runtime settings: {ex}");
        }
    }

    private static (string Group, string Label, string Hint) Describe(string name) => name switch
    {
        "ExecuteImage" => ("虚拟 Windows 会话", "自动启动虚拟 Windows 会话", "启动宿主时自动启动虚拟 Windows 会话。"),
        "RegistryOverlayRoot" => ("虚拟 Windows 会话", "注册表覆盖根目录", "虚拟 Windows 会话的注册表覆盖根目录。"),
        "InterceptSyscalls" => ("运行与身份", "拦截直接系统调用", "修补映像中的直接系统调用指令。"),
        "AutoRepairRelocations" => ("DLL 与本机 API", "自动修补重定位表", "对于需要换址且缺少重定位表的映像，自动尝试重建重定位表。此功能可能导致一部分应用程序工作异常，详见 ImaginedNT.RelocationsFixer 的文档。"),
        "RestrictImageLoadsToDrives" => ("DLL 与本机 API", "阻止加载沙盒外的映像", "仅允许从已挂载的虚拟驱动器加载映像。启用此功能会导致 AllowUnimplementedApiForwarding 等功能受限，或者 API 表现异常。"),
        "CopyrightText" => ("运行与身份", "版权文本", "模拟大部分用于获取版权文本的 API 结果，留空使用宿主结果。"),
        "ProductName" => ("运行与身份", "产品名称", "模拟大部分用于获取产品名称的 API 结果，留空按模拟 Windows 版本选择默认名称。"),
        "DefaultSessionId" => ("运行与身份", "默认会话 ID", "无父进程时的默认会话，在运行时启动时创建。"),
        "ImportPolicy" => ("DLL 与本机 API", "导入解析策略", "ManagedFirst：运行时实现优先；ManagedOnly：仅托管，不使用本机 API。"),
        "DllRedirects" => ("DLL 与本机 API", "DLL 重定向（JSON）", "例如 {\"example.dll\": \"replacement.dll\"}，目标也可使用宿主完整路径。"),
        "ComServerPaths" => ("DLL 与本机 API", "COM 服务器 DLL 路径", "每行一个来宾沙盒路径或宿主路径。"),
        "FailOnUnresolvedImport" => ("DLL 与本机 API", "未解析导入时加载失败", "阻止创建含有未解析导入的来宾进程。"),
        "AllowNativeForwarding" => ("DLL 与本机 API", "允许声明的本机 API 转发", "允许将 Partially Imagined 声明的本机 API 转发到宿主。"),
        "AllowUnimplementedApiForwarding" => ("DLL 与本机 API", "未实现 API 的本机保底转发", "允许将未定义的 API 转发到宿主，可能造成宿主或者来宾进程的意外崩溃。"),
        "WrapNativeHandles" => ("DLL 与本机 API", "包装本机句柄为来宾句柄", "将本机句柄包装为来宾进程可以使用的句柄。"),
        "ExpandManagedHandles" => ("DLL 与本机 API", "为托管句柄创建本机表示", "为受支持的托管句柄创建对应的本机表示。"),
        "PreferHostSystemDlls" => ("DLL 与本机 API", "优先使用宿主系统 DLL", "导入系统 DLL 时优先使用宿主 System32 版本。"),
        "LimitJobObject" => ("资源与访问", "启用 Windows 作业对象限制", "将宿主进程加入作业对象，限制作用于整个宿主。"),
        "JobMemoryLimitBytes" => ("资源与访问", "作业内存上限（字节）", "启用作业对象限制时生效。"),
        "MaximumPhysicalMemoryBytes" => ("资源与访问", "来宾内存额度（字节）", "所有来宾共享已提交内存额度；0 不限制，统计容量从 8 GiB 起自动扩展。"),
        "MaximumVirtualMemoryBytes" => ("资源与访问", "来宾虚拟内存额度（字节）", "所有来宾共享预留额度；0 不限制，统计容量从 128 TiB 起自动扩展。"),
        "JobActiveProcessLimit" => ("资源与访问", "作业最大活动进程数", "启用作业对象限制时生效；0 按 1 处理。"),
        "AllowFileWrites" => ("资源与访问", "允许沙盒文件写入", "允许来宾进程写入沙盒中的文件。"),
        "ApplySectionProtections" => ("资源与访问", "按 PE 节属性设置内存保护", "根据 PE 文件的节属性设置内存的访问保护。"),
        "WriteTrace" => ("诊断与日志", "写入运行时日志文件", "关闭后停止写入运行时日志文件，仍可在日志页面查看本次运行的日志。"),
        "TraceFile" => ("诊断与日志", "跟踪日志文件路径", "指定跟踪日志的输出文件路径。日志可能非常大，取决于诊断配置。"),
        "VerboseMode" => ("诊断与日志", "详细运行时日志", "关闭后减少日志的采集和写入，可提升性能，但会使调试和问题排查变得困难。"),
        "TraceApiArguments" => ("诊断与日志", "记录 API 调用参数", "在日志中记录 API 调用的参数。这会导致日志非常大，此参数可能被运行时诊断标识覆盖。"),
        "TraceApiFailures" => ("诊断与日志", "记录 API 调用失败", "在日志中记录 API 调用失败的信息。此参数可能被运行时诊断标识覆盖。"),
        "TraceFileCommand" => ("诊断与日志", "跟踪命令标记", "检查进程命令行是否包含指定的跟踪命令。此参数可能被运行时诊断标识覆盖。"),
        "TraceNativeCalls" => ("诊断与日志", "记录每次本机转发调用", "输出量较大，适合诊断时启用。此参数可能被运行时诊断标识覆盖。"),
        "AllowWithCET" => ("诊断与日志", "允许在启用 CET 的宿主上运行", "ImaginedNT 需要改写线程的返回位置来捕获来宾进程 FailFast。在启用 CET 的宿主上运行时，来宾进程崩溃时会触发宿主异常。"),
        "AllowWithDebugger" => ("诊断与日志", "允许在附加到调试器时运行", "调试器和 ImaginedNT 的一部分 Native 功能存在兼容性问题，使用调试器可能导致意外行为。"),
        _ => ("其他", name, "")
    };
}
