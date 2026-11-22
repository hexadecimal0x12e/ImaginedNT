using System.Globalization;
using System.Text;
using ImaginedNT.Core.Runtime;
using ImaginedNT.FullTrustApp.Hosting;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media.Animation;
using Windows.Storage.Pickers;
using Windows.System;
using WinRT.Interop;

namespace ImaginedNT.FullTrustApp.MockWindows;

public sealed partial class VirtualWindowsSession : Window
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(60) };
    private HostSession? _session;
    private VirtualSessionSnapshot[] _sessions = [];
    private bool _updating;
    private bool _busy;
    private bool _closed;
    private Storyboard? _bootFade;
    private readonly StringBuilder _pendingConsole = new();
    private readonly StringBuilder _diagnosticConsoleOutput = new();
    private VirtualConsole? _console;
    private CompositorConsoleHost? _nativeConsole;
    private bool _consoleVisible = true;
    private bool _consoleShown;
    private long _consoleScreenVersion;
    private VirtualSessionSnapshot? Selected => SessionSelector.SelectedIndex >= 0 && SessionSelector.SelectedIndex < _sessions.Length
        ? _sessions[SessionSelector.SelectedIndex] : null;

    public VirtualWindowsSession()
    {
        InitializeComponent();
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);
        AppWindow.Resize(new Windows.Graphics.SizeInt32(1360, 900));
        Compositor.SetHostWindow(this);
        // The image-mode session renders the guest's own console (LogonUI text-mode logon UI and the
        // guest cmd.exe) through a native console window parented into the compositor; see Sync().
        AppRuntime.Changed += UpdateSession;
        _timer.Tick += OnTick;
        Closed += OnClosed;
        _timer.Start();
        UpdateSession();
    }

    private void OnClosed(object sender, WindowEventArgs args)
    {
        _closed = true;
        _timer.Stop();
        AppRuntime.Changed -= UpdateSession;
        StopBootFade();
        MessageFlyout.Hide();
        Compositor.Attach(null);
        Compositor.SetHostWindow(null);
        _session = null;
        _console = null;
        _pendingConsole.Clear();
        _nativeConsole?.Dispose();
        _nativeConsole = null;
    }

    private void OnTick(object? sender, object args)
    {
        try { Sync(); }
        catch (Exception ex)
        {
            _timer.Stop();
            AppRuntime.ReportError("刷新虚拟会话桌面", ex);
        }
    }

    private void UpdateSession()
    {
        var session = AppRuntime.IsRunning ? AppRuntime.Session : null;
        RuntimeButton.Content = AppRuntime.IsStopping ? "正在停止…" : session is not null ? "停止运行时" : "启动运行时";
        RuntimeButton.IsEnabled = AppRuntime.IsRunning || AppRuntime.CanConfigure;
        if (!ReferenceEquals(_session, session))
        {
            MessageFlyout.Hide();
            _session = session;
            _console = null;
            _pendingConsole.Clear();
            _diagnosticConsoleOutput.Clear();
            _consoleVisible = true;
            _nativeConsole?.Attach(null);
            Compositor.Attach(session?.Windows);
        }
        Sync();
    }

    private void Sync()
    {
        if (_closed) return;
        var runtime = _session?.Runtime;
        _updating = true;
        try
        {
            _sessions = _session?.System.Sessions.ToArray() ?? [];
            var names = _sessions.Select(s => $"会话 {s.Id} · {(s.UserName.Length == 0 ? "未登录" : s.UserName)}").ToArray();
            if (SessionSelector.ItemsSource is not string[] old || !old.SequenceEqual(names)) SessionSelector.ItemsSource = names;
            SessionSelector.SelectedIndex = Array.FindIndex(_sessions, s => s.Id == runtime?.ActiveConsoleSessionId);
        }
        finally { _updating = false; }
        var selected = Selected;
        var native = _session?.System.UsesWindowsImages == true;
        var desktop = _session?.Windows.DisplayDesktop;
        var inputDesktop = runtime?.ActiveConsoleSessionId is uint id ? runtime.WindowStations.GetInputDesktop(id) : null;
        var secure = selected is null || (desktop == inputDesktop && selected.State != VirtualSessionState.Active);

        // Phase 1 is done once the Imagined SMSS process has started; only then does the progress
        // ring start spinning, so the splash shows slow image/registry inspection without motion.
        var booting = _session is not null && (selected is null || selected.State == VirtualSessionState.Starting);
        if (booting) ShowBootAnimation();
        else if (BootAnimationPanel.Visibility == Visibility.Visible && _bootFade is null) FadeOutBootAnimation();
        // Keep the ring spinning through the fade so it stops with the splash, not before it.
        var spinning = _session?.System.SmssStarted == true && BootAnimationPanel.Visibility == Visibility.Visible;
        if (BootProgressRing.IsActive != spinning) BootProgressRing.IsActive = spinning;

        var console = selected is not null ? _session?.System.GetConsole(selected.Id) : null;
        if (console is not null && _nativeConsole is null && _session?.System.UsesWindowsImages == true)
        {
            // Image-mode sessions render the guest's console (LogonUI's text-mode logon UI and the
            // guest cmd.exe) in a real conhost window parented over the compositor; the XAML console
            // panel below is only used by the simulated (non-image) sessions.
            _nativeConsole = new CompositorConsoleHost();
        }
        if (!ReferenceEquals(console, _console))
        {
            _console = console;
            _pendingConsole.Clear();
            _diagnosticConsoleOutput.Clear();
            _consoleScreenVersion = 0;
            _nativeConsole?.Attach(console);
        }
        PollSecureAttentionRequest();
        PollConsoleDiagnostics();
        var showConsole = false;
        if (_nativeConsole is not null && console is not null)
        {
            _nativeConsole.EnsureStarted();
            var hostHwnd = WindowNative.GetWindowHandle(this);
            if (_nativeConsole.TryBind(hostHwnd) && _nativeConsole.IsBound)
            {
                _nativeConsole.Attach(console);
                // The native console is a real top-level window that sits above the XAML tree, so
                // showing it before the splash has faded would cover the boot animation.  Keep it
                // hidden until the splash is gone; its streamed/repainted content is still applied.
                showConsole = _consoleVisible && BootAnimationPanel.Visibility != Visibility.Visible &&
                    selected?.State != VirtualSessionState.Stopped && AppWindow.IsVisible;
                if (showConsole)
                {
                    try
                    {
                        var scale = Compositor.XamlRoot?.RasterizationScale ?? 1.0;
                        var origin = Compositor.TransformToVisual(null).TransformPoint(new Windows.Foundation.Point(0, 0));
                        _nativeConsole.MoveToCompositor(hostHwnd, (int)Math.Round(origin.X), (int)Math.Round(origin.Y),
                            Math.Max(1, (int)Math.Round(Compositor.ActualWidth)),
                            Math.Max(1, (int)Math.Round(Compositor.ActualHeight)), scale);
                    }
                    catch (Exception ex)
                    {
                        AppRuntime.Log.Warn($"native console positioning failed: {ex.Message}");
                    }
                    _nativeConsole.SetVisible(true);
                    if (!_consoleShown) _nativeConsole.Focus(hostHwnd);
                }
                else _nativeConsole.SetVisible(false);
                // Size the window before delivering the first output so the console wraps at
                // the real column count instead of its initial 1-column client area.
                var chunk = console.DrainOutput();
                if (chunk.Length != 0)
                {
                    _pendingConsole.Append(chunk);
                    _diagnosticConsoleOutput.Append(chunk);
                    if (_diagnosticConsoleOutput.Length > 65536)
                        _diagnosticConsoleOutput.Remove(0, _diagnosticConsoleOutput.Length - 65536);
                }
                if (_pendingConsole.Length != 0)
                {
                    _nativeConsole.SendText(_pendingConsole.ToString());
                    _pendingConsole.Clear();
                }
                // Text-mode UIs (the console logon UI) draw into the console's screen buffer rather
                // than its output stream; repaint the hosted window with the whole screen.
                var screenVersion = console.ScreenVersion;
                if (screenVersion != _consoleScreenVersion)
                {
                    _consoleScreenVersion = screenVersion;
                    _nativeConsole.SendScreen(console.ScreenText());
                }
                _nativeConsole.SetMask(console.MaskInput);
                var localEcho = selected?.State != VirtualSessionState.Active;
                _nativeConsole.SetLocalEcho(localEcho);
            }
        }
        if (!showConsole) _nativeConsole?.SetVisible(false);
        _consoleShown = showConsole;
        var xamlConsoleVisible = !native && _consoleVisible && console is not null && selected?.State != VirtualSessionState.Stopped;
        ConsolePanel.Visibility = xamlConsoleVisible ? Visibility.Visible : Visibility.Collapsed;
        if (xamlConsoleVisible && console is not null)
        {
            var output = console.DrainOutput();
            if (output.Length != 0)
            {
                ConsoleOutput.Text += output;
                if (ConsoleOutput.Text.Length > 65536) ConsoleOutput.Text = ConsoleOutput.Text[^65536..];
                ConsoleScroll.ChangeView(null, ConsoleScroll.ExtentHeight, null, true);
            }
        }
        SasButton.Visibility = native ? Visibility.Visible : Visibility.Collapsed;
        SasButton.IsEnabled = !_busy && native && secure && selected is not null;
        ConsoleToggleButton.Visibility = Visibility.Collapsed;// console is not null ? Visibility.Visible : Visibility.Collapsed;
        ConsoleToggleButton.Content = _consoleVisible && console is not null ? "显示桌面" : "显示控制台";
        ConsoleToggleButton.IsEnabled = !_busy && console is not null;
        SessionSelector.IsEnabled = !_busy;
        BroadcastButton.IsEnabled = _session is not null;
        DesktopTitle.Text = desktop is null ? "虚拟 Windows 桌面" : $"{desktop.WindowStation.Name}\\{desktop.Name}";
        SessionStatus.Text = selected is null ? "" : $"会话 {selected.Id} · {selected.UserName} · {StateText(selected.State)}" +
            (selected.ShellId is int pid ? $" · {selected.ShellName} PID {pid}" : "");
        ErrorText.Text = AppRuntime.Error;
        Compositor.Sync();
    }

    /// <summary>Shows the boot splash at full opacity while the guest is still initializing.</summary>
    private void ShowBootAnimation()
    {
        if (BootAnimationPanel.Visibility == Visibility.Visible && _bootFade is null) return;
        StopBootFade();
        BootAnimationPanel.Opacity = 1;
        BootAnimationPanel.Visibility = Visibility.Visible;
    }

    /// <summary>Fades the boot splash out when Winlogon is ready so the compositor view emerges.</summary>
    private void FadeOutBootAnimation()
    {
        var storyboard = new Storyboard();
        var fade = new DoubleAnimation
        {
            From = BootAnimationPanel.Opacity,
            To = 0,
            Duration = TimeSpan.FromMilliseconds(400),
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };
        Storyboard.SetTarget(fade, BootAnimationPanel);
        Storyboard.SetTargetProperty(fade, "Opacity");
        storyboard.Children.Add(fade);
        storyboard.Completed += (_, _) =>
        {
            if (_closed || !ReferenceEquals(_bootFade, storyboard)) return;
            _bootFade = null;
            storyboard.Stop();
            BootAnimationPanel.Visibility = Visibility.Collapsed;
            BootAnimationPanel.Opacity = 1;
        };
        _bootFade = storyboard;
        storyboard.Begin();
    }

    private void StopBootFade()
    {
        var storyboard = _bootFade;
        _bootFade = null;
        storyboard?.Stop();
    }

    private static string StateText(VirtualSessionState state) => state switch
    {
        VirtualSessionState.Starting => "初始化中",
        VirtualSessionState.SignedOut => "未登录",
        VirtualSessionState.SigningIn => "正在登录",
        VirtualSessionState.Active => "桌面就绪",
        VirtualSessionState.Locked => "已锁定",
        VirtualSessionState.SigningOut => "正在注销",
        _ => "已停止"
    };

    private void OnToggleConsole(object sender, RoutedEventArgs args)
    {
        _consoleVisible = !_consoleVisible;
        if (_consoleVisible) _nativeConsole?.Focus(WindowNative.GetWindowHandle(this));
        Sync();
    }

    private void OnConsoleInputKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (args.Key != VirtualKey.Enter || _console is null) return;
        var line = ConsoleInput.Text;
        ConsoleOutput.Text += $"\r\n{line}\r\n";
        _console.SendLine(line);
        ConsoleInput.Text = "";
        args.Handled = true;
    }

    private async Task ExecuteAsync(string action, Func<HostSession, Task> execute)
    {
        if (_busy || _session is not { } session) return;
        _busy = true;
        Sync();
        try
        {
            await execute(session);
            if (!ReferenceEquals(_session, session)) return;
            AppRuntime.SetMessage("");
            session.Windows.ViewDesktop(null);
            if (Selected?.State == VirtualSessionState.Active) Compositor.Focus(FocusState.Programmatic);
        }
        catch (OperationCanceledException) when (!AppRuntime.IsRunning) { }
        catch (Exception ex) { AppRuntime.ReportError(action, ex); }
        finally { _busy = false; Sync(); }
    }

    private async void OnAddUser(object sender, RoutedEventArgs args)
    {
        if (Selected is not { } selected) return;
        await ExecuteAsync("创建用户", async s =>
        {
            var name = new TextBox { Header = "用户名", MaxLength = 64 };
            var password = new PasswordBox { Header = "密码" };
            var confirm = new PasswordBox { Header = "确认密码" };
            var error = new TextBlock { TextWrapping = TextWrapping.Wrap };
            var content = new StackPanel { Spacing = 12 };
            content.Children.Add(name);
            content.Children.Add(password);
            content.Children.Add(confirm);
            content.Children.Add(error);
            var dialog = new ContentDialog
            {
                XamlRoot = ((FrameworkElement)Content).XamlRoot, Title = "创建用户", Content = content,
                PrimaryButtonText = "创建", CloseButtonText = "取消", DefaultButton = ContentDialogButton.Primary
            };
            dialog.PrimaryButtonClick += (_, e) =>
            {
                if (!string.IsNullOrWhiteSpace(name.Text) && password.Password == confirm.Password) return;
                e.Cancel = true;
                error.Text = string.IsNullOrWhiteSpace(name.Text) ? "请输入用户名。" : "两次输入的密码不一致。";
            };
            try
            {
                if (await dialog.ShowAsync() == ContentDialogResult.Primary)
                    await s.System.CreateUserAsync(selected.Id, name.Text.Trim(), password.Password);
            }
            finally { password.Password = confirm.Password = ""; }
        });
    }

    private async void OnLock(object sender, RoutedEventArgs args)
    {
        if (Selected is { } selected) await ExecuteAsync("锁定虚拟会话", s => s.System.LockAsync(selected.Id));
    }

    private void OnSendCtrlAltDelete(object sender, RoutedEventArgs args)
    {
        if (_session?.System.UsesWindowsImages == true)
        {
            // The guest text-mode logon UI reads the secure attention sequence from its console
            // input buffer (LockedView unlocks on any key, and the credential page expects SAS), so
            // queue the KEY_EVENT records there instead of only focusing the window.
            _consoleVisible = true;
            SendSecureAttentionSequence();
            _nativeConsole?.Focus(WindowNative.GetWindowHandle(this));
            Sync();
            return;
        }
        if (Compositor.SendCtrlAltDelete())
            _session?.Runtime.Trace.Info("sent virtual Ctrl+Alt+Delete to the secure desktop");
    }

    /// <summary>Queues the virtual Ctrl+Alt+Del KEY_EVENT records for the guest's console input.</summary>
    private void SendSecureAttentionSequence()
    {
        if (_console is not { } console) return;
        console.SendCtrlAltDelete();
        AppRuntime.Log.Info($"queued virtual Ctrl+Alt+Delete: session={Selected?.Id}, " +
            $"console=0x{console.GetHashCode():X}, pending={console.PendingKeyCount}");
    }

    /// <summary>
    /// Diagnostic/automation switch: a script can drop <c>console-sas-request</c> into the app's
    /// LocalState folder and the next repaint injects one secure attention sequence, which makes the
    /// SAS path testable without clicking the session window.
    /// </summary>
    private void PollSecureAttentionRequest()
    {
        if (_session?.System.UsesWindowsImages != true || _console is null) return;
        var marker = Path.Combine(AppRuntime.DiagnosticDirectory, "console-sas-request");
        if (!File.Exists(marker)) return;
        try { File.Delete(marker); } catch { }
        SendSecureAttentionSequence();
    }

    /// <summary>
    /// Diagnostic/automation switches for the text-mode logon UI.  Both live next to the trace file:
    /// <c>console-screen-dump-request</c> writes the active 80x25 screen to
    /// <c>console-screen.txt</c>, and <c>console-key-request</c> feeds key events into the guest
    /// console input buffer (one command per line: <c>sas</c>, <c>text void</c>,
    /// <c>key 0x0D</c> or <c>key 0x0D 0x1C 13</c>).  They make the logon UI scriptable without
    /// clicking the session window and without waiting for console trace throttling.
    /// </summary>
    private void PollConsoleDiagnostics()
    {
        if (_session?.System.UsesWindowsImages != true || _console is not { } console) return;
        var directory = AppRuntime.DiagnosticDirectory;
        var dump = Path.Combine(directory, "console-screen-dump-request");
        if (File.Exists(dump))
        {
            try { File.Delete(dump); } catch { }
            try
            {
                var screen = console.ScreenText();
                File.WriteAllText(Path.Combine(directory, "console-screen.txt"),
                    string.IsNullOrWhiteSpace(screen) ? _diagnosticConsoleOutput.ToString() : screen);
            }
            catch (Exception ex) { AppRuntime.Log.Warn($"console screen dump failed: {ex.Message}"); }
        }

        var keys = Path.Combine(directory, "console-key-request");
        if (!File.Exists(keys)) return;
        string[] lines;
        try { lines = File.ReadAllLines(keys); } catch { return; }
        try { File.Delete(keys); } catch { }
        var queued = 0;
        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.Equals("sas", StringComparison.OrdinalIgnoreCase))
            {
                console.SendCtrlAltDelete();
                queued++;
                continue;
            }
            if (line.StartsWith("line ", StringComparison.OrdinalIgnoreCase))
            {
                console.SendLine(raw.TrimStart()[5..]);
                queued++;
                continue;
            }
            if (line.StartsWith("text ", StringComparison.OrdinalIgnoreCase))
            {
                foreach (var character in line[5..])
                {
                    var virtualKey = character switch
                    {
                        ' ' => (ushort)0x20,
                        >= 'a' and <= 'z' => (ushort)(character - 0x20),
                        >= 'A' and <= 'Z' => (ushort)character,
                        >= '0' and <= '9' => (ushort)character,
                        _ => (ushort)0
                    };
                    console.SendKey(virtualKey, 0, character, 0, true);
                    console.SendKey(virtualKey, 0, character, 0, false);
                    queued++;
                }
                continue;
            }
            var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2 || !parts[0].Equals("key", StringComparison.OrdinalIgnoreCase)) continue;
            if (!ushort.TryParse(parts[1].Replace("0x", string.Empty, StringComparison.OrdinalIgnoreCase),
                    NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var key)) continue;
            ushort scan = 0;
            if (parts.Length > 2)
                ushort.TryParse(parts[2].Replace("0x", string.Empty, StringComparison.OrdinalIgnoreCase),
                    NumberStyles.HexNumber, CultureInfo.InvariantCulture, out scan);
            var text = parts.Length > 3 && int.TryParse(parts[3], NumberStyles.Integer, CultureInfo.InvariantCulture,
                out var code) ? (char)code : '\0';
            console.SendKey(key, scan, text, 0, true);
            console.SendKey(key, scan, text, 0, false);
            queued++;
        }
        if (queued > 0)
        {
            AppRuntime.Log.Info($"queued {queued} virtual console key event(s): " +
                $"pending={console.PendingKeyCount}");
        }
    }

    private async void OnSignOut(object sender, RoutedEventArgs args)
    {
        if (Selected is { } selected) await ExecuteAsync("注销虚拟会话", s => s.System.SignOutAsync(selected.Id));
    }

    private async void OnNewSession(object sender, RoutedEventArgs args) =>
        await ExecuteAsync("新建虚拟会话", s => s.System.CreateSessionAsync());

    private void OnSessionSelected(object sender, SelectionChangedEventArgs args)
    {
        if (_updating || Selected is not { } selected || _session is null) return;
        _session.Runtime.SetActiveConsoleSession(selected.Id);
        _session.Windows.ViewDesktop(null);
        Sync();
    }

    private async void OnRunProgram(object sender, RoutedEventArgs args) => await ExecuteAsync("在虚拟桌面运行程序", async s =>
    {
        var desktop = s.Windows.DisplayDesktop;
        if (s.System.GetShell(desktop) is null) return;
        var picker = new FileOpenPicker { SuggestedStartLocation = PickerLocationId.ComputerFolder };
        picker.FileTypeFilter.Add(".exe");
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(this));
        var file = await picker.PickSingleFileAsync();
        if (file is not null && ReferenceEquals(AppRuntime.Session, s) && AppRuntime.IsRunning && s.System.GetShell(desktop) is not null)
            await s.StartProcessAsync(file.Path, desktop);
    });

    private async void OnRuntimeClicked(object sender, RoutedEventArgs args)
    {
        if (AppRuntime.IsRunning) await AppRuntime.StopAsync();
        else if (AppRuntime.CanConfigure) await AppRuntime.StartAsync();
    }

    private void OnManageStations(object sender, RoutedEventArgs args)
    {
        AppRuntime.Navigate("stations");
        ((App)Application.Current).MainWindow?.Activate();
    }

    private void OnFollowInput(object sender, RoutedEventArgs args)
    {
        _session?.Windows.ViewDesktop(null);
        Sync();
    }

    private void OnBroadcastClicked(object sender, RoutedEventArgs args)
    {
        if (_session is null) return;
        var text = MessageInput.Text;
        if (MessageInput.SelectedItem is ComboBoxItem item && text == item.Content?.ToString()) text = (string)item.Tag;
        if (!TryParseInteger(text, out var message) || message > uint.MaxValue ||
            !TryParseInteger(WParamInput.Text, out var wParam) || !TryParseInteger(LParamInput.Text, out var lParam))
        {
            MessageResult.Text = "请输入有效的消息 ID（uint32）和参数（64 位整数）。";
            return;
        }
        try
        {
            var count = _session.Windows.BroadcastMessage((uint)message, wParam, unchecked((long)lParam));
            AppRuntime.Log.Info($"broadcast window message: message=0x{message:X8}, windows={count}");
            MessageResult.Text = $"已向 {count} 个窗口投递消息。";
        }
        catch (Exception ex) { AppRuntime.ReportError("发送全局窗口消息", ex); }
    }

    private static bool TryParseInteger(string text, out ulong value)
    {
        text = text.Trim();
        if (text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
            return ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out value);
        if (ulong.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out value)) return true;
        if (!long.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out var signed)) return false;
        value = unchecked((ulong)signed);
        return true;
    }
}
