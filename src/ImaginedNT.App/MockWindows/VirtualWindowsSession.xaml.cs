using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Runtime;
using ImaginedNT.FullTrustApp.Hosting;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media.Animation;
using System.Globalization;
using System.Text;
using Windows.UI.Core;
using Windows.UI.Xaml.Navigation;

using ImaginedNT.FullTrustApp.MockWindows;

namespace ImaginedNT.App.MockWindows;

public sealed partial class VirtualWindowsSession : Page
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(60) };
    private HostSession? _session;
    private VirtualSessionSnapshot[] _sessions = [];
    private bool _pageScaleReady;
    private bool _updating;
    private bool _busy;
    private int _logTicks;
    private bool _closed;
    private bool _messageDialogOpen;
    private HostSession? _subscribedSession;
    private Storyboard? _bootFade;
    private readonly StringBuilder _diagnosticConsoleOutput = new();
    private readonly HashSet<(uint SessionId, int ShellId)> _autoConhostRequests = [];
    private VirtualConsole? _console;
    private VirtualSessionSnapshot? Selected => SessionSelector.SelectedIndex >= 0 && SessionSelector.SelectedIndex < _sessions.Length
        ? _sessions[SessionSelector.SelectedIndex] : null;

    public VirtualWindowsSession()
    {
        InitializeComponent();
        try
        {
            if (Windows.Storage.ApplicationData.Current.LocalSettings.Values["VirtualWindowsSession.PageScale"] is double scale &&
                !double.IsNaN(scale) && !double.IsInfinity(scale))
                PageScaleSlider.Value = Math.Clamp(scale, PageScaleSlider.Minimum, PageScaleSlider.Maximum);
        }
        catch (Exception ex)
        {
            AppRuntime.ReportError("读取页面缩放", ex);
        }
        _pageScaleReady = true;
        _timer.Tick += OnTick;
    }

    private void OnGamepadControlExited(object? sender, EventArgs e) => MoreOptionFlyoutButton.Focus(FocusState.Keyboard);

    private void OnPageViewportSizeChanged(object sender, SizeChangedEventArgs e) => UpdatePageScale();

    private void OnPageScaleChanged(object sender, Windows.UI.Xaml.Controls.Primitives.RangeBaseValueChangedEventArgs e)
    {
        UpdatePageScale();
        if (!_pageScaleReady) return;
        try
        {
            Windows.Storage.ApplicationData.Current.LocalSettings.Values["VirtualWindowsSession.PageScale"] = e.NewValue;
        }
        catch (Exception ex)
        {
            AppRuntime.ReportError("保存页面缩放", ex);
        }
    }

    private void UpdatePageScale()
    {
        if (PageContent is null || PageViewport is null || PageScaleSlider is null || PageScaleTransform is null ||
            PageViewport.ActualWidth <= 0 || PageViewport.ActualHeight <= 0) return;
        PageScaleTransform.ScaleX = PageScaleTransform.ScaleY = PageScaleSlider.Value / 100;
        PageContent.Width = PageViewport.ActualWidth / PageScaleTransform.ScaleX;
        PageContent.Height = PageViewport.ActualHeight / PageScaleTransform.ScaleY;
    }

    protected override void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        _closed = false;
        AppRuntime.Changed += UpdateSession;
        _timer.Start();
        UpdateSession();
        ShowBootAnimation();
        Compositor.EmptyHint.Visibility = Visibility.Collapsed;
        if (!AppRuntime.HasAttemptedStart) _ = AppRuntime.StartAsync();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        _closed = true;
        _timer.Stop();
        AppRuntime.Changed -= UpdateSession;
        StopBootFade();
        MessageFlyout.Hide();
        Compositor.Attach(null);
        UnsubscribeFromSession();
        _session = null;
        _console = null;
    }

    private void OnTick(object? sender, object args)
    {
        try
        {
            AppRuntime.DrainOutput();
            Sync();
            if (++_logTicks % 10 == 0) RefreshLog();
        }
        catch (Exception ex)
        {
            _timer.Stop();
            AppRuntime.ReportError("刷新虚拟会话桌面", ex);
        }
    }

    private void UpdateSession()
    {
        if (!Dispatcher.HasThreadAccess)
        {
            _ = Dispatcher.RunAsync(CoreDispatcherPriority.Normal, UpdateSession);
            return;
        }

        if (_closed) return;
        var session = AppRuntime.IsRunning ? AppRuntime.Session : null;
        Compositor.Visibility = session is null ? Visibility.Collapsed : Visibility.Visible;
        StartSessionItem.IsEnabled = AppRuntime.CanConfigure;
        ShutdownSessionItem.IsEnabled = AppRuntime.IsRunning;
        if (!ReferenceEquals(_session, session))
        {
            MessageFlyout.Hide();
            UnsubscribeFromSession();
            _session = session;
            if (session is not null)
            {
                _subscribedSession = session;
                session.System.MessageRequested += OnMessageRequested;
                session.Runtime.GlobalMessageRequired += OnMessageRequested;
            }
            _autoConhostRequests.Clear();
            _console = null;
            _diagnosticConsoleOutput.Clear();
            Compositor.Attach(session?.Windows);
        }
        Sync();
    }

    private void UnsubscribeFromSession()
    {
        if (_subscribedSession is not null)
        {
            _subscribedSession.System.MessageRequested -= OnMessageRequested;
            _subscribedSession.Runtime.GlobalMessageRequired -= OnMessageRequested;
        }
        _subscribedSession = null;
    }

    private void OnMessageRequested(string message)
    {
        _ = Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () => _ = ShowMessageDialogAsync(message));
    }

    private async Task ShowMessageDialogAsync(string message)
    {
        if (_closed || _messageDialogOpen) return;
        _messageDialogOpen = true;
        try
        {
            var dialog = new ContentDialog
            {
                Title = "提示",
                Content = message,
                CloseButtonText = "确定",
                DefaultButton = ContentDialogButton.Close
            };
            await dialog.ShowAsync();
        }
        finally
        {
            _messageDialogOpen = false;
        }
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

        var booting = _session is null || selected is null || selected.State == VirtualSessionState.Starting;
        if (booting)
        {
            if (AppRuntime.IsInitializing || _session is not null)
                BootMessageTextBlock.Text = "";
            else if (AppRuntime.HasAttemptedStart)
                BootMessageTextBlock.Text = "运行时未启动";
            ShowBootAnimation();
        }
        else
        {
            BootMessageTextBlock.Text = "";
            if (BootAnimationPanel.Visibility == Visibility.Visible && _bootFade is null)
            {
                FadeOutBootAnimation();
                Compositor.EmptyHint.Visibility = Visibility.Visible;
            }
        }

        var spinning = _session?.System.SmssStarted == true && BootAnimationPanel.Visibility == Visibility.Visible;
        if (BootProgressRing.IsActive != spinning) BootProgressRing.IsActive = spinning;

        var console = selected is not null ? _session?.System.GetConsole(selected.Id) : null;
        if (!ReferenceEquals(console, _console))
        {
            _console = console;
            _diagnosticConsoleOutput.Clear();
        }
        if (native && selected is not null)
        {
            if (selected.State == VirtualSessionState.Active && desktop == inputDesktop &&
                selected.ShellId is int shellId && _autoConhostRequests.Add((selected.Id, shellId)))
                _ = StartAutomaticSystemConsoleAsync(_session!.System, selected.Id);
            if (secure && selected.State is (VirtualSessionState.SignedOut or VirtualSessionState.SigningIn or VirtualSessionState.Locked))
                _session!.System.EnsureLogonConhost(selected.Id);
            if (secure && console is not null)
            {
                _diagnosticConsoleOutput.Append(console.DrainOutput());
                if (_diagnosticConsoleOutput.Length > 65536)
                    _diagnosticConsoleOutput.Remove(0, _diagnosticConsoleOutput.Length - 65536);
            }
        }
        PollSecureAttentionRequest();
        PollConsoleDiagnostics();
        SasButton.IsEnabled = !_busy && secure && selected is not null;
        SystemConsoleButton.Visibility = native ? Visibility.Visible : Visibility.Collapsed;
        var logonConsole = secure && console is { ForLogonUi: true } &&
            selected?.State is (VirtualSessionState.SignedOut or VirtualSessionState.SigningIn or VirtualSessionState.Locked);
        SystemConsoleButton.Content = logonConsole ? "打开登录控制台" : "新建命令提示符";
        SystemConsoleButton.IsEnabled = !_busy && (logonConsole ||
            (selected?.State == VirtualSessionState.Active && desktop == inputDesktop));
        SessionSelector.IsEnabled = !_busy;
        BroadcastButton.IsEnabled = _session is not null;
        DesktopTitle.Text = desktop is null ? "虚拟 Windows 桌面" : $"{desktop.WindowStation.Name}\\{desktop.Name}";
        SessionStatus.Text = selected is null ? "" : $"{selected.UserName} ({StateText(selected.State)}){Environment.NewLine}" + (selected.ShellId is int pid ? $"{selected.ShellName} PID {pid}" : "");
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

    private async void OnSystemConsole(object sender, RoutedEventArgs args)
    {
        if (Selected is not { } selected || _session is not { } session) return;
        if (selected.State == VirtualSessionState.Active)
            await ExecuteAsync("新建命令提示符", s => s.System.StartSystemConsoleAsync(selected.Id));
        else
        {
            session.System.EnsureLogonConhost(selected.Id, reopen: true);
            Compositor.Focus(FocusState.Programmatic);
        }
    }

    private static async Task StartAutomaticSystemConsoleAsync(VirtualWindowsSystem system, uint id)
    {
        try { await system.StartSystemConsoleAsync(id, automatic: true); }
        catch (OperationCanceledException) when (system.IsStopping) { }
        catch (Exception ex) { AppRuntime.ReportError("自动启动系统控制台", ex); }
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
            SendSecureAttentionSequence();
            Compositor.Focus(FocusState.Programmatic);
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

    private async void OnSignIn(object sender, RoutedEventArgs args)
    {
        if (_busy || Selected is not { } selected || _session is not { } session) return;
        var create = session.System.NeedsAccount;
        var user = new TextBox { Header = "用户名", Text = selected.UserName };
        var password = new PasswordBox { Header = "密码" };
        var fields = new StackPanel { Spacing = 8 };
        fields.Children.Add(user);
        fields.Children.Add(password);
        var dialog = new ContentDialog
        {
            Title = create ? "创建来宾账户并登录" : "登录虚拟会话",
            Content = fields,
            PrimaryButtonText = "登录",
            CloseButtonText = "取消"
        };
        if (await dialog.ShowAsync() != ContentDialogResult.Primary || _closed || !ReferenceEquals(session, _session)) return;
        await ExecuteAsync("登录虚拟会话", async s =>
        {
            if (create) await s.System.CreateUserAsync(selected.Id, user.Text.Trim(), password.Password);
            await s.System.SignInAsync(selected.Id, user.Text.Trim(), password.Password);
        });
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
        var path = new TextBox { Header = "来宾程序路径", PlaceholderText = @"C:\Windows\System32\cmd.exe" };
        var dialog = new ContentDialog
        {
            Title = "在虚拟桌面运行程序",
            Content = path,
            PrimaryButtonText = "运行",
            CloseButtonText = "取消"
        };
        if (await dialog.ShowAsync() == ContentDialogResult.Primary &&
            ReferenceEquals(AppRuntime.Session, s) && AppRuntime.IsRunning &&
            !string.IsNullOrWhiteSpace(path.Text))
            await s.StartProcessAsync(path.Text.Trim(), desktop);
    });

    private async void StartSession(object sender, RoutedEventArgs args) => await AppRuntime.StartAsync();

    private async void ShutdownSession(object sender, RoutedEventArgs args)
    {
        if (AppRuntime.IsRunning) await AppRuntime.StopAsync();
    }

    private void OnBack(object sender, RoutedEventArgs args)
    {
        if (Frame.CanGoBack) Frame.GoBack();
    }

    private void OnRuntimeOptions(object sender, RoutedEventArgs args)
    {
        if (Frame.CanGoBack) Frame.GoBack();
        ((App)Application.Current).MainPage?.OpenRuntimeSettings();
    }

    private void OnFollowInput(object sender, RoutedEventArgs args)
    {
        _session?.Windows.ViewDesktop(null);
        Sync();
    }

    private void OnBroadcastClicked(object sender, RoutedEventArgs args)
    {
        if (_session is null) return;
        var text = string.IsNullOrWhiteSpace(CustomMessageInput.Text)
            ? (MessageInput.SelectedItem as ComboBoxItem)?.Tag as string ?? ""
            : CustomMessageInput.Text;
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

    private void OnLogWindowButtonToggled(object sender, RoutedEventArgs e)
    {
        LogOutput.Visibility = LogWindowToggleButton.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        RefreshLog();
    }
    private void OnCrashRequested(object sender, RoutedEventArgs e)
    {
        Environment.FailFast("Crash requested by user");
    }

    private void RefreshLog()
    {
        if (LogOutput.Visibility != Visibility.Visible) return;
        var text = string.Join(Environment.NewLine, AppRuntime.Log.Snapshot()
            .Concat(_session?.Runtime.Trace.Snapshot() ?? [])
            .OrderBy(e => e.Timestamp).TakeLast(200).Select(TraceLog.TraceEventToReadable));
        if (AppRuntime.TerminalOutput.Length > 0) text += Environment.NewLine + AppRuntime.TerminalOutput;
        if (LogOutput.Text != text) LogOutput.Text = text;
    }
}
