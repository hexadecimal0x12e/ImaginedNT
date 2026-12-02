using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using ImaginedNT.AppShared.Gui;
using ImaginedNT.FullTrustApp.Gui;
using ImaginedNT.FullTrustApp.Hosting;
using Microsoft.UI.Xaml.Media.Imaging;
using System.Runtime.InteropServices.WindowsRuntime;
using Windows.Foundation;
using Windows.UI;
using Microsoft.UI.Input;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Text;
using Windows.System;

namespace ImaginedNT.FullTrustApp.Controls;

public sealed partial class DwmCompositor : UserControl
{
    private sealed class WindowVisual
    {
        public ulong Handle;
        public bool IsChild;
        public Border Frame = null!;
        public Grid Layout = null!;
        public Grid? TitleBar;
        public MenuBar? MenuBar;
        public string? MenuSignature;
        public TextBlock? TitleText;
        public Button? MinimizeButton;
        public Button? MaximizeButton;
        public Button? CloseButton;
        public WindowSnapshot Snapshot = null!;
        public Border? ContentSurface;
        public Canvas? ChildCanvas;
        public TextBlock? ChildText;
        public TextBox? ChildEdit;
        public Canvas? StatusBarCanvas;
        public Button? ChildButton;
        public Image? BitmapImage;
        public WriteableBitmap? Bitmap;
        public long FrameVersion;
    }

    private static readonly Color AccentColor = Color.FromArgb(0xFF, 0x80, 0x80, 0x80);
    private static readonly Color InactiveBorderColor = Color.FromArgb(0xFF, 0xB8, 0xB8, 0xB8);
    private static readonly Color ChromeColor = Color.FromArgb(0xFF, 0xF3, 0xF3, 0xF3);
    private static readonly Color FrameColor = Color.FromArgb(0xFF, 0xFF, 0xFF, 0xFF);
    private static readonly Color TitleTextColor = Color.FromArgb(0xFF, 0x00, 0x00, 0x00);
    private static readonly Color MutedTextColor = Color.FromArgb(0xFF, 0x77, 0x77, 0x77);

    [Flags]
    private enum ResizeEdge
    {
        None = 0, Left = 1, Top = 2, Right = 4, Bottom = 8,
        TopLeft = Top | Left, TopRight = Top | Right, BottomLeft = Bottom | Left, BottomRight = Bottom | Right
    }

    private readonly Dictionary<ulong, WindowVisual> _visuals = new();
    private readonly Dictionary<MessageBoxRequest, Border> _messageBoxes = new();
    private WindowManager? _manager;
    private MessageBoxRequest? _activeMessageBox;
    private int _lastVersion = -1;
    private ulong _dragHandle;
    private int _dragOffsetX;
    private int _dragOffsetY;
    private ResizeEdge _resizeEdge;
    private GuiRect _dragRect;
    private InputSystemCursorShape _cursorShape;
    private readonly Dictionary<InputSystemCursorShape, InputSystemCursor> _cursors = new();
    private int _pressedButton = -1;
    private Window? _hostWindow;
    private Window? _ownerWindow;
    private bool _restoreKeyboardFocus;
    private ImaginedNT.Core.Runtime.DesktopObject? _desktop;

    public DwmCompositor()
    {
        InitializeComponent();
        AddHandler(UIElement.PointerPressedEvent, new PointerEventHandler(OnPointerPressed), true);
        AddHandler(UIElement.PointerMovedEvent, new PointerEventHandler(OnPointerMoved), true);
        AddHandler(UIElement.PointerReleasedEvent, new PointerEventHandler(OnPointerReleased), true);
        AddHandler(UIElement.PointerWheelChangedEvent, new PointerEventHandler(OnPointerWheelChanged), true);
        AddHandler(UIElement.PointerCanceledEvent, new PointerEventHandler(OnPointerCanceled), true);
        AddHandler(UIElement.PointerCaptureLostEvent, new PointerEventHandler(OnPointerCaptureLost), true);
        PointerExited += OnPointerExited;
        KeyDown += OnKeyDown;
        KeyUp += OnKeyUp;
        CharacterReceived += OnCharacterReceived;
        SizeChanged += OnSizeChanged;
        Loaded += OnLoaded;
        Unloaded += OnUnloaded;
        GotFocus += OnGotFocus;
        LostFocus += OnLostFocus;
    }

    public int WindowCount => _visuals.Values.Count(v => !v.IsChild) +
        _messageBoxes.Count(pair => !pair.Key.Completion.IsCompleted && pair.Key.Desktop == _manager?.DisplayDesktop);

    public bool SendCtrlAltDelete()
    {
        Focus(FocusState.Programmatic);
        return CompositorInput.SendCtrlAltDelete(_manager);
    }

    public void SetHostWindow(Window? window)
    {
        _ownerWindow = window;
        if (_hostWindow is not null) _hostWindow.Activated -= OnHostActivated;
        _hostWindow = window;
        if (_hostWindow is not null) _hostWindow.Activated += OnHostActivated;
    }

    public void Attach(WindowManager? manager)
    {
        if (!ReferenceEquals(_manager, manager))
        {
            ResetPointerState();
            ReleasePointerCaptures();
            _manager?.ReleaseKeyboard();
            if (_manager is not null) _manager.MessageBoxRequested -= OnMessageBoxRequested;
            ClearMessageBoxes();
            ClearVisuals();
            _manager = manager;
            if (manager is not null) manager.MessageBoxRequested += OnMessageBoxRequested;
        }
        _lastVersion = -1;
        if (manager is null)
        {
            ClearVisuals();
            EmptyHint.Visibility = Visibility.Visible;
            return;
        }
        manager.SetScreenSize(Math.Max(1, (int)ActualWidth), Math.Max(1, (int)ActualHeight));
        Sync();
    }

    /// <summary>Called by the App's timer; cheap when the manager version has not changed.</summary>
    public void Sync()
    {
        var manager = _manager;
        if (manager is null)
        {
            if (_visuals.Count != 0) ClearVisuals();
            EmptyHint.Visibility = Visibility.Visible;
            return;
        }
        var version = manager.Version;
        if (_desktop != manager.DisplayDesktop || IsEnabled != manager.IsInputDesktop)
        {
            _desktop = manager.DisplayDesktop;
            ResetPointerState();
            ReleasePointerCaptures();
        }
        IsEnabled = manager.IsInputDesktop;
        if (version != _lastVersion)
        {
            _lastVersion = version;
            var snapshots = manager.Snapshot();
            UpdateVisuals(snapshots.Where(s => s.Desktop == manager.DisplayDesktop).ToArray());
            (manager.Drawing as GdiDrawing)?.Prune(snapshots);
        }
        if (manager.Drawing is GdiDrawing drawing)
            foreach (var visual in _visuals.Values) UpdateBitmap(visual, drawing.GetFrame(visual.Handle));
        SyncMessageBoxes();
    }

    private static void UpdateBitmap(WindowVisual visual, GdiFrame? frame)
    {
        if (frame is null || visual.FrameVersion == frame.Version) return;
        if (visual.BitmapImage is null)
        {
            visual.BitmapImage = new Image
            {
                IsHitTestVisible = false, Stretch = Stretch.Fill,
                HorizontalAlignment = HorizontalAlignment.Left, VerticalAlignment = VerticalAlignment.Top
            };
            if (visual.IsChild && visual.Frame.Child is Grid childGrid)
            {
                childGrid.Children.Insert(0, visual.BitmapImage);
            }
            else if (visual.ChildCanvas is not null)
            {
                Canvas.SetZIndex(visual.BitmapImage, -1);
                visual.ChildCanvas.Children.Add(visual.BitmapImage);
            }
            else
            {
                var content = visual.Frame.Child;
                var grid = new Grid();
                visual.Frame.Child = grid;
                if (content is not null) grid.Children.Add(content);
                grid.Children.Add(visual.BitmapImage);
            }
        }
        if (visual.Bitmap is null || visual.Bitmap.PixelWidth != frame.Width || visual.Bitmap.PixelHeight != frame.Height)
        {
            visual.Bitmap = new WriteableBitmap(frame.Width, frame.Height);
            visual.BitmapImage.Source = visual.Bitmap;
        }
        using (var stream = visual.Bitmap.PixelBuffer.AsStream()) stream.Write(frame.Pixels);
        visual.Bitmap.Invalidate();
        visual.BitmapImage.Width = frame.Width;
        visual.BitmapImage.Height = frame.Height;
        visual.FrameVersion = frame.Version;
    }

    private void OnLoaded(object sender, RoutedEventArgs args)
    {
        if (_hostWindow is null)
        {
            _hostWindow = _ownerWindow ?? (Application.Current as App)?.MainWindow;
            if (_hostWindow is not null) _hostWindow.Activated += OnHostActivated;
        }
        if (_manager is not null)
            _manager.SetScreenSize(Math.Max(1, (int)ActualWidth), Math.Max(1, (int)ActualHeight));
        Sync();
    }

    private void OnUnloaded(object sender, RoutedEventArgs args)
    {
        if (_hostWindow is not null) _hostWindow.Activated -= OnHostActivated;
        _hostWindow = null;
        _restoreKeyboardFocus = false;
        _manager?.ReleaseKeyboard();
        ResetPointerState();
        ReleasePointerCaptures();
    }

    private void OnGotFocus(object sender, RoutedEventArgs args) => _restoreKeyboardFocus = true;

    private void OnLostFocus(object sender, RoutedEventArgs args)
    {
        _manager?.ReleaseKeyboard();
        if (XamlRoot is null) return;
        var focused = FocusManager.GetFocusedElement(XamlRoot) as DependencyObject;
        if (focused is null) return;
        while (focused is not null)
        {
            if (ReferenceEquals(focused, this)) return;
            focused = VisualTreeHelper.GetParent(focused);
        }
        _restoreKeyboardFocus = false;
    }

    private void OnHostActivated(object sender, WindowActivatedEventArgs args)
    {
        _manager?.ReleaseKeyboard();
        if (args.WindowActivationState == WindowActivationState.Deactivated)
        {
            ResetPointerState();
            ReleasePointerCaptures();
            return;
        }
        if (!_restoreKeyboardFocus || _manager is null) return;
        DispatcherQueue.TryEnqueue(() =>
        {
            if (IsLoaded && _restoreKeyboardFocus && _manager is not null && !Focus(FocusState.Programmatic))
                AppRuntime.Log.Warn("desktop keyboard focus restore failed");
        });
    }

    private void OnSizeChanged(object sender, SizeChangedEventArgs args)
    {
        Surface.Clip = new RectangleGeometry { Rect = new Rect(0, 0, args.NewSize.Width, args.NewSize.Height) };
        _manager?.SetScreenSize(Math.Max(1, (int)args.NewSize.Width), Math.Max(1, (int)args.NewSize.Height));
        Sync();
    }

    private void ClearVisuals()
    {
        foreach (var visual in _visuals.Values) RemoveVisual(visual);
        MinimizedWindows.Children.Clear();
        _visuals.Clear();
        _lastVersion = -1;
    }

    private void UpdateVisuals(IReadOnlyList<WindowSnapshot> snapshots)
    {
        var byHandle = snapshots.ToDictionary(s => s.Handle);
        var parents = new HashSet<ulong>(snapshots.Where(s => s.IsChild).Select(s => s.Parent));
        foreach (var snapshot in snapshots)
        {
            if (!_visuals.ContainsKey(snapshot.Handle))
                _visuals.Add(snapshot.Handle, CreateVisual(snapshot));
        }

        foreach (var snapshot in snapshots.OrderBy(s => s.IsChild ? 1 : 0).ThenBy(s => s.ZOrder))
            UpdateVisual(_visuals[snapshot.Handle], snapshot, byHandle, parents.Contains(snapshot.Handle));

        foreach (var handle in _visuals.Keys.Where(h => !byHandle.ContainsKey(h)).ToArray())
        {
            RemoveVisual(_visuals[handle]);
            _visuals.Remove(handle);
        }

        MinimizedWindows.Children.Clear();
        foreach (var snapshot in snapshots.Where(s => !s.IsChild && s.Minimized && (s.Style & Win32.WS_VISIBLE) != 0))
        {
            var restore = new Button
            {
                Content = snapshot.Title, MaxWidth = 220, IsTabStop = false, IsEnabled = snapshot.Enabled
            };
            ToolTipService.SetToolTip(restore, "还原窗口");
            restore.Click += (_, _) => SendCaptionCommand(snapshot.Handle, Win32.SC_RESTORE);
            MinimizedWindows.Children.Add(restore);
        }
        EmptyHint.Visibility = snapshots.Any(s => !s.IsChild && (s.Visible || s.Minimized)) ? Visibility.Collapsed : Visibility.Visible;
    }

    private WindowVisual CreateVisual(WindowSnapshot snapshot)
    {
        var visual = new WindowVisual { Handle = snapshot.Handle, IsChild = snapshot.IsChild };
        var frame = new Border
        {
            Background = new SolidColorBrush(FrameColor),
            BorderBrush = new SolidColorBrush(InactiveBorderColor),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(snapshot.IsChild ? 0 : 7),
            RequestedTheme = ElementTheme.Light,
            Tag = visual
        };
        visual.Frame = frame;

        if (snapshot.IsChild)
        {
            var content = new Grid();
            var children = new Canvas();
            visual.ChildCanvas = children;
            if (snapshot.IsButton)
            {
                var button = new Button
                {
                    HorizontalAlignment = HorizontalAlignment.Stretch,
                    VerticalAlignment = VerticalAlignment.Stretch,
                    HorizontalContentAlignment = HorizontalAlignment.Center,
                    VerticalContentAlignment = VerticalAlignment.Center,
                    MinWidth = 0,
                    MinHeight = 0,
                    Padding = new Thickness(4, 0, 4, 0),
                    FontSize = 13,
                    Background = new SolidColorBrush(ColorFromArgb(snapshot.BackgroundArgb)),
                    Foreground = new SolidColorBrush(ColorFromArgb(snapshot.ForegroundArgb)),
                    BorderThickness = new Thickness(1),
                    BorderBrush = new SolidColorBrush(InactiveBorderColor)
                };
                button.Click += (_, _) =>
                {
                    Focus(FocusState.Programmatic);
                    _manager?.Activate(snapshot.Handle);
                    _manager?.PostCommand(snapshot.Parent, snapshot.Handle);
                };
                visual.ChildButton = button;
                content.Children.Add(button);
            }
            else if (snapshot.ClassName.Equals("EDIT", StringComparison.OrdinalIgnoreCase))
            {
                var edit = new TextBox
                {
                    Text = snapshot.Title,
                    AcceptsReturn = (snapshot.Style & 0x4) != 0,
                    TextWrapping = (snapshot.Style & 0x84) == 0x4 ? TextWrapping.Wrap : TextWrapping.NoWrap,
                    IsReadOnly = (snapshot.Style & 0x800) != 0,
                    MinWidth = 0, MinHeight = 0, Padding = new Thickness(2),
                    BorderThickness = new Thickness(0), FontSize = 13
                };
                edit.GotFocus += (_, _) => _manager?.Activate(snapshot.Handle);
                edit.TextChanging += (_, _) =>
                {
                    if (_manager is not { } manager || manager.GetTitle(snapshot.Handle) == edit.Text) return;
                    if (manager.SetTitle(snapshot.Handle, edit.Text)) manager.PostCommand(snapshot.Parent, snapshot.Handle, 0x300);
                };
                visual.ChildEdit = edit;
                content.Children.Add(edit);
            }
            else if (snapshot.StatusBar is not null)
            {
                visual.StatusBarCanvas = new Canvas { IsHitTestVisible = false };
                content.Children.Add(visual.StatusBarCanvas);
            }
            else
            {
                var isAboutBanner = snapshot.ClassName == ShellAboutApis.BannerClass;
                var isAboutDetails = snapshot.ClassName == ShellAboutApis.DetailsClass;
                var text = new TextBlock
                {
                    Margin = new Thickness(8, 4, 8, 4),
                    VerticalAlignment = isAboutDetails ? VerticalAlignment.Top : VerticalAlignment.Center,
                    TextAlignment = isAboutBanner ? TextAlignment.Center : TextAlignment.Left,
                    TextTrimming = TextTrimming.CharacterEllipsis,
                    Foreground = new SolidColorBrush(ColorFromArgb(snapshot.ForegroundArgb)),
                    FontSize = isAboutBanner ? 50 : 13
                };
                visual.ChildText = text;
                content.Children.Add(text);
            }
            content.Children.Add(children);
            frame.Child = content;
            return visual;
        }

        var layout = new Grid();
        visual.Layout = layout;
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(WindowGeometry.CaptionHeight) });
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(0) });
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        var titleBar = new Grid { Background = new SolidColorBrush(ChromeColor) };
        titleBar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        titleBar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        var title = new TextBlock
        {
            Margin = new Thickness(10, 0, 8, 0),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            FontSize = 12,
            Foreground = new SolidColorBrush(TitleTextColor)
        };
        var buttons = new StackPanel { Orientation = Orientation.Horizontal };
        Grid.SetColumn(buttons, 1);
        visual.MinimizeButton = CreateCaptionButton(visual, "\uE921", "最小化", Win32.SC_MINIMIZE);
        visual.MaximizeButton = CreateCaptionButton(visual, "\uE922", "最大化", Win32.SC_MAXIMIZE);
        visual.CloseButton = CreateCaptionButton(visual, "\uE8BB", "关闭", Win32.SC_CLOSE);
        visual.CloseButton.Resources["ButtonBackgroundPointerOver"] = new SolidColorBrush(Color.FromArgb(0xFF, 0xC4, 0x2B, 0x1C));
        visual.CloseButton.Resources["ButtonForegroundPointerOver"] = new SolidColorBrush(Microsoft.UI.Colors.White);
        visual.CloseButton.Resources["ButtonBackgroundPressed"] = new SolidColorBrush(Color.FromArgb(0xFF, 0xA0, 0x20, 0x15));
        visual.CloseButton.Resources["ButtonForegroundPressed"] = new SolidColorBrush(Microsoft.UI.Colors.White);
        buttons.Children.Add(visual.MinimizeButton);
        buttons.Children.Add(visual.MaximizeButton);
        buttons.Children.Add(visual.CloseButton);
        titleBar.Children.Add(title);
        titleBar.Children.Add(buttons);
        layout.Children.Add(titleBar);
        visual.TitleBar = titleBar;
        visual.TitleText = title;

        var contentSurface = new Border
        {
            Background = new SolidColorBrush(ColorFromArgb(snapshot.BackgroundArgb)),
            CornerRadius = new CornerRadius(0, 0, 6, 6),
            Child = null
        };
        var childCanvas = new Canvas
        {
            HorizontalAlignment = HorizontalAlignment.Stretch,
            VerticalAlignment = VerticalAlignment.Stretch
        };
        contentSurface.Child = childCanvas;
        var menuBar = new MenuBar { Padding = new Thickness(0), MinHeight = 0 };
        visual.MenuBar = menuBar;
        Grid.SetRow(menuBar, 1);
        layout.Children.Add(menuBar);
        Grid.SetRow(contentSurface, 2);
        layout.Children.Add(contentSurface);
        visual.ContentSurface = contentSurface;
        visual.ChildCanvas = childCanvas;
        frame.Child = layout;
        return visual;
    }

    private Button CreateCaptionButton(WindowVisual visual, string glyph, string tooltip, uint command)
    {
        var button = new Button
        {
            Style = (Style)Resources["CaptionButtonStyle"],
            Content = new FontIcon { FontFamily = new FontFamily("Segoe MDL2 Assets"), Glyph = glyph, FontSize = 10 }
        };
        ToolTipService.SetToolTip(button, tooltip);
        button.Click += (_, _) => SendCaptionCommand(visual.Handle,
            command == Win32.SC_MAXIMIZE && visual.Snapshot.Maximized ? Win32.SC_RESTORE : command);
        return button;
    }

    private void SendCaptionCommand(ulong handle, uint command)
    {
        Focus(FocusState.Programmatic);
        _manager?.Activate(handle);
        if (_manager?.PostMessage(handle, Win32.WM_SYSCOMMAND, command, 0) == false)
            AppRuntime.Log.Warn($"desktop window command failed: hwnd=0x{handle:X}, command=0x{command:X}");
    }

    private void UpdateVisual(WindowVisual visual, WindowSnapshot snapshot, IReadOnlyDictionary<ulong, WindowSnapshot> byHandle,
        bool hasChildren)
    {
        visual.Snapshot = snapshot;
        var frame = visual.Frame;
        frame.Visibility = snapshot.Visible ? Visibility.Visible : Visibility.Collapsed;
        frame.IsHitTestVisible = snapshot.Enabled;
        frame.Width = Math.Max(1, snapshot.Outer.Width);
        frame.Height = Math.Max(1, snapshot.Outer.Height);
        Canvas.SetZIndex(frame, snapshot.ZOrder);
        frame.BorderBrush = new SolidColorBrush(snapshot.Active ? AccentColor : InactiveBorderColor);

        if (snapshot.IsChild)
        {
            if (visual.ChildEdit is { } edit)
            {
                var text = _manager?.GetTitle(snapshot.Handle) ?? snapshot.Title;
                if (edit.Text != text) edit.Text = text;
                edit.IsReadOnly = (snapshot.Style & 0x800) != 0;
                if (_manager?.FocusWindow == snapshot.Handle && FocusState != FocusState.Unfocused && edit.FocusState == FocusState.Unfocused)
                    edit.Focus(FocusState.Programmatic);
            }
            if (snapshot.StatusBar is { } status && visual.StatusBarCanvas is { } statusCanvas)
            {
                statusCanvas.Children.Clear();
                var background = status.Background == 0xFF000000 ? snapshot.BackgroundArgb
                    : 0xFF000000u | ((status.Background & 0xFF) << 16) | (status.Background & 0xFF00) | ((status.Background >> 16) & 0xFF);
                statusCanvas.Background = new SolidColorBrush(ColorFromArgb(background));
                statusCanvas.Width = snapshot.Client.Width;
                statusCanvas.Height = snapshot.Client.Height;
                statusCanvas.Clip = new RectangleGeometry { Rect = new Rect(0, 0, snapshot.Client.Width, snapshot.Client.Height) };
                var left = 1;
                foreach (var part in status.Parts)
                {
                    var right = part.Right == -1 ? snapshot.Client.Width - 1 : part.Right;
                    var pane = new Border
                    {
                        Width = Math.Max(0, right - left - 1),
                        Height = Math.Max(0, snapshot.Client.Height - 2),
                        BorderBrush = new SolidColorBrush(InactiveBorderColor),
                        BorderThickness = (part.Style & 0x100) != 0 ? new Thickness(0) : new Thickness(1, 0, 0, 0)
                    };
                    var text = new Grid { Margin = new Thickness(4, 0, 4, 0) };
                    var segments = (part.Style & 0x800) != 0 ? new[] { part.Text } : part.Text.Split('\t', 3);
                    for (var i = 0; i < segments.Length; i++)
                        text.Children.Add(new TextBlock
                        {
                            Text = segments[i],
                            FontSize = 12,
                            VerticalAlignment = VerticalAlignment.Center,
                            HorizontalAlignment = i == 0 ? HorizontalAlignment.Left : i == 1 ? HorizontalAlignment.Center : HorizontalAlignment.Right,
                            FlowDirection = (part.Style & 0x400) != 0 ? FlowDirection.RightToLeft : FlowDirection.LeftToRight,
                            Foreground = new SolidColorBrush(ColorFromArgb(snapshot.ForegroundArgb)),
                            TextTrimming = TextTrimming.CharacterEllipsis
                        });
                    pane.Child = text;
                    Canvas.SetLeft(pane, left);
                    Canvas.SetTop(pane, 1);
                    statusCanvas.Children.Add(pane);
                    left = right + 1;
                }
                if ((snapshot.Style & 0x100) != 0)
                {
                    var grip = new TextBlock
                    {
                        Text = "\u25E2",
                        FontSize = 12,
                        Foreground = new SolidColorBrush(InactiveBorderColor)
                    };
                    Canvas.SetLeft(grip, Math.Max(0, snapshot.Client.Width - 13));
                    Canvas.SetTop(grip, Math.Max(0, snapshot.Client.Height - 16));
                    statusCanvas.Children.Add(grip);
                }
            }
            if (visual.ChildText is not null)
            {
                visual.ChildText.Text = snapshot.Title;
                visual.ChildText.Visibility = hasChildren ? Visibility.Collapsed : Visibility.Visible;
                visual.ChildText.Foreground = new SolidColorBrush(ColorFromArgb(
                    snapshot.ClassName == ShellAboutApis.BannerClass ? 0xFF009BFF : snapshot.ForegroundArgb));
            }
            if (visual.ChildButton is not null)
            {
                visual.ChildButton.Content = snapshot.Title;
                visual.ChildButton.Background = new SolidColorBrush(ColorFromArgb(snapshot.BackgroundArgb));
                visual.ChildButton.Foreground = new SolidColorBrush(ColorFromArgb(snapshot.ForegroundArgb));
            }
            frame.Background = new SolidColorBrush(ColorFromArgb(
                snapshot.ClassName == ShellAboutApis.DividerClass ? 0xFF9F9F9F : snapshot.BackgroundArgb));
            frame.BorderThickness = new Thickness((snapshot.Style & 0x00800000) != 0 || (snapshot.ExStyle & 0x00000200) != 0 ? 1 : 0);
            visual.ChildCanvas!.Clip = new RectangleGeometry
            {
                Rect = new Rect(0, 0, Math.Max(0, snapshot.Client.Width), Math.Max(0, snapshot.Client.Height))
            };

            if (!byHandle.TryGetValue(snapshot.Parent, out var parent))
            {
                frame.Visibility = Visibility.Collapsed;
                return;
            }
            var parentVisual = _visuals.GetValueOrDefault(parent.Handle);
            if (parentVisual?.ChildCanvas is null)
            {
                frame.Visibility = Visibility.Collapsed;
                return;
            }
            if (!ReferenceEquals(frame.Parent, parentVisual.ChildCanvas))
            {
                (frame.Parent as Canvas)?.Children.Remove(frame);
                parentVisual.ChildCanvas.Children.Add(frame);
            }
            Canvas.SetLeft(frame, snapshot.Outer.X - parent.Client.X);
            Canvas.SetTop(frame, snapshot.Outer.Y - parent.Client.Y);
            return;
        }

        if (!ReferenceEquals(frame.Parent, Surface))
        {
            (frame.Parent as Canvas)?.Children.Remove(frame);
            Surface.Children.Add(frame);
        }
        Canvas.SetLeft(frame, snapshot.Outer.X);
        Canvas.SetTop(frame, snapshot.Outer.Y);
        frame.BorderThickness = new Thickness(snapshot.Client.X - snapshot.Outer.X);
        if (visual.TitleText is not null)
        {
            visual.TitleText.Text = snapshot.Title;
            visual.TitleText.Foreground = new SolidColorBrush(snapshot.Active ? TitleTextColor : MutedTextColor);
        }
        if (visual.ContentSurface is not null)
        {
            visual.ContentSurface.Background = new SolidColorBrush(ColorFromArgb(snapshot.BackgroundArgb));
            visual.ContentSurface.Clip = new RectangleGeometry { Rect = new Rect(0, 0, snapshot.Client.Width, snapshot.Client.Height) };
            visual.ContentSurface.CornerRadius = snapshot.Maximized || frame.BorderThickness.Left == 0
                ? new CornerRadius(0) : new CornerRadius(0, 0, 6, 6);
        }
        if (visual.TitleBar is not null)
        {
            visual.TitleBar.Visibility = snapshot.HasCaption ? Visibility.Visible : Visibility.Collapsed;
            visual.Layout.RowDefinitions[0].Height = new GridLength(snapshot.HasCaption ? WindowGeometry.CaptionHeight : 0);
        }
        if (visual.MenuBar is { } menuBar)
        {
            visual.Layout.RowDefinitions[1].Height = new GridLength(snapshot.MenuItems.Length == 0 ? 0 : WindowGeometry.MenuHeight);
            var signature = System.Text.Json.JsonSerializer.Serialize(snapshot.MenuItems);
            if (signature != visual.MenuSignature)
            {
                visual.MenuSignature = signature;
                menuBar.Items.Clear();
                foreach (var item in snapshot.MenuItems)
                {
                    var top = new MenuBarItem { Title = item.Text.Replace("&", "") };
                    foreach (var child in item.Children) top.Items.Add(CreateMenuItem(snapshot.Handle, child));
                    menuBar.Items.Add(top);
                }
            }
        }
        frame.CornerRadius = new CornerRadius(snapshot.Maximized || frame.BorderThickness.Left == 0 ? 0 : 7);
        var hasSystemMenu = (snapshot.Style & Win32.WS_SYSMENU) != 0;
        var isToolWindow = (snapshot.ExStyle & Win32.WS_EX_TOOLWINDOW) != 0;
        if (visual.CloseButton is not null)
        {
            visual.CloseButton.Visibility = hasSystemMenu ? Visibility.Visible : Visibility.Collapsed;
            visual.CloseButton.IsEnabled = snapshot.Enabled;
        }
        if (visual.MinimizeButton is not null)
        {
            visual.MinimizeButton.Visibility = hasSystemMenu && !isToolWindow && (snapshot.Style & Win32.WS_MINIMIZEBOX) != 0
                ? Visibility.Visible : Visibility.Collapsed;
            visual.MinimizeButton.IsEnabled = snapshot.Enabled;
        }
        if (visual.MaximizeButton is not null)
        {
            visual.MaximizeButton.Visibility = hasSystemMenu && !isToolWindow && (snapshot.Style & Win32.WS_MAXIMIZEBOX) != 0
                ? Visibility.Visible : Visibility.Collapsed;
            visual.MaximizeButton.IsEnabled = snapshot.Enabled;
            ((FontIcon)visual.MaximizeButton.Content).Glyph = snapshot.Maximized ? "\uE923" : "\uE922";
            ToolTipService.SetToolTip(visual.MaximizeButton, snapshot.Maximized ? "还原" : "最大化");
        }
    }

    private void RemoveVisual(WindowVisual visual)
    {
        (visual.Frame.Parent as Canvas)?.Children.Remove(visual.Frame);
    }

    private void OnMessageBoxRequested(MessageBoxRequest request)
    {
        if (!DispatcherQueue.TryEnqueue(() => QueueMessageBox(request))) request.TryCancel();
    }

    private void QueueMessageBox(MessageBoxRequest request)
    {
        if (_manager is null)
        {
            request.TryCancel();
            return;
        }
        if (request.Completion.IsCompleted || _messageBoxes.ContainsKey(request)) return;
        RenderMessageBox(request);
        SyncMessageBoxes();
    }

    private void SyncMessageBoxes()
    {
        foreach (var pair in _messageBoxes.ToArray())
        {
            if (pair.Key.Completion.IsCompleted)
            {
                Surface.Children.Remove(pair.Value);
                _messageBoxes.Remove(pair.Key);
            }
            else
                pair.Value.Visibility = _manager?.DisplayDesktop == pair.Key.Desktop ? Visibility.Visible : Visibility.Collapsed;
        }
        EmptyHint.Visibility = _visuals.Values.Any(visual => !visual.IsChild && (visual.Snapshot.Visible || visual.Snapshot.Minimized)) ||
            _messageBoxes.Values.Any(card => card.Visibility == Visibility.Visible) ? Visibility.Collapsed : Visibility.Visible;
        if (_activeMessageBox is { } active &&
            (!_messageBoxes.ContainsKey(active) || _manager?.DisplayDesktop != active.Desktop))
        {
            _activeMessageBox = null;
            Focus(FocusState.Programmatic);
        }
    }

    private MessageBoxRequest? GetMessageBox(object source)
    {
        for (var current = source as DependencyObject; current is not null; current = VisualTreeHelper.GetParent(current))
            if (current is Border { Tag: MessageBoxRequest request }) return request;
        return null;
    }

    private void ActivateMessageBox(MessageBoxRequest request)
    {
        if (!_messageBoxes.ContainsKey(request)) return;
        _manager?.ReleaseKeyboard();
        _activeMessageBox = request;
        var card = _messageBoxes[request];
        var z = 1000000 - _messageBoxes.Count;
        foreach (var other in _messageBoxes.Values.OrderBy(Canvas.GetZIndex).Where(other => other != card).Append(card))
            Canvas.SetZIndex(other, ++z);
    }

    private void RenderMessageBox(MessageBoxRequest request)
    {
        var layout = new Grid();
        layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var titleBar = new Grid { Background = new SolidColorBrush(ChromeColor), MinHeight = 30 };
        titleBar.Children.Add(new TextBlock
        {
            Text = request.Caption,
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(TitleTextColor),
            Margin = new Thickness(8, 4, 40, 4)
        });
        var close = new Button { Content = "×", HorizontalAlignment = HorizontalAlignment.Right, Style = (Style)Resources["CaptionButtonStyle"] };
        close.Click += (_, _) => CompleteMessageBox(request, request.EscapeResult);
        titleBar.Children.Add(close);
        layout.Children.Add(titleBar);
        var body = new Grid { Margin = new Thickness(22, 20, 22, 20) };
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        body.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        if (request.IconGlyph is { } icon)
        {
            body.Children.Add(new TextBlock
            {
                Text = icon,
                FontSize = 30,
                FontWeight = FontWeights.Bold,
                Foreground = new SolidColorBrush(ColorFromArgb(request.IconColorArgb)),
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 0, 18, 0)
            });
        }
        var message = new TextBlock
        {
            Text = request.Text,
            TextWrapping = TextWrapping.Wrap,
            MaxHeight = 320,
            FontSize = 14,
            Foreground = new SolidColorBrush(TitleTextColor),
            VerticalAlignment = VerticalAlignment.Center
        };
        Grid.SetColumn(message, 1);
        body.Children.Add(message);
        Grid.SetRow(body, 1);
        layout.Children.Add(body);

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8, Margin = new Thickness(22, 0, 22, 22) };
        if (request.Buttons.Count > 3 || request.Buttons.Sum(button => button.Text.Length) > 30)
            buttons.Orientation = Orientation.Vertical;
        Button? defaultButton = null;
        for (var index = 0; index < request.Buttons.Count; index++)
        {
            var buttonSpec = request.Buttons[index];
            var isDefault = index == request.DefaultButtonIndex;
            var button = new Button
            {
                Content = new TextBlock { Text = buttonSpec.Text, TextWrapping = TextWrapping.Wrap, MaxWidth = 340 },
                Tag = buttonSpec.Result,
                MinWidth = 84,
                MinHeight = 34,
                Padding = new Thickness(12, 0, 12, 0),
                Background = new SolidColorBrush(isDefault ? AccentColor : ChromeColor),
                Foreground = new SolidColorBrush(TitleTextColor),
                BorderBrush = new SolidColorBrush(isDefault ? AccentColor : InactiveBorderColor),
                BorderThickness = new Thickness(1)
            };
            button.Click += (_, _) => CompleteMessageBox(request, buttonSpec.Result);
            buttons.Children.Add(button);
            if (isDefault) defaultButton = button;
        }
        Grid.SetRow(buttons, 2);
        layout.Children.Add(buttons);

        var card = new Border
        {
            Width = 460,
            MaxWidth = Math.Max(260, ActualWidth - 40),
            Tag = request,
            Background = new SolidColorBrush(FrameColor),
            BorderBrush = new SolidColorBrush(InactiveBorderColor),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Child = layout,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        };
        _messageBoxes.Add(request, card);
        Surface.Children.Add(card);
        card.Measure(new Size(card.Width, double.PositiveInfinity));
        var offset = (_messageBoxes.Count - 1) % 8 * 24;
        Canvas.SetLeft(card, Math.Max(0, (ActualWidth - card.Width) / 2 + offset));
        Canvas.SetTop(card, Math.Max(0, (ActualHeight - card.DesiredSize.Height) / 2 + offset));
        Point? drag = null;
        titleBar.PointerPressed += (_, args) =>
        {
            if (IsButtonSource(args.OriginalSource) || !args.GetCurrentPoint(Surface).Properties.IsLeftButtonPressed) return;
            drag = args.GetCurrentPoint(Surface).Position;
            titleBar.CapturePointer(args.Pointer);
            args.Handled = true;
        };
        titleBar.PointerMoved += (_, args) =>
        {
            if (drag is not { } previous) return;
            var point = args.GetCurrentPoint(Surface).Position;
            Canvas.SetLeft(card, Math.Clamp(Canvas.GetLeft(card) + point.X - previous.X, 0, Math.Max(0, ActualWidth - card.ActualWidth)));
            Canvas.SetTop(card, Math.Clamp(Canvas.GetTop(card) + point.Y - previous.Y, 0, Math.Max(0, ActualHeight - 30)));
            drag = point;
            args.Handled = true;
        };
        titleBar.PointerReleased += (_, args) =>
        {
            drag = null;
            titleBar.ReleasePointerCapture(args.Pointer);
        };
        titleBar.PointerCaptureLost += (_, _) => drag = null;
        card.GotFocus += (_, _) => ActivateMessageBox(request);
        if (_manager?.DisplayDesktop == request.Desktop)
        {
            ResetPointerState();
            ActivateMessageBox(request);
            defaultButton?.Focus(FocusState.Programmatic);
        }
    }

    private void CompleteMessageBox(MessageBoxRequest request, uint result)
    {
        if (!request.TryComplete(result)) return;
        SyncMessageBoxes();
    }

    private void ClearMessageBoxes()
    {
        foreach (var pair in _messageBoxes)
        {
            pair.Key.TryCancel();
            Surface.Children.Remove(pair.Value);
        }
        _messageBoxes.Clear();
        _activeMessageBox = null;
    }

    // --- pointer input ---------------------------------------------------------

    private void OnPointerPressed(object sender, PointerRoutedEventArgs args)
    {
        if (GetMessageBox(args.OriginalSource) is { } request)
        {
            ActivateMessageBox(request);
            SetResizeCursor(ResizeEdge.None);
            if (!IsButtonSource(args.OriginalSource)) Focus(FocusState.Programmatic);
            return;
        }
        _activeMessageBox = null;
        var manager = _manager;
        if (manager is null) return;
        if (IsButtonSource(args.OriginalSource)) return;

        var point = args.GetCurrentPoint(Surface);
        var properties = point.Properties;
        var button = properties.IsLeftButtonPressed ? 0
            : properties.IsRightButtonPressed ? 1
            : properties.IsMiddleButtonPressed ? 2 : -1;
        if (button < 0) return;

        var x = (int)Math.Round(point.Position.X);
        var y = (int)Math.Round(point.Position.Y);
        Focus(FocusState.Programmatic);
        var hit = manager.HitTest(x, y);
        if (!hit.IsValid) return;
        if (!_visuals.TryGetValue(hit.TopLevelHandle, out var visual) || !visual.Snapshot.Enabled) return;
        manager.SetPointerPosition(x, y);

        _pressedButton = button;
        _resizeEdge = button == 0 ? GetResizeEdge(hit, x, y) : ResizeEdge.None;
        if (_resizeEdge != ResizeEdge.None)
            hit = new WindowHit(hit.TopLevelHandle, hit.TopLevelHandle, WindowHitRegion.Border,
                x, y, visual.Snapshot.Outer, visual.Snapshot.Client, false);
        manager.Activate(hit.Handle);
        manager.MouseDown(hit, button);
        if (button == 0 && !visual.Snapshot.Maximized && (_resizeEdge != ResizeEdge.None || hit.Region == WindowHitRegion.Caption))
        {
            _dragHandle = hit.TopLevelHandle;
            _dragRect = visual.Snapshot.Outer;
            _dragOffsetX = x;
            _dragOffsetY = y;
            manager.PostMessage(_dragHandle, Win32.WM_ENTERSIZEMOVE, 0, 0);
        }
        CapturePointer(args.Pointer);
        SetResizeCursor(_resizeEdge);
        args.Handled = true;
    }

    private void OnPointerMoved(object sender, PointerRoutedEventArgs args)
    {
        if (GetMessageBox(args.OriginalSource) is not null) return;
        var manager = _manager;
        if (manager is null) return;
        var point = args.GetCurrentPoint(Surface);
        var x = (int)Math.Round(point.Position.X);
        var y = (int)Math.Round(point.Position.Y);
        manager.SetPointerPosition(x, y);
        if (_dragHandle != 0)
        {
            if (!_visuals.TryGetValue(_dragHandle, out var visual) || !visual.Snapshot.Visible ||
                !visual.Snapshot.Enabled || visual.Snapshot.Maximized ||
                (_resizeEdge != ResizeEdge.None && (visual.Snapshot.Style & Win32.WS_THICKFRAME) == 0))
            {
                ResetPointerState();
                ReleasePointerCaptures();
                return;
            }
            var dx = x - _dragOffsetX;
            var dy = y - _dragOffsetY;
            if (_resizeEdge == ResizeEdge.None)
            {
                if (manager.GetWindowRect(_dragHandle, out var rect, out _) &&
                    (rect.X != _dragRect.X + dx || rect.Y != _dragRect.Y + dy))
                {
                    manager.MoveWindow(_dragHandle, _dragRect.X + dx, _dragRect.Y + dy, rect.Width, rect.Height);
                    manager.NotifyWindowMoved(_dragHandle, _dragRect.X + dx, _dragRect.Y + dy);
                }
            }
            else
            {
                var left = _dragRect.X;
                var top = _dragRect.Y;
                var right = _dragRect.Right;
                var bottom = _dragRect.Bottom;
                if ((_resizeEdge & ResizeEdge.Left) != 0) left = Math.Min(right - 160, left + dx);
                if ((_resizeEdge & ResizeEdge.Right) != 0) right = Math.Max(left + 160, right + dx);
                if ((_resizeEdge & ResizeEdge.Top) != 0) top = Math.Min(bottom - 60, top + dy);
                if ((_resizeEdge & ResizeEdge.Bottom) != 0) bottom = Math.Max(top + 60, bottom + dy);
                manager.ResizeWindow(_dragHandle, left, top, right - left, bottom - top);
            }
            Sync();
            args.Handled = true;
            return;
        }
        SetResizeCursor(IsButtonSource(args.OriginalSource) ? ResizeEdge.None : GetResizeEdge(manager.HitTest(x, y), x, y));
        manager.PointerMove(x, y);
    }

    private ResizeEdge GetResizeEdge(WindowHit hit, int x, int y)
    {
        if (!hit.IsValid || !_visuals.TryGetValue(hit.TopLevelHandle, out var visual)) return ResizeEdge.None;
        var snapshot = visual.Snapshot;
        if (!snapshot.Enabled || snapshot.Maximized || (snapshot.Style & Win32.WS_THICKFRAME) == 0) return ResizeEdge.None;
        var rect = snapshot.Outer;
        var edge = ResizeEdge.None;
        if (x < rect.X + 6) edge |= ResizeEdge.Left;
        else if (x >= rect.Right - 6) edge |= ResizeEdge.Right;
        if (y < rect.Y + 6) edge |= ResizeEdge.Top;
        else if (y >= rect.Bottom - 6) edge |= ResizeEdge.Bottom;
        return edge;
    }

    private void SetResizeCursor(ResizeEdge edge)
    {
        var shape = edge switch
        {
            ResizeEdge.Left or ResizeEdge.Right => InputSystemCursorShape.SizeWestEast,
            ResizeEdge.Top or ResizeEdge.Bottom => InputSystemCursorShape.SizeNorthSouth,
            ResizeEdge.TopLeft or ResizeEdge.BottomRight => InputSystemCursorShape.SizeNorthwestSoutheast,
            ResizeEdge.TopRight or ResizeEdge.BottomLeft => InputSystemCursorShape.SizeNortheastSouthwest,
            _ => InputSystemCursorShape.Arrow
        };
        if (_cursorShape == shape) return;
        if (!_cursors.TryGetValue(shape, out var cursor))
            _cursors.Add(shape, cursor = InputSystemCursor.Create(shape));
        ProtectedCursor = cursor;
        _cursorShape = shape;
    }

    private void OnPointerReleased(object sender, PointerRoutedEventArgs args)
    {
        if (GetMessageBox(args.OriginalSource) is not null) return;
        var manager = _manager;
        if (manager is null || _pressedButton < 0) return;
        var point = args.GetCurrentPoint(Surface);
        var x = (int)Math.Round(point.Position.X);
        var y = (int)Math.Round(point.Position.Y);
        manager.SetPointerPosition(x, y);
        manager.MouseUp(x, y, _pressedButton);
        _pressedButton = -1;
        EndDrag();
        ReleasePointerCapture(args.Pointer);
        args.Handled = true;
    }

    private void OnPointerWheelChanged(object sender, PointerRoutedEventArgs args)
    {
        if (GetMessageBox(args.OriginalSource) is not null) return;
        var manager = _manager;
        if (manager is null) return;
        var point = args.GetCurrentPoint(Surface);
        var x = (int)Math.Round(point.Position.X);
        var y = (int)Math.Round(point.Position.Y);
        manager.SetPointerPosition(x, y);
        var hit = manager.HitTest(x, y);
        if (hit.IsValid) manager.MouseWheel(hit, point.Properties.MouseWheelDelta);
        args.Handled = true;
    }

    private void OnPointerExited(object sender, PointerRoutedEventArgs args)
    {
        if (_dragHandle == 0 && _pressedButton < 0) _manager?.PointerLeave();
        if (_dragHandle == 0) SetResizeCursor(ResizeEdge.None);
    }

    private void OnPointerCanceled(object sender, PointerRoutedEventArgs args) => ResetPointerState();

    private void OnPointerCaptureLost(object sender, PointerRoutedEventArgs args) => ResetPointerState();

    private void ResetPointerState()
    {
        if (_pressedButton >= 0)
        {
            var (x, y) = _manager?.GetCursorPosition() ?? (0, 0);
            _manager?.MouseUp(x, y, _pressedButton);
        }
        EndDrag();
        _pressedButton = -1;
    }

    private void EndDrag()
    {
        if (_dragHandle != 0)
        {
            _manager?.PostMessage(_dragHandle, Win32.WM_EXITSIZEMOVE, 0, 0);
            if (_resizeEdge != ResizeEdge.None && _manager is { } manager && manager.GetWindowRect(_dragHandle, out var rect, out _))
                AppRuntime.Log.Info($"desktop window resized: hwnd=0x{_dragHandle:X}, rect={rect}");
        }
        _dragHandle = 0;
        _resizeEdge = ResizeEdge.None;
        SetResizeCursor(ResizeEdge.None);
    }

    private MenuFlyoutItemBase CreateMenuItem(ulong hwnd, GuestMenuItem item)
    {
        if ((item.State & 0x800) != 0) return new MenuFlyoutSeparator();
        if (item.Children.Length != 0)
        {
            var submenu = new MenuFlyoutSubItem { Text = item.Text.Replace("&", ""), IsEnabled = (item.State & 3) == 0 };
            foreach (var child in item.Children) submenu.Items.Add(CreateMenuItem(hwnd, child));
            return submenu;
        }
        var entry = new MenuFlyoutItem { Text = item.Text.Replace("&", ""), IsEnabled = (item.State & 3) == 0 };
        entry.Click += (_, _) => _manager?.PostMessage(hwnd, Win32.WM_COMMAND, item.Id, 0);
        return entry;
    }

    private static bool IsButtonSource(object source)
    {
        var current = source as DependencyObject;
        while (current is not null)
        {
            if (current is Button or MenuBar or TextBox) return true;
            current = VisualTreeHelper.GetParent(current);
        }
        return false;
    }

    // --- keyboard input --------------------------------------------------------

    public bool SendKey(ushort key, uint scan = 0, char character = '\0')
    {
        if (_manager is null || key is 0 or > 255) return false;
        if (scan == 0) scan = MapVirtualKey(key, 4);
        var extended = (scan & 0xFF00) is 0xE000 or 0xE100;
        if (CompositorInput.KeyDown(_manager, key, scan, extended, false) is null) return false;
        try
        {
            if (character == '\0')
            {
                var mapped = MapVirtualKey(key, 2);
                if ((mapped & 0x80000000) == 0) character = (char)mapped;
                if (character is >= 'A' and <= 'Z') character = char.ToLowerInvariant(character);
            }
            if (character != '\0' && key is not (Win32.VK_RETURN or Win32.VK_BACK or Win32.VK_TAB))
                _manager.Character(character, scan, extended);
        }
        finally { CompositorInput.KeyUp(_manager, key, scan, extended); }
        return true;
    }

    public void SendText(string text)
    {
        if (_manager is not { } manager) return;
        foreach (var character in text)
        {
            var mapped = VkKeyScan(character);
            if (mapped == -1)
            {
                manager.Character(character);
                continue;
            }
            var modifiers = new List<int>();
            try
            {
                foreach (var (mask, key) in new[] { (1, Win32.VK_SHIFT), (2, Win32.VK_CONTROL), (4, Win32.VK_MENU) })
                {
                    if (((mapped >> 8) & mask) == 0 || manager.IsKeyDown(key)) continue;
                    if (manager.KeyDown(key, MapVirtualKey((uint)key, 4), false, false)) modifiers.Add(key);
                }
                SendKey((ushort)(mapped & 0xFF), character: character);
            }
            finally
            {
                for (var i = modifiers.Count - 1; i >= 0; i--)
                    manager.KeyUp(modifiers[i], MapVirtualKey((uint)modifiers[i], 4), false);
            }
        }
    }

    [DllImport("user32.dll", EntryPoint = "VkKeyScanW", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern short VkKeyScan(char character);

    [DllImport("user32.dll", EntryPoint = "MapVirtualKeyW", ExactSpelling = true)]
    private static extern uint MapVirtualKey(uint code, uint mapType);

    private void OnKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (IsEditSource(args.OriginalSource)) return;
        if (_activeMessageBox is { } messageBox)
        {
            if (args.Key == VirtualKey.Escape) CompleteMessageBox(messageBox, messageBox.EscapeResult);
            else if (args.Key == VirtualKey.Enter)
            {
                var result = messageBox.Buttons[messageBox.DefaultButtonIndex].Result;
                for (var current = args.OriginalSource as DependencyObject; current is not null; current = VisualTreeHelper.GetParent(current))
                    if (current is Button { Tag: uint value }) { result = value; break; }
                CompleteMessageBox(messageBox, result);
            }
            else return;
            args.Handled = true;
            return;
        }
        if (CompositorInput.KeyDown(_manager, (int)args.Key, args.KeyStatus.ScanCode,
            args.KeyStatus.IsExtendedKey, args.KeyStatus.WasKeyDown) is bool handled)
            args.Handled = handled;
    }

    private void OnKeyUp(object sender, KeyRoutedEventArgs args)
    {
        if (XamlRoot is not null && IsEditSource(FocusManager.GetFocusedElement(XamlRoot))) return;
        if (_activeMessageBox is not null) { args.Handled = true; return; }
        if (CompositorInput.KeyUp(_manager, (int)args.Key, args.KeyStatus.ScanCode, args.KeyStatus.IsExtendedKey))
            args.Handled = true;
    }

    private void OnCharacterReceived(UIElement sender, CharacterReceivedRoutedEventArgs args)
    {
        if (XamlRoot is not null && IsEditSource(FocusManager.GetFocusedElement(XamlRoot))) return;
        if (_activeMessageBox is not null) { args.Handled = true; return; }
        var key = args.KeyStatus;
        if (_manager?.Character(args.Character, key.ScanCode, key.IsExtendedKey, key.RepeatCount) == true)
            args.Handled = true;
    }

    // --- helpers ---------------------------------------------------------------

    private static bool IsEditSource(object? source)
    {
        for (var current = source as DependencyObject; current is not null; current = VisualTreeHelper.GetParent(current))
            if (current is TextBox) return true;
        return false;
    }

    private static Color ColorFromArgb(uint argb) => Color.FromArgb(
        (byte)(argb >> 24), (byte)(argb >> 16), (byte)(argb >> 8), (byte)argb);
}

