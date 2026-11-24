using System;
using System.Collections.Generic;
using System.Linq;
using ImaginedNT.AppShared.Gui;
using Windows.Foundation;
using Windows.UI;
using Windows.UI.Text;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Core;
using Windows.UI.Xaml.Input;
using Windows.UI.Xaml.Media;
using Windows.System;

namespace ImaginedNT.App.Controls;

/// <summary>
/// The simplest DWM compositor: every guest top-level window becomes a XAML surface with an
/// App-drawn caption, z-order, focus ring and child controls, and the control forwards pointer and
/// keyboard input back to the guest's window message queues.  No guest drawing API is involved;
/// the guest supplies geometry, title and WM_ messages, while XAML owns presentation.
/// </summary>
public sealed partial class DwmCompositor : UserControl
{
    private sealed class WindowVisual
    {
        public ulong Handle;
        public bool IsChild;
        public Border Frame = null!;
        public Grid Layout = null!;
        public Grid? TitleBar;
        public TextBlock? TitleText;
        public Button? CloseButton;
        public Border? ContentSurface;
        public Canvas? ChildCanvas;
        public TextBlock? ChildText;
        public Button? ChildButton;
    }

    private static readonly Color AccentColor = Color.FromArgb(0xFF, 0x38, 0x8B, 0xFD);
    private static readonly Color InactiveBorderColor = Color.FromArgb(0xFF, 0x30, 0x36, 0x3D);
    private static readonly Color ChromeColor = Color.FromArgb(0xFF, 0x22, 0x27, 0x2E);
    private static readonly Color FrameColor = Color.FromArgb(0xFF, 0x16, 0x1B, 0x22);
    private static readonly Color TitleTextColor = Color.FromArgb(0xFF, 0xD8, 0xDF, 0xE8);
    private static readonly Color MutedTextColor = Color.FromArgb(0xFF, 0x9A, 0xA4, 0xB2);

    private readonly Dictionary<ulong, WindowVisual> _visuals = new();
    private readonly Queue<MessageBoxRequest> _messageBoxQueue = new();
    private WindowManager? _manager;
    private MessageBoxRequest? _activeMessageBox;
    private int _lastVersion = -1;
    private ulong _dragHandle;
    private int _dragOffsetX;
    private int _dragOffsetY;
    private int _pressedButton = -1;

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
    }

    public int WindowCount => _visuals.Values.Count(v => !v.IsChild);

    public void Attach(WindowManager? manager)
    {
        if (!ReferenceEquals(_manager, manager))
        {
            if (_manager is not null) _manager.MessageBoxRequested -= OnMessageBoxRequested;
            ClearMessageBoxes();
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
        if (version != _lastVersion)
        {
            _lastVersion = version;
            UpdateVisuals(manager.Snapshot().Where(snapshot => snapshot.Desktop == manager.DisplayDesktop).ToArray());
        }
        SyncMessageBoxes();
    }

    private void OnLoaded(object sender, RoutedEventArgs args)
    {
        if (_manager is not null)
            _manager.SetScreenSize(Math.Max(1, (int)ActualWidth), Math.Max(1, (int)ActualHeight));
        Sync();
    }

    private void OnSizeChanged(object sender, SizeChangedEventArgs args)
    {
        _manager?.SetScreenSize(Math.Max(1, (int)args.NewSize.Width), Math.Max(1, (int)args.NewSize.Height));
        Sync();
    }

    private void ClearVisuals()
    {
        Surface.Children.Clear();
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

        EmptyHint.Visibility = _visuals.Values.Any(v => !v.IsChild) ? Visibility.Collapsed : Visibility.Visible;
    }

    private WindowVisual CreateVisual(WindowSnapshot snapshot)
    {
        var visual = new WindowVisual { Handle = snapshot.Handle, IsChild = snapshot.IsChild };
        var frame = new Border
        {
            Background = new SolidColorBrush(FrameColor),
            BorderBrush = new SolidColorBrush(InactiveBorderColor),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(snapshot.IsChild ? 3 : 7),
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
                    BorderBrush = new SolidColorBrush(Color.FromArgb(0xFF, 0x44, 0x4C, 0x56))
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
        var hasCaption = snapshot.HasCaption;
        if (hasCaption)
        {
            layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(30) });
            layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            var titleBar = new Grid
            {
                Background = new SolidColorBrush(ChromeColor),
                Height = 30
            };
            Grid.SetRow(titleBar, 0);
            var title = new TextBlock
            {
                Text = string.IsNullOrEmpty(snapshot.Title) ? snapshot.ClassName : snapshot.Title,
                Margin = new Thickness(10, 0, 42, 0),
                VerticalAlignment = VerticalAlignment.Center,
                TextTrimming = TextTrimming.CharacterEllipsis,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = new SolidColorBrush(TitleTextColor)
            };
            var close = new Button
            {
                Content = "\u2715",
                Width = 36,
                Height = 24,
                MinWidth = 0,
                MinHeight = 0,
                Padding = new Thickness(0),
                Margin = new Thickness(0, 0, 6, 0),
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center,
                FontSize = 11,
                Background = new SolidColorBrush(Colors.Transparent),
                BorderThickness = new Thickness(0),
                Foreground = new SolidColorBrush(MutedTextColor)
            };
            close.Click += (_, _) =>
            {
                _manager?.Activate(snapshot.Handle);
                _manager?.RequestClose(snapshot.Handle);
            };
            titleBar.Children.Add(title);
            titleBar.Children.Add(close);
            layout.Children.Add(titleBar);
            visual.TitleBar = titleBar;
            visual.TitleText = title;
            visual.CloseButton = close;
        }
        else
        {
            layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        }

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
        Grid.SetRow(contentSurface, hasCaption ? 1 : 0);
        layout.Children.Add(contentSurface);
        visual.ContentSurface = contentSurface;
        visual.ChildCanvas = childCanvas;
        frame.Child = layout;
        return visual;
    }

    private void UpdateVisual(WindowVisual visual, WindowSnapshot snapshot, IReadOnlyDictionary<ulong, WindowSnapshot> byHandle,
        bool hasChildren)
    {
        var frame = visual.Frame;
        frame.Visibility = snapshot.Visible ? Visibility.Visible : Visibility.Collapsed;
        frame.Width = Math.Max(1, snapshot.Outer.Width);
        frame.Height = Math.Max(1, snapshot.Outer.Height);
        Canvas.SetZIndex(frame, snapshot.ZOrder);
        frame.BorderBrush = new SolidColorBrush(snapshot.Active ? AccentColor : InactiveBorderColor);

        if (snapshot.IsChild)
        {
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
        if (visual.TitleText is not null)
        {
            visual.TitleText.Text = string.IsNullOrEmpty(snapshot.Title) ? snapshot.ClassName : snapshot.Title;
        }
        if (visual.ContentSurface is not null)
            visual.ContentSurface.Background = new SolidColorBrush(ColorFromArgb(snapshot.BackgroundArgb));
        if (visual.TitleBar is not null)
            visual.TitleBar.Visibility = snapshot.HasCaption ? Visibility.Visible : Visibility.Collapsed;
    }

    private void RemoveVisual(WindowVisual visual)
    {
        (visual.Frame.Parent as Canvas)?.Children.Remove(visual.Frame);
    }

    private void OnMessageBoxRequested(MessageBoxRequest request)
    {
        if (Dispatcher.HasThreadAccess) QueueMessageBox(request);
        else _ = Dispatcher.RunAsync(CoreDispatcherPriority.Normal, () => QueueMessageBox(request));
    }

    private void QueueMessageBox(MessageBoxRequest request)
    {
        if (_manager is null)
        {
            request.TryCancel();
            return;
        }
        _messageBoxQueue.Enqueue(request);
        SyncMessageBoxes();
    }

    private void SyncMessageBoxes()
    {
        if (_activeMessageBox?.Completion.IsCompleted == true)
        {
            _activeMessageBox = null;
            MessageBoxOverlay.Children.Clear();
            MessageBoxOverlay.Visibility = Visibility.Collapsed;
        }
        if (_activeMessageBox is not null)
        {
            if (_manager?.DisplayDesktop == _activeMessageBox.Desktop && MessageBoxOverlay.Visibility != Visibility.Visible)
                RenderMessageBox(_activeMessageBox);
            else if (_manager?.DisplayDesktop != _activeMessageBox.Desktop)
                MessageBoxOverlay.Visibility = Visibility.Collapsed;
            return;
        }

        var pending = _messageBoxQueue.Count;
        while (pending-- > 0)
        {
            var request = _messageBoxQueue.Dequeue();
            if (request.Completion.IsCompleted) continue;
            if (_manager?.DisplayDesktop != request.Desktop)
            {
                _messageBoxQueue.Enqueue(request);
                continue;
            }
            _activeMessageBox = request;
            ResetPointerState();
            RenderMessageBox(request);
            return;
        }
    }

    private void RenderMessageBox(MessageBoxRequest request)
    {
        var layout = new Grid();
        layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        layout.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        layout.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        layout.Children.Add(new TextBlock
        {
            Text = request.Caption,
            FontSize = 16,
            FontWeight = FontWeights.SemiBold,
            Foreground = new SolidColorBrush(TitleTextColor),
            Margin = new Thickness(0, 0, 0, 18)
        });
        var body = new Grid { Margin = new Thickness(0, 0, 0, 20) };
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

        var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Spacing = 8 };
        Button? defaultButton = null;
        for (var index = 0; index < request.Buttons.Count; index++)
        {
            var buttonSpec = request.Buttons[index];
            var isDefault = index == request.DefaultButtonIndex;
            var button = new Button
            {
                Content = buttonSpec.Text,
                MinWidth = 84,
                Height = 34,
                Padding = new Thickness(12, 0, 12, 0),
                Background = new SolidColorBrush(isDefault ? AccentColor : ChromeColor),
                Foreground = new SolidColorBrush(isDefault ? FrameColor : TitleTextColor),
                BorderBrush = new SolidColorBrush(isDefault ? AccentColor : InactiveBorderColor),
                BorderThickness = new Thickness(1)
            };
            button.Click += (_, _) => CompleteMessageBox(buttonSpec.Result);
            buttons.Children.Add(button);
            if (isDefault) defaultButton = button;
        }
        Grid.SetRow(buttons, 2);
        layout.Children.Add(buttons);

        var card = new Border
        {
            Width = 460,
            MaxWidth = Math.Max(260, ActualWidth - 40),
            Padding = new Thickness(22),
            Background = new SolidColorBrush(FrameColor),
            BorderBrush = new SolidColorBrush(InactiveBorderColor),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Child = layout,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center
        };
        MessageBoxOverlay.Children.Clear();
        MessageBoxOverlay.Children.Add(card);
        MessageBoxOverlay.Visibility = Visibility.Visible;
        Focus(FocusState.Programmatic);
        defaultButton?.Focus(FocusState.Programmatic);
    }

    private void CompleteMessageBox(uint result)
    {
        if (_activeMessageBox is not { } request || !request.TryComplete(result)) return;
        _activeMessageBox = null;
        MessageBoxOverlay.Children.Clear();
        MessageBoxOverlay.Visibility = Visibility.Collapsed;
        Focus(FocusState.Programmatic);
        SyncMessageBoxes();
    }

    private void ClearMessageBoxes()
    {
        _activeMessageBox?.TryCancel();
        _activeMessageBox = null;
        while (_messageBoxQueue.TryDequeue(out var request)) request.TryCancel();
        MessageBoxOverlay.Children.Clear();
        MessageBoxOverlay.Visibility = Visibility.Collapsed;
    }

    // --- pointer input ---------------------------------------------------------

    private void OnPointerPressed(object sender, PointerRoutedEventArgs args)
    {
        if (_activeMessageBox is not null) return;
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
        manager.SetPointerPosition(x, y);
        manager.Activate(hit.Handle);

        _pressedButton = button;
        manager.MouseDown(hit, button);
        if (button == 0 && hit.Region == WindowHitRegion.Caption)
        {
            _dragHandle = hit.TopLevelHandle;
            _dragOffsetX = x - hit.WindowRect.X;
            _dragOffsetY = y - hit.WindowRect.Y;
        }
        CapturePointer(args.Pointer);
        args.Handled = true;
    }

    private void OnPointerMoved(object sender, PointerRoutedEventArgs args)
    {
        if (_activeMessageBox is not null) return;
        var manager = _manager;
        if (manager is null) return;
        var point = args.GetCurrentPoint(Surface);
        var x = (int)Math.Round(point.Position.X);
        var y = (int)Math.Round(point.Position.Y);
        manager.SetPointerPosition(x, y);
        if (_dragHandle != 0)
        {
            if (manager.GetWindowRect(_dragHandle, out var rect, out _))
            {
                var newX = x - _dragOffsetX;
                var newY = y - _dragOffsetY;
                manager.MoveWindow(_dragHandle, newX, newY, rect.Width, rect.Height);
                manager.NotifyWindowMoved(_dragHandle, newX, newY);
                Sync();
            }
            args.Handled = true;
            return;
        }
        manager.PointerMove(x, y);
    }

    private void OnPointerReleased(object sender, PointerRoutedEventArgs args)
    {
        if (_activeMessageBox is not null) return;
        var manager = _manager;
        if (manager is null || _pressedButton < 0) return;
        var point = args.GetCurrentPoint(Surface);
        var x = (int)Math.Round(point.Position.X);
        var y = (int)Math.Round(point.Position.Y);
        manager.SetPointerPosition(x, y);
        manager.MouseUp(x, y, _pressedButton);
        _pressedButton = -1;
        _dragHandle = 0;
        ReleasePointerCapture(args.Pointer);
        args.Handled = true;
    }

    private void OnPointerWheelChanged(object sender, PointerRoutedEventArgs args)
    {
        if (_activeMessageBox is not null) { args.Handled = true; return; }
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
        _dragHandle = 0;
        _pressedButton = -1;
    }

    private static bool IsButtonSource(object source)
    {
        var current = source as DependencyObject;
        while (current is not null)
        {
            if (current is Button) return true;
            current = VisualTreeHelper.GetParent(current);
        }
        return false;
    }

    // --- keyboard input --------------------------------------------------------

    private void OnKeyDown(object sender, KeyRoutedEventArgs args)
    {
        if (_activeMessageBox is { } messageBox)
        {
            if (args.Key == VirtualKey.Escape) CompleteMessageBox(messageBox.EscapeResult);
            else if (args.Key == VirtualKey.Enter) CompleteMessageBox(messageBox.Buttons[messageBox.DefaultButtonIndex].Result);
            args.Handled = true;
            return;
        }
        if (CompositorInput.KeyDown(_manager, (int)args.Key, args.KeyStatus.ScanCode,
            args.KeyStatus.IsExtendedKey, args.KeyStatus.WasKeyDown) is bool handled)
            args.Handled = handled;
    }

    private void OnKeyUp(object sender, KeyRoutedEventArgs args)
    {
        if (_activeMessageBox is not null) { args.Handled = true; return; }
        if (CompositorInput.KeyUp(_manager, (int)args.Key, args.KeyStatus.ScanCode, args.KeyStatus.IsExtendedKey))
            args.Handled = true;
    }

    private void OnCharacterReceived(UIElement sender, CharacterReceivedRoutedEventArgs args)
    {
        if (_activeMessageBox is not null) { args.Handled = true; return; }
        if (_manager?.Character(args.Character) == true) args.Handled = true;
    }

    // --- helpers ---------------------------------------------------------------

    private static Color ColorFromArgb(uint argb) => Color.FromArgb(
        (byte)(argb >> 24), (byte)(argb >> 16), (byte)(argb >> 8), (byte)argb);
}
