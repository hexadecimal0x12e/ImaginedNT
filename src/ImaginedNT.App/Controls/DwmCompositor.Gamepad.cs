using System;
using System.Diagnostics;
using System.Linq;
using ImaginedNT.FullTrustApp.Hosting;
using Windows.Foundation;
using Windows.Gaming.Input;
using Windows.System;
using Windows.UI.Core;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Automation.Peers;
using Windows.UI.Xaml.Automation.Provider;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Media;

namespace ImaginedNT.App.Controls;

public sealed partial class DwmCompositor
{
    private readonly DispatcherTimer _gamepadTimer = new() { Interval = TimeSpan.FromMilliseconds(16) };
    private Gamepad? _gamepad;
    private GamepadButtons _gamepadButtons;
    private readonly bool[] _gamepadMouseButtons = new bool[3];
    private bool _gamepadEnabled;
    private bool _gamepadActive = true;
    private long _gamepadTime;
    private double _gamepadX, _gamepadY, _wheelX, _wheelY;
    private Button? _gamepadButton;

    public event EventHandler? GamepadControlExited;

    private void StartGamepad()
    {
        _gamepadTimer.Tick += PollGamepad;
        _hostWindow!.CoreWindow.Dispatcher.AcceleratorKeyActivated += OnGamepadAccelerator;
        _gamepadActive = _hostWindow.CoreWindow.Visible;
        _gamepadTimer.Start();
    }

    private void StopGamepad()
    {
        _gamepadTimer.Stop();
        _gamepadTimer.Tick -= PollGamepad;
        Window.Current.CoreWindow.Dispatcher.AcceleratorKeyActivated -= OnGamepadAccelerator;
        _gamepad = null;
        _gamepadButtons = GamepadButtons.None;
    }

    private void OnGamepadAccelerator(CoreDispatcher sender, AcceleratorKeyEventArgs args)
    {
        if (args.VirtualKey == VirtualKey.GamepadMenu ||
            (_gamepadEnabled && (int)args.VirtualKey >= (int)VirtualKey.GamepadA && (int)args.VirtualKey <= (int)VirtualKey.GamepadRightThumbstickLeft))
            args.Handled = true;
    }

    private void SetGamepadEnabled(bool enabled)
    {
        if (_gamepadEnabled == enabled) return;
        ResetPointerState();
        _gamepadEnabled = enabled;
        _wheelX = _wheelY = 0;
        GamepadCursor.Visibility = enabled ? Visibility.Visible : Visibility.Collapsed;
        if (enabled)
        {
            _gamepadX = ActualWidth / 2;
            _gamepadY = ActualHeight / 2;
            PositionGamepadCursor();
            Focus(FocusState.Programmatic);
        }
        AppRuntime.Log.Info($"desktop gamepad control: enabled={enabled}");
    }

    private void PollGamepad(object? sender, object args)
    {
        try
        {
            var now = Stopwatch.GetTimestamp();
            var dt = _gamepadTime == 0 ? 0 : Math.Min(0.05, (now - _gamepadTime) / (double)Stopwatch.Frequency);
            _gamepadTime = now;
            if (!_gamepadActive) return;
            var pads = Gamepad.Gamepads;
            if (_gamepad is null || !pads.Contains(_gamepad))
            {
                SetGamepadEnabled(false);
                _gamepad = pads.FirstOrDefault();
                _gamepadButtons = _gamepad?.GetCurrentReading().Buttons ?? GamepadButtons.None;
                return;
            }
            var reading = _gamepad.GetCurrentReading();
            var previous = _gamepadButtons;
            _gamepadButtons = reading.Buttons;
            if ((reading.Buttons & GamepadButtons.Menu) != 0 && (previous & GamepadButtons.Menu) == 0)
            {
                var wasEnabled = _gamepadEnabled;
                SetGamepadEnabled(!_gamepadEnabled && _manager is not null && IsEnabled && Visibility == Visibility.Visible);
                if (wasEnabled) GamepadControlExited?.Invoke(this, EventArgs.Empty);
            }
            if (!_gamepadEnabled) return;
            if (_manager is null || !IsEnabled || Visibility != Visibility.Visible)
            {
                SetGamepadEnabled(false);
                return;
            }
            _gamepadX += Stick(reading.LeftThumbstickX) * 800 * dt;
            _gamepadY -= Stick(reading.LeftThumbstickY) * 800 * dt;
            PositionGamepadCursor();
            if (_activeMessageBox is null) MovePointer((int)_gamepadX, (int)_gamepadY);
            UpdateGamepadButton(reading.Buttons, previous, GamepadButtons.A, 0);
            UpdateGamepadButton(reading.Buttons, previous, GamepadButtons.X, 1);
            UpdateGamepadButton(reading.Buttons, previous, GamepadButtons.RightThumbstick, 2);
            if (_activeMessageBox is not null) return;
            _wheelX += Stick(reading.RightThumbstickX) * 960 * dt;
            _wheelY += Stick(reading.RightThumbstickY) * 960 * dt;
            var hit = _manager.HitTest((int)_gamepadX, (int)_gamepadY);
            var dx = (int)(_wheelX / 120) * 120;
            var dy = (int)(_wheelY / 120) * 120;
            _wheelX -= dx;
            _wheelY -= dy;
            if (Stick(reading.RightThumbstickX) == 0) _wheelX = 0;
            if (Stick(reading.RightThumbstickY) == 0) _wheelY = 0;
            if (dx != 0) _manager.MouseWheel(hit, dx, horizontal: true);
            if (dy != 0) _manager.MouseWheel(hit, dy);
        }
        catch (Exception ex)
        {
            SetGamepadEnabled(false);
            _gamepadTimer.Stop();
            AppRuntime.ReportError("读取桌面手柄输入", ex);
        }
    }

    private static double Stick(double value) => Math.Abs(value) <= 0.18 ? 0 :
        Math.Sign(value) * Math.Pow((Math.Abs(value) - 0.18) / 0.82, 2);

    private void PositionGamepadCursor()
    {
        _gamepadX = Math.Clamp(_gamepadX, 0, Math.Max(0, ActualWidth - 1));
        _gamepadY = Math.Clamp(_gamepadY, 0, Math.Max(0, ActualHeight - 1));
        Canvas.SetLeft(GamepadCursor, _gamepadX);
        Canvas.SetTop(GamepadCursor, _gamepadY);
    }

    private Button? GamepadButtonAtCursor()
    {
        var point = TransformToVisual(null).TransformPoint(new Point(_gamepadX, _gamepadY));
        return VisualTreeHelper.FindElementsInHostCoordinates(point, this).OfType<Button>()
            .FirstOrDefault(b => b.IsEnabled && b.Visibility == Visibility.Visible);
    }

    private void UpdateGamepadButton(GamepadButtons current, GamepadButtons previous, GamepadButtons key, int button)
    {
        if ((current & key) == (previous & key)) return;
        var x = (int)_gamepadX;
        var y = (int)_gamepadY;
        if ((current & key) != 0)
        {
            if (button == 0 && GamepadButtonAtCursor() is { } target)
            {
                _gamepadButton = target;
                return;
            }
            if (_activeMessageBox is not null) return;
            PressPointer(x, y, button);
            _pressedButton = -1;
            _gamepadMouseButtons[button] = true;
        }
        else
        {
            if (button == 0 && _gamepadButton is { } target)
            {
                _gamepadButton = null;
                if (ReferenceEquals(target, GamepadButtonAtCursor()))
                    (new ButtonAutomationPeer(target).GetPattern(PatternInterface.Invoke) as IInvokeProvider)?.Invoke();
            }
            if (_gamepadMouseButtons[button])
            {
                _manager?.MouseUp(x, y, button);
                _gamepadMouseButtons[button] = false;
                if (button == 0) EndDrag();
                _pressedButton = -1;
            }
        }
    }

    private void ReleaseGamepadButtons()
    {
        _gamepadButton = null;
        for (var i = 0; i < _gamepadMouseButtons.Length; i++)
        {
            if (_gamepadMouseButtons[i]) _manager?.MouseUp((int)_gamepadX, (int)_gamepadY, i);
            _gamepadMouseButtons[i] = false;
        }
    }
}
