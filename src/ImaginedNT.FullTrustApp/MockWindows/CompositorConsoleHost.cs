using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.FullTrustApp.Hosting;

namespace ImaginedNT.FullTrustApp.MockWindows;

/// <summary>
/// Hosts the native <c>ConsoleHost</c> window inside the virtual desktop compositor area.
/// The console window is a real Win32 GDI window (the same implementation as conhost.exe),
/// parented into the app window; text arrives through WM_COPYDATA and submitted lines are
/// delivered back through <see cref="VirtualConsole.SendLine"/>.
/// </summary>
internal sealed class CompositorConsoleHost : IDisposable
{
    private const int WmCopyData = 0x004A;
    private const int ConhostAttach = 0x8000 + 1;
    private const int ConhostClear = 0x8000 + 2;
    private const int ConhostMask = 0x8000 + 4;
    private const int ConhostLocalEcho = 0x8000 + 5;
    private const int ConhostRawInput = 0x8000 + 6;
    private const uint ConhostOutput = 0x43480001;
    private const uint ConhostInput = 0x43480002;
    private const uint ConhostScreen = 0x43480003;
    private const uint ConhostKey = 0x43480004;

    private const int GwlStyle = -16;
    private const int GwlHwndParent = -8;
    private const int WsPopup = unchecked((int)0x80000000);
    private const int WsChild = 0x40000000;
    private const int WsCaption = 0x00C00000;
    private const int WsThickFrame = 0x00040000;
    private const int WsSysMenu = 0x00080000;
    private const int WsMinimizeBox = 0x00020000;
    private const int WsMaximizeBox = 0x00010000;
    private const int WsVisible = 0x10000000;
    private const int WsClipSiblings = 0x04000000;
    private const int SwHide = 0;
    private const int SwShow = 5;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;
    private const int HwndMessage = -3;

    private static readonly object InstancesGate = new();
    private static readonly Dictionary<IntPtr, CompositorConsoleHost> Instances = new();
    private static WndProcDelegate? s_wndProc;

    private readonly string _exePath = Path.Combine(AppContext.BaseDirectory, "conhost.exe");
    private readonly string _className = "ImaginedNT.ConsoleReceiver." + Guid.NewGuid().ToString("N");
    private readonly IntPtr _receiver;
    private Process? _process;
    private IntPtr _console;
    private VirtualConsole? _target;
    private bool _mask;
    private bool _localEcho = true;
    private bool _rawInput;
    private bool _rawInputWarningLogged;
    private long _startedAt;
    private bool _disposed;

    public bool IsBound => _console != IntPtr.Zero;

    public CompositorConsoleHost()
    {
        var wndProc = s_wndProc ??= StaticWndProc;
        var instance = GetModuleHandleW(null);
        var windowClass = new WndClassEx
        {
            Size = (uint)Marshal.SizeOf<WndClassEx>(),
            WndProc = wndProc,
            Instance = instance,
            ClassName = _className
        };
        if (RegisterClassExW(ref windowClass) == 0 && Marshal.GetLastWin32Error() != 1410)
            throw new InvalidOperationException($"RegisterClassExW failed: {Marshal.GetLastWin32Error()}");
        _receiver = CreateWindowExW(0, _className, "", 0, 0, 0, 0, 0, new IntPtr(HwndMessage), 0, instance, 0);
        if (_receiver == IntPtr.Zero)
            throw new InvalidOperationException($"CreateWindowExW failed: {Marshal.GetLastWin32Error()}");
        lock (InstancesGate) Instances[_receiver] = this;
    }

    /// <summary>Starts conhost.exe in attach-only mode if it is not already running.</summary>
    public void EnsureStarted()
    {
        if (_disposed) return;
        if (_process is { HasExited: false }) return;
        try
        {
            _process = Process.Start(new ProcessStartInfo(_exePath, "--attach-only")
            {
                UseShellExecute = false,
                CreateNoWindow = false
            });
            _startedAt = Environment.TickCount64;
            _console = IntPtr.Zero;
            _target = null;
            _mask = false;
        }
        catch (Exception ex)
        {
            AppRuntime.ReportError("启动原生控制台", ex);
        }
    }

    /// <summary>Finds conhost's window and parents it into the supplied app window.</summary>
    public bool TryBind(IntPtr owner)
    {
        if (_disposed) return false;
        if (_console != IntPtr.Zero) return true;
        if (_process is null || _process.HasExited || owner == IntPtr.Zero) return false;
        if (Environment.TickCount64 - _startedAt > 10_000) return false;
        var found = FindConsoleWindow(_process.Id);
        if (found == IntPtr.Zero) return false;
        var style = GetWindowLongPtrW(found, GwlStyle).ToInt64();
        style &= ~(long)(WsChild | WsCaption | WsThickFrame | WsSysMenu | WsMinimizeBox | WsMaximizeBox);
        style |= WsPopup | WsClipSiblings;
        SetWindowLongPtrW(found, GwlStyle, new IntPtr(style));
        // An owned top-level window stays above the app window; a WS_CHILD window would be
        // hidden behind the WinUI swap chain (no HWND-in-XAML hosting in WinUI 3).
        SetWindowLongPtrW(found, GwlHwndParent, owner);
        SetWindowPos(found, IntPtr.Zero, 0, 0, 0, 0,
            SwpNoZOrder | SwpNoActivate | SwpFrameChanged);
        ShowWindow(found, SwHide);
        var attached = SendMessageBounded(found, ConhostAttach, _receiver, IntPtr.Zero) != IntPtr.Zero;
        _console = found;
        _mask = false;
        _localEcho = true;
        if (!attached)
        {
            AppRuntime.Log.Warn($"native console receiver attach failed: hwnd=0x{found:X}");
            return false;
        }
        SetRawInput();
        Clear();
        return true;
    }

    public void Attach(VirtualConsole? console)
    {
        if (ReferenceEquals(console, _target)) return;
        _target = console;
        if (_console == IntPtr.Zero) return;
        SetRawInput();
        Clear();
    }

    public void SendText(string text)
    {
        if (_disposed || _console == IntPtr.Zero || string.IsNullOrEmpty(text)) return;
        for (var offset = 0; offset < text.Length;)
        {
            var count = Math.Min(30000, text.Length - offset);
            var chunk = text.Substring(offset, count);
            offset += count;
            SendCopyData(ConhostOutput, chunk);
        }
    }

    /// <summary>
    /// Replaces the console content with a screen-buffer snapshot.  Unlike streamed output this
    /// anchors at the top of the window, because a text-mode UI paints absolute screen cells and
    /// its first row (title, prompt line) must stay visible even when the window is short.
    /// </summary>
    public void SendScreen(string text)
    {
        if (_disposed || _console == IntPtr.Zero || string.IsNullOrEmpty(text)) return;
        for (var offset = 0; offset < text.Length;)
        {
            var count = Math.Min(30000, text.Length - offset);
            var chunk = text.Substring(offset, count);
            offset += count;
            SendCopyData(ConhostScreen, chunk);
        }
    }

    public void SetMask(bool mask)
    {
        if (_disposed || _console == IntPtr.Zero || _mask == mask) return;
        _mask = mask;
        SendMessageBounded(_console, ConhostMask, mask ? new IntPtr(1) : IntPtr.Zero, IntPtr.Zero);
    }

    public void SetLocalEcho(bool enabled)
    {
        if (_disposed || _console == IntPtr.Zero || _localEcho == enabled) return;
        _localEcho = enabled;
        SendMessageBounded(_console, ConhostLocalEcho, enabled ? new IntPtr(1) : IntPtr.Zero, IntPtr.Zero);
    }

    private void SetRawInput()
    {
        var enabled = _target?.ForLogonUi == true;
        var applied = SendMessageBounded(_console, ConhostRawInput, enabled ? new IntPtr(1) : IntPtr.Zero, IntPtr.Zero);
        _rawInput = enabled && applied != IntPtr.Zero;
        if (enabled && !_rawInput && !_rawInputWarningLogged)
        {
            _rawInputWarningLogged = true;
            AppRuntime.Log.Warn("conhost did not accept LogonUI key input mode");
        }
    }

    public void Clear()
    {
        if (_console == IntPtr.Zero) return;
        SendMessageBounded(_console, ConhostClear, IntPtr.Zero, IntPtr.Zero);
    }

    public void SetVisible(bool visible) =>
        ShowWindow(_console, visible ? SwShow : SwHide);

    /// <summary>Positions the top-level console window over the compositor's client rectangle.</summary>
    public void MoveToCompositor(IntPtr owner, int x, int y, int width, int height, double scale)
    {
        if (_console == IntPtr.Zero || width <= 0 || height <= 0) return;
        var origin = new Point();
        ClientToScreen(owner, ref origin);
        MoveWindow(_console, origin.X + (int)Math.Round(x * scale), origin.Y + (int)Math.Round(y * scale),
            Math.Max(1, (int)Math.Round(width * scale)), Math.Max(1, (int)Math.Round(height * scale)), true);
    }

    public void Focus(IntPtr owner)
    {
        if (_console == IntPtr.Zero) return;
        var ownerThread = GetWindowThreadProcessId(owner, out _);
        var consoleThread = GetWindowThreadProcessId(_console, out _);
        if (ownerThread != 0 && consoleThread != 0 && ownerThread != consoleThread)
        {
            AttachThreadInput(ownerThread, consoleThread, true);
            SetForegroundWindow(_console);
            SetFocus(_console);
            AttachThreadInput(ownerThread, consoleThread, false);
        }
        else
        {
            SetForegroundWindow(_console);
            SetFocus(_console);
        }
    }

    private void SendCopyData(uint code, string text)
    {
        var bytes = Encoding.Unicode.GetBytes(text);
        var data = Marshal.AllocHGlobal(Marshal.SizeOf<CopyData>());
        var payload = Marshal.AllocHGlobal(bytes.Length);
        try
        {
            Marshal.Copy(bytes, 0, payload, bytes.Length);
            var copy = new CopyData { Code = new IntPtr(unchecked((nint)code)), Size = bytes.Length, Data = payload };
            Marshal.StructureToPtr(copy, data, false);
            SendMessageBounded(_console, WmCopyData, IntPtr.Zero, data);
        }
        finally
        {
            Marshal.FreeHGlobal(payload);
            Marshal.FreeHGlobal(data);
        }
    }

    private IntPtr OnCopyData(IntPtr lParam)
    {
        var copy = Marshal.PtrToStructure<CopyData>(lParam);
        if (copy.Code.ToInt64() == ConhostKey)
        {
            if (copy.Size != 16 || copy.Data == IntPtr.Zero || _target is not { ForLogonUi: true } console)
                return IntPtr.Zero;
            var repeat = Math.Min(255, (int)(ushort)Marshal.ReadInt16(copy.Data, 4));
            var key = (ushort)Marshal.ReadInt16(copy.Data, 6);
            var scan = (ushort)Marshal.ReadInt16(copy.Data, 8);
            var character = (char)Marshal.ReadInt16(copy.Data, 10);
            var state = (uint)Marshal.ReadInt32(copy.Data, 12);
            for (var i = 0; i < repeat; i++)
            {
                console.SendKey(key, scan, character, state);
                console.SendKey(key, scan, character, state, down: false);
            }
            return new IntPtr(1);
        }
        if (copy.Code.ToInt64() != unchecked((long)(uint)ConhostInput) || copy.Size <= 0 || copy.Size > 1 << 20) return IntPtr.Zero;
        if (_rawInput || _target is not { } target || copy.Data == IntPtr.Zero || (copy.Size & 1) != 0)
            return IntPtr.Zero;
        var bytes = new byte[copy.Size];
        Marshal.Copy(copy.Data, bytes, 0, bytes.Length);
        var line = Encoding.Unicode.GetString(bytes).TrimEnd('\r', '\n');
        target.SendLine(line);
        return new IntPtr(1);
    }

    private static IntPtr StaticWndProc(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam)
    {
        if (message == WmCopyData)
        {
            CompositorConsoleHost? host;
            lock (InstancesGate) Instances.TryGetValue(hwnd, out host);
            if (host is not null) return host.OnCopyData(lParam);
        }
        return DefWindowProcW(hwnd, message, wParam, lParam);
    }

    private static IntPtr FindConsoleWindow(int processId)
    {
        var result = IntPtr.Zero;
        EnumWindows((hwnd, _) =>
        {
            GetWindowThreadProcessId(hwnd, out var pid);
            if (pid != processId) return true;
            var name = new StringBuilder(64);
            if (GetClassNameW(hwnd, name, name.Capacity) == 0 || name.ToString() != "ImaginedNT.ConsoleHost") return true;
            result = hwnd;
            return false;
        }, IntPtr.Zero);
        return result;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_console != IntPtr.Zero)
        {
            SendMessageBounded(_console, ConhostAttach, IntPtr.Zero, IntPtr.Zero);
            _console = IntPtr.Zero;
        }
        try { if (_process is { HasExited: false }) _process.Kill(); } catch { }
        _process?.Dispose();
        lock (InstancesGate) Instances.Remove(_receiver);
        if (_receiver != IntPtr.Zero) DestroyWindow(_receiver);
        UnregisterClassW(_className, GetModuleHandleW(null));
    }

    private delegate IntPtr WndProcDelegate(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);
    private delegate bool EnumWindowsDelegate(IntPtr hwnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WndClassEx
    {
        public uint Size;
        public uint Style;
        public WndProcDelegate? WndProc;
        public int ClassExtra;
        public int WindowExtra;
        public IntPtr Instance;
        public IntPtr Icon;
        public IntPtr Cursor;
        public IntPtr Background;
        [MarshalAs(UnmanagedType.LPWStr)] public string? MenuName;
        [MarshalAs(UnmanagedType.LPWStr)] public string? ClassName;
        public IntPtr SmallIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CopyData
    {
        public IntPtr Code;
        public int Size;
        public IntPtr Data;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr GetModuleHandleW(string? name);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW(ref WndClassEx windowClass);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool UnregisterClassW(string className, IntPtr instance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(uint exStyle, string className, string windowName, uint style,
        int x, int y, int width, int height, IntPtr parent, IntPtr menu, IntPtr instance, IntPtr parameter);

    [DllImport("user32.dll")]
    private static extern bool DestroyWindow(IntPtr hwnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr DefWindowProcW(IntPtr hwnd, uint message, IntPtr wParam, IntPtr lParam);



    /// <summary>
    /// Bounded cross-process send.  conhost can be inside its own WM_COPYDATA to our receiver
    /// window at the same time (the user submitted a console line), so a plain SendMessage here
    /// deadlocks both message loops; timing out keeps the app responsive.
    /// </summary>
    private static IntPtr SendMessageBounded(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam)
    {
        const uint SmtoBlock = 0x0001, SmtoAbortIfHung = 0x0002;
        return SendMessageTimeoutW(hwnd, message, wParam, lParam, SmtoBlock | SmtoAbortIfHung, 1000, out var result) != IntPtr.Zero
            ? result
            : IntPtr.Zero;
    }

    [DllImport("user32.dll", SetLastError = true)]
    private static extern IntPtr SendMessageTimeoutW(IntPtr hwnd, int message, IntPtr wParam, IntPtr lParam,
        uint flags, uint timeout, out IntPtr result);

    [DllImport("user32.dll")]
    private static extern IntPtr SetParent(IntPtr child, IntPtr parent);

    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")]
    private static extern IntPtr GetWindowLongPtrW(IntPtr hwnd, int index);

    [DllImport("user32.dll", EntryPoint = "SetWindowLongPtrW", SetLastError = true)]
    private static extern IntPtr SetWindowLongPtrW(IntPtr hwnd, int index, IntPtr value);

    [DllImport("user32.dll")]
    private static extern bool SetWindowPos(IntPtr hwnd, IntPtr insertAfter, int x, int y, int width, int height, uint flags);

    [DllImport("user32.dll")]
    private static extern bool ShowWindow(IntPtr hwnd, int command);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool MoveWindow(IntPtr hwnd, int x, int y, int width, int height, bool repaint);

    [DllImport("user32.dll")]
    private static extern IntPtr SetFocus(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool SetForegroundWindow(IntPtr hwnd);

    [DllImport("user32.dll")]
    private static extern bool ClientToScreen(IntPtr hwnd, ref Point point);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int processId);

    [DllImport("user32.dll")]
    private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool attach);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsDelegate callback, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(IntPtr hwnd, StringBuilder name, int count);
}
