using System.Runtime.CompilerServices;
using System.Text;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.Gui;

/// <summary>
/// Managed implementations for the win32u syscalls that real Windows components reach through
/// ntdll stubs.  The window manager only supplies the user32 surface; these syscall-level
/// entries cover the small kernel-side window-manager operations that have no user32 export
/// and would otherwise terminate the calling component with STATUS_NOT_IMPLEMENTED.
/// </summary>
internal static class Win32uApis
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, Dictionary<uint, Dictionary<string, uint>>> RegisteredMessages = new();

    [VirtualApi("user32.dll", "RegisterWindowMessageW", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "RegisterWindowMessageA", ApiCategory.Gui)]
    [VirtualApi("win32u.dll", "NtUserRegisterWindowMessage", ApiCategory.Gui)]
    private static ulong RegisterWindowMessage(ApiCallContext c)
    {
        var name = c.Arg(0) == 0 ? null : c.Name switch
        {
            "RegisterWindowMessageA" => c.ReadAnsiString(c.Arg(0)),
            "RegisterWindowMessageW" => c.ReadUnicodeString(c.Arg(0)),
            _ => c.Memory.ReadUnicodeString(c.Read<ushort>(c.Arg(0)), c.Read<ulong>(c.Arg(0) + 8))
        };
        if (string.IsNullOrEmpty(name) || name.Length > 255)
        {
            c.SetLastError(87);
            return 0;
        }

        var sessions = RegisteredMessages.GetOrCreateValue(c.Runtime);
        lock (sessions)
        {
            if (!sessions.TryGetValue(c.Process.SessionId, out var messages))
                sessions.Add(c.Process.SessionId, messages = new(StringComparer.OrdinalIgnoreCase));
            if (messages.TryGetValue(name, out var id)) return id;
            if (messages.Count == 0x4000)
            {
                c.SetLastError(8);
                return 0;
            }
            messages.Add(name, id = 0xC000 + (uint)messages.Count);
            return id;
        }
    }

    [VirtualApi("win32u.dll", "NtUserEnableMouseInputForCursorSuppression", ApiCategory.Gui)]
    private static ulong EnableMouseInputForCursorSuppression(ApiCallContext c)
    {
        // logoncontroller probes cursor suppression while initializing the secure desktop.
        c.Runtime.Trace.Info("win32u: cursor suppression requested", c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("win32u.dll", "NtUserRegisterBSDRWindow", ApiCategory.Gui)]
    private static ulong RegisterBsdrWindow(ApiCallContext c)
    {
        // winlogon/logoncontroller registers the window that receives secure-desktop ("BSD")
        // notifications before the logon UI starts.  There is no win32k in this image, but the
        // registration has to succeed or the caller aborts its logon state machine.
        c.Runtime.Trace.Info($"win32u: BSD notification window registered (hwnd=0x{c.Arg(0):X})", c.Process.Id, c.Thread.Id);
        return 0; // STATUS_SUCCESS
    }

    [VirtualApi("win32u.dll", "NtGdiDdDDISetProcessDeviceRemovalSupport", ApiCategory.Gui)]
    private static ulong SetProcessDeviceRemovalSupport(ApiCallContext c)
    {
        // DXGIDeclareAdapterRemovalSupport (called by logoncontroller before it starts the logon
        // UI) turns a failure here into a WIL error and LogonUI exits before creating a window.
        c.Runtime.Trace.Info("win32u: DXGI adapter removal support declared", c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("win32u.dll", "NtUserGetClassInfoEx", ApiCategory.Gui)]
    private static ulong GetClassInfoEx(ApiCallContext c)
    {
        var name = c.Arg(1) == 0 ? null : c.ReadUnicodeString(c.Arg(1));
        var info = name is null ? null : ImaginedNT.AppShared.Gui.GuiLibrary.GetManager(c.Runtime).FindClass(c.Process.Id, name);
        if (info is null) return 0;
        var output = c.Arg(2);
        if (output != 0 && c.Memory.IsWritable(output, 0x50))
        {
            // WNDCLASSEXW: cbSize, style, lpfnWndProc, cbClsExtra, cbWndExtra, hInstance,
            // hIcon, hCursor, hbrBackground, lpszMenuName, lpszClassName, hIconSm.
            c.Memory.WriteBytes(output, new byte[0x50]);
            c.Write(output, 0x50u);
            c.Write(output + 4, info.Style);
            c.Write(output + 8, info.WndProc);
            c.Write(output + 0x18, info.Instance);
            c.Write(output + 0x30, info.BackgroundBrush);
            if (c.Arg(1) != 0) c.Write(output + 0x40, c.Arg(1));
        }
        return 1;
    }

    [VirtualApi("win32u.dll", "NtUserSetSysColors", ApiCategory.Gui)]
    private static ulong SetSysColors(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"win32u: SetSysColors count={c.Arg32(0)}", c.Process.Id, c.Thread.Id);
        return 1;
    }

    /// <summary>
    /// The USER32 message loop (and the dialog/COM apartment loops) wait for window messages
    /// and kernel objects through win32u!NtUserMsgWaitForMultipleObjectsEx.  Returning success
    /// without waiting makes every message loop spin, so implement the documented semantics:
    /// report a pending message as WAIT_OBJECT_0 + nCount, otherwise wait on the handles in
    /// short slices while polling this thread's message queue.
    /// </summary>
    [VirtualApi("win32u.dll", "NtUserMsgWaitForMultipleObjectsEx", ApiCategory.Gui)]
    private static ulong MsgWaitForMultipleObjects(ApiCallContext c)
    {
        const uint WaitTimeout = 0x102;
        const uint WaitFailed = 0xFFFFFFFF;
        var count = (int)Math.Min(c.Arg32(0), 64);
        var handles = c.Arg(1);
        var timeout = c.Arg32(2);
        var manager = ImaginedNT.AppShared.Gui.GuiLibrary.GetManager(c.Runtime);
        var hasMessage = () => manager.PeekMessage(c.Thread.Id, 0, 0, 0, false, out _);
        var traceThis = System.IO.Path.GetFileName(c.Process.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase);
        if (traceThis)
        {
            var enter = System.Threading.Interlocked.Increment(ref _msgWaitEnters);
            if (enter <= 40 || enter % 500 == 0)
            {
                var names = new System.Text.StringBuilder();
                for (var i = 0; i < count; i++)
                {
                    ulong h = 0;
                    try { h = c.Memory.Read<ulong>(handles + (ulong)(i * 8)); } catch { }
                    names.Append($" 0x{h:X}");
                }
                c.Runtime.Trace.Info($"MsgWait enter: count={count}, timeout={timeout}, wakeMask=0x{c.Arg32(3):X}, " +
                    $"flags=0x{c.Arg32(4):X}, handles=[{names.ToString().Trim()}], pendingMessage={hasMessage()}, #{enter}",
                    c.Process.Id, c.Thread.Id);
            }
        }
        if (hasMessage()) return Done(c, traceThis, (ulong)count, count);
        ApiRegistration? waitApi = null;
        if (count > 0 && (!c.Runtime.Apis.TryGet("ntdll.dll", "NtWaitForMultipleObjects", out waitApi) || waitApi is null))
            return Done(c, traceThis, WaitFailed, count);
        ulong timeoutAddress = 0;
        if (count > 0)
        {
            timeoutAddress = c.Process.Heap.Allocate(8);
            if (timeoutAddress == 0) return Done(c, traceThis, WaitFailed, count);
        }
        try
        {
            var started = Environment.TickCount64;
            while (true)
            {
                var slice = 20;
                if (timeout != uint.MaxValue)
                {
                    var elapsed = Environment.TickCount64 - started;
                    if (elapsed >= timeout) return Done(c, traceThis, hasMessage() ? (ulong)count : WaitTimeout, count);
                    slice = (int)Math.Min(slice, Math.Max(1, timeout - elapsed));
                }
                if (count > 0)
                {
                    // Relative timeout in 100ns units (negative = relative).
                    var ntTimeout = -(long)slice * 10_000;
                    for (var i = 0; i < 8; i++) c.Memory.Write(timeoutAddress + (ulong)i, (byte)((ntTimeout >> (8 * i)) & 0xFF));
                    var status = waitApi.Handler(new ApiCallContext(c.Process, c.Thread, "ntdll.dll", "NtWaitForMultipleObjects",
                        0, 0, [ (ulong)count, handles, 1 /* WaitAny */, 0, timeoutAddress ]));
                    if (status < (ulong)count) return Done(c, traceThis, status, count); // WAIT_OBJECT_0 + index
                    if (status != WaitTimeout) return Done(c, traceThis, WaitFailed, count);
                }
                else
                {
                    Thread.Sleep(slice);
                }
                if (hasMessage()) return Done(c, traceThis, (ulong)count, count);
            }
        }
        finally
        {
            if (timeoutAddress != 0) c.Process.Heap.Free(timeoutAddress);
        }
    }

    private static int _msgWaitEnters;
    private static int _msgWaitResults;

    private static ulong Done(ApiCallContext c, bool trace, ulong value, int count)
    {
        if (trace)
        {
            var n = System.Threading.Interlocked.Increment(ref _msgWaitResults);
            if (n <= 40 || n % 500 == 0)
                c.Runtime.Trace.Info($"MsgWait -> 0x{value:X} (count={count}), #{n}", c.Process.Id, c.Thread.Id);
        }
        return value;
    }

    // --- SystemParametersInfo -------------------------------------------------------
    // user32's SystemParametersInfoW/A are thin wrappers over win32u!NtUserSystemParametersInfo.
    // The logon UI queries a wide set of desktop metrics while it initializes; failing these
    // makes logoncontroller report a WIL error and tear the UI down before it shows anything.
    private const uint SpiGetBeep = 0x0001;
    private const uint SpiGetMouse = 0x0003;
    private const uint SpiGetBorder = 0x0005;
    private const uint SpiGetKeyboardSpeed = 0x000A;
    private const uint SpiGetKeyboardDelay = 0x0016;
    private const uint SpiGetIconTitleWrap = 0x0019;
    private const uint SpiGetMenuDropAlignment = 0x001B;
    private const uint SpiGetIconTitleLogFont = 0x001F;
    private const uint SpiGetDragFullWindows = 0x0026;
    private const uint SpiGetNonClientMetrics = 0x0029;
    private const uint SpiGetIconMetrics = 0x002D;
    private const uint SpiGetWorkArea = 0x0030;
    private const uint SpiGetAnimation = 0x0048;
    private const uint SpiGetFontSmoothing = 0x004A;
    private const uint SpiGetActiveWindowTracking = 0x1000;
    private const uint SpiGetMenuAnimation = 0x1002;
    private const uint SpiGetComboBoxAnimation = 0x1004;
    private const uint SpiGetListBoxSmoothScrolling = 0x1006;
    private const uint SpiGetGradientCaptions = 0x1008;
    private const uint SpiGetKeyboardCues = 0x100A;
    private const uint SpiGetActiveWndTrkZOrder = 0x100C;
    private const uint SpiGetCursorShadow = 0x101A;
    private const uint SpiGetMouseSonar = 0x101C;
    private const uint SpiGetMouseClickLock = 0x101E;
    private const uint SpiGetMouseVanish = 0x1020;
    private const uint SpiGetDropShadow = 0x1024;
    private const uint SpiGetUIEffects = 0x103E;
    private const uint SpiGetClientAreaAnimation = 0x1042;
    private const uint SpiGetFontSmoothingType = 0x200A;
    private const uint SpiGetFontSmoothingContrast = 0x200C;
    private const uint SpiGetFontSmoothingOrientation = 0x2012;
    private const uint SpiGetCaretWidth = 0x2006;
    private const uint SpiGetMessageDuration = 0x2016;

    private const int LogFontSize = 0x5C;
    private const int NonClientMetricsSize = 0x1F8;

    [VirtualApi("win32u.dll", "NtUserSystemParametersInfo", ApiCategory.Gui)]
    private static ulong SystemParametersInfo(ApiCallContext c)
    {
        var action = c.Arg32(0);
        var param = c.Arg32(1);
        var buffer = c.Arg(2);
        var result = 1UL;
        switch (action)
        {
            case SpiGetWorkArea:
                if (buffer != 0 && param >= 16) WriteRect(c, buffer, 0, 0, 1024, 768);
                break;
            case SpiGetNonClientMetrics:
                if (buffer != 0)
                {
                    var size = (int)Math.Min(param == 0 ? NonClientMetricsSize : param, NonClientMetricsSize);
                    if (size >= 4) c.Write(buffer, (uint)size);
                    if (size > 4) FillDefaultLogFonts(c, buffer, size);
                }
                break;
            case SpiGetIconMetrics:
                if (buffer != 0 && param >= 4)
                    c.Write(buffer, param);
                break;
            case SpiGetIconTitleLogFont:
                if (buffer != 0 && param >= LogFontSize) WriteLogFont(c, buffer, LogFontSize);
                break;
            case SpiGetAnimation:
                if (buffer != 0 && param >= 8)
                {
                    c.Write(buffer, 8u);
                    c.Write(buffer + 4, 0u);
                }
                break;
            case SpiGetFontSmoothing:
            case SpiGetFontSmoothingType:
            case SpiGetFontSmoothingContrast:
            case SpiGetFontSmoothingOrientation:
            case SpiGetUIEffects:
            case SpiGetClientAreaAnimation:
            case SpiGetMenuAnimation:
            case SpiGetComboBoxAnimation:
            case SpiGetListBoxSmoothScrolling:
            case SpiGetGradientCaptions:
            case SpiGetKeyboardCues:
                if (buffer != 0) c.Write(buffer, 1u);
                break;
            case SpiGetDropShadow:
            case SpiGetCursorShadow:
            case SpiGetMouseSonar:
            case SpiGetMouseClickLock:
            case SpiGetMouseVanish:
            case SpiGetActiveWindowTracking:
            case SpiGetActiveWndTrkZOrder:
            case SpiGetDragFullWindows:
            case SpiGetIconTitleWrap:
            case SpiGetMenuDropAlignment:
                if (buffer != 0) c.Write(buffer, 0u);
                break;
            case SpiGetCaretWidth:
                if (buffer != 0) c.Write(buffer, 1u);
                break;
            case SpiGetMessageDuration:
                if (buffer != 0) c.Write(buffer, 5000u);
                break;
            case SpiGetBeep:
                if (buffer != 0) c.Write(buffer, 1u);
                break;
            case SpiGetMouse:
                if (buffer != 0) c.Write(buffer, 0UL);
                break;
            case SpiGetBorder:
                if (buffer != 0) c.Write(buffer, 1u);
                break;
            case SpiGetKeyboardSpeed:
                if (buffer != 0) c.Write(buffer, 31u);
                break;
            case SpiGetKeyboardDelay:
                if (buffer != 0) c.Write(buffer, 1u);
                break;
            default:
                // Desktop metrics/settings we do not model: report success without touching the
                // caller's buffer (setters simply succeed).
                break;
        }
        c.Runtime.Trace.Info($"win32u: SystemParametersInfo action=0x{action:X4} param={param} buffer=0x{buffer:X} -> {result}",
            c.Process.Id, c.Thread.Id);
        return result;
    }

    private static void WriteRect(ApiCallContext c, ulong address, int left, int top, int right, int bottom)
    {
        c.Write(address, (uint)left);
        c.Write(address + 4, (uint)top);
        c.Write(address + 8, (uint)right);
        c.Write(address + 12, (uint)bottom);
    }

    /// <summary>Fills the five LOGFONTW entries of NONCLIENTMETRICSW with a default UI font.</summary>
    private static void FillDefaultLogFonts(ApiCallContext c, ulong address, int size)
    {
        var offsets = new[] { 0x14, 0x78, 0xDC, 0x138, 0x194 };
        foreach (var offset in offsets)
            if (offset + LogFontSize <= size)
                WriteLogFont(c, address + (ulong)offset, LogFontSize);
    }

    private static void WriteLogFont(ApiCallContext c, ulong address, int size)
    {
        var font = new byte[Math.Min(size, LogFontSize)];
        BitConverter.TryWriteBytes(font.AsSpan(0), -12);
        BitConverter.TryWriteBytes(font.AsSpan(0x10), 400);
        font[0x12] = 0; // italic
        font[0x13] = 0; // underline
        font[0x16] = 1; // DEFAULT_CHARSET
        font[0x1A] = 5; // CLEARTYPE_QUALITY
        var face = Encoding.Unicode.GetBytes("Segoe UI\0");
        if (0x1C + face.Length <= font.Length) Array.Copy(face, 0, font, 0x1C, face.Length);
        c.WriteBytes(address, font);
    }
}
