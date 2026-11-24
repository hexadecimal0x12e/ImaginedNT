using System.Runtime.InteropServices;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

/// <summary>
/// uxinit.dll hosts the window-manager side of the session (the "themes" service).  winlogon's
/// state machine reports session lifecycle events to it, but the real functions configure the
/// display through win32u/GDI32, and in the simulator that native path faults inside
/// <c>GetDeviceCaps</c> (there is no display device): the access violation escapes the state
/// machine's thread pool callback and fail-fasts winlogon, which ends the session before the logon
/// UI can appear.  The notifications are advisory, so accept and log them.
/// </summary>
internal static class VirtualThemeApis
{
    [VirtualApi("uxtheme.dll", "IsAppThemed", ApiCategory.Gui)]
    private static ulong IsAppThemed(ApiCallContext c) => NativeIsAppThemed() ? 1UL : 0UL;

    [VirtualApi("uxtheme.dll", "OpenThemeData", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "OpenThemeDataForDpi", ApiCategory.Gui)]
    private static ulong OpenThemeData(ApiCallContext c)
    {
        if (c.Arg(1) == 0) return 0;
        var classList = c.ReadUnicodeString(c.Arg(1));
        // Virtual HWNDs have no host counterpart. Open the theme class without a window.
        return (ulong)(c.Name == "OpenThemeDataForDpi"
            ? NativeOpenThemeDataForDpi(0, classList, c.Arg32(2))
            : NativeOpenThemeData(0, classList));
    }

    [VirtualApi("uxtheme.dll", "GetThemeColor", ApiCategory.Gui)]
    private static ulong GetThemeColor(ApiCallContext c)
    {
        if (c.Arg(4) == 0) return 0x80070057;
        var hr = NativeGetThemeColor((nint)c.Arg(0), c.ArgInt32(1), c.ArgInt32(2), c.ArgInt32(3), out var color);
        if (hr >= 0) c.Write(c.Arg(4), color);
        return unchecked((uint)hr);
    }

    [VirtualApi("uxtheme.dll", "CloseThemeData", ApiCategory.Gui)]
    private static ulong CloseThemeData(ApiCallContext c) => unchecked((uint)NativeCloseThemeData((nint)c.Arg(0)));

    [VirtualApi("uxtheme.dll", "GetThemeAppProperties", ApiCategory.Gui)]
    private static ulong GetThemeAppProperties(ApiCallContext c) => NativeGetThemeAppProperties();

    [VirtualApi("uxtheme.dll", "GetThemeFont", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeMargins", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeMetric", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemePartSize", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeBackgroundExtent", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeAnimationProperty", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeAnimationTransform", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeTimingFunction", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "DrawThemeBackground", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "DrawThemeBackgroundEx", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "DrawThemeTextEx", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "BufferedPaintInit", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "BufferedPaintUnInit", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "BufferedPaintClear", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "BufferedPaintSetAlpha", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetBufferedPaintBits", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetBufferedPaintTargetRect", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "EndBufferedPaint", ApiCategory.Gui)]
    private static unsafe ulong CallTheme(ApiCallContext c)
    {
        var target = c.Runtime.NativeApis.Resolve("uxtheme.dll", c.Name, null, out _);
        if (target == 0) return 0x8007007F;

        var call = (delegate* unmanaged<ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, int>)target;
        return unchecked((uint)call(c.Arg(0), c.Arg(1), c.Arg(2), c.Arg(3), c.Arg(4),
            c.Arg(5), c.Arg(6), c.Arg(7), c.Arg(8)));
    }

    [VirtualApi("uxtheme.dll", "BeginBufferedPaint", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetBufferedPaintDC", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetBufferedPaintTargetDC", ApiCategory.Gui)]
    private static unsafe ulong CallBufferedPaint(ApiCallContext c)
    {
        var target = c.Runtime.NativeApis.Resolve("uxtheme.dll", c.Name, null, out _);
        if (target == 0) return 0;

        var call = (delegate* unmanaged<ulong, ulong, ulong, ulong, ulong, ulong>)target;
        return call(c.Arg(0), c.Arg(1), c.Arg(2), c.Arg(3), c.Arg(4));
    }

    [DllImport("uxtheme.dll", EntryPoint = "IsAppThemed", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool NativeIsAppThemed();

    [DllImport("uxtheme.dll", EntryPoint = "GetThemeAppProperties", ExactSpelling = true)]
    private static extern uint NativeGetThemeAppProperties();

    [DllImport("uxtheme.dll", EntryPoint = "OpenThemeData", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern nint NativeOpenThemeData(nint hwnd, string classList);

    [DllImport("uxtheme.dll", EntryPoint = "OpenThemeDataForDpi", ExactSpelling = true, CharSet = CharSet.Unicode)]
    private static extern nint NativeOpenThemeDataForDpi(nint hwnd, string classList, uint dpi);

    [DllImport("uxtheme.dll", EntryPoint = "GetThemeColor", ExactSpelling = true)]
    private static extern int NativeGetThemeColor(nint theme, int part, int state, int property, out uint color);

    [DllImport("uxtheme.dll", EntryPoint = "CloseThemeData", ExactSpelling = true)]
    private static extern int NativeCloseThemeData(nint theme);

    [VirtualApi("uxinit.dll", "ThemesOnEarlyCreateSession", ApiCategory.Gui)]
    private static ulong ThemesOnEarlyCreateSession(ApiCallContext c) => Notify(c, "ThemesOnEarlyCreateSession");

    [VirtualApi("uxinit.dll", "ThemesOnCreateSession", ApiCategory.Gui)]
    private static ulong ThemesOnCreateSession(ApiCallContext c) => Notify(c, "ThemesOnCreateSession");

    [VirtualApi("uxinit.dll", "ThemesOnTerminateSession", ApiCategory.Gui)]
    private static ulong ThemesOnTerminateSession(ApiCallContext c) => Notify(c, "ThemesOnTerminateSession");

    [VirtualApi("uxinit.dll", "ThemesOnLogon", ApiCategory.Gui)]
    private static ulong ThemesOnLogon(ApiCallContext c) => Notify(c, "ThemesOnLogon");

    [VirtualApi("uxinit.dll", "ThemesOnLogoff", ApiCategory.Gui)]
    private static ulong ThemesOnLogoff(ApiCallContext c) => Notify(c, "ThemesOnLogoff");

    [VirtualApi("uxinit.dll", "ThemesOnDisconnect", ApiCategory.Gui)]
    private static ulong ThemesOnDisconnect(ApiCallContext c) => Notify(c, "ThemesOnDisconnect");

    [VirtualApi("uxinit.dll", "ThemesOnReconnect", ApiCategory.Gui)]
    private static ulong ThemesOnReconnect(ApiCallContext c) => Notify(c, "ThemesOnReconnect");

    private static ulong Notify(ApiCallContext c, string name)
    {
        c.Runtime.Trace.Info($"uxinit!{name} -> 0 (virtual session {c.Process.SessionId}, no display theming) " +
            $"{WinlogonStageProbe.DescribeStateMachine(c)}", c.Process.Id, c.Thread.Id);
        return 0;
    }
}
