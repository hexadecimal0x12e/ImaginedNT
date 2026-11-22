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
