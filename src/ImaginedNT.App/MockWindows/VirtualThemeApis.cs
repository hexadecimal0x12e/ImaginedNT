using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal static class VirtualThemeApis
{
    [VirtualApi("uxtheme.dll", "IsAppThemed", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "IsThemeActive", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "GetThemeAppProperties", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "OpenThemeData", ApiCategory.Gui)]
    [VirtualApi("uxtheme.dll", "OpenThemeDataForDpi", ApiCategory.Gui)]
    private static ulong UseClassicControls(ApiCallContext c) => 0;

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
