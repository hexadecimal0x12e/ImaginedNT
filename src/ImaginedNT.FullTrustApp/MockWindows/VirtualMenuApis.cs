using ImaginedNT.Core.Runtime;
using ImaginedNT.AppShared.Gui;

namespace ImaginedNT.FullTrustApp.MockWindows;

/// <summary>
/// Menu APIs for guest windows.
///
/// A real <c>user32!GetSystemMenu</c>/<c>DeleteMenu</c> pair only exists because the window has a
/// system menu owned by the server side; this runtime's windows are virtual, so the pair is answered
/// here instead of falling through to the guest <c>user32.dll</c>/<c>win32u.dll</c> (where it fails
/// and callers such as the text-mode logon UI give up on their window).  The handle is a per-window
/// tag so <c>DeleteMenu</c>/<c>RemoveMenu</c>/<c>EnableMenuItem</c> can validate it cheaply.
/// </summary>
internal static class VirtualMenuApis
{
    /// <summary>Marker in a pseudo HMENU; the low 16 bits carry the owning window id.</summary>
    private const ulong MenuTag = 0x4D45_0000;

    private static ulong MenuFor(ulong hwnd) => hwnd == 0 ? 0 : MenuTag | (hwnd & 0xFFFF);

    private static bool IsMenu(ulong menu) => (menu & 0xFFFF_0000) == MenuTag;

    [VirtualApi("user32.dll", "GetSystemMenu", ApiCategory.Gui)]
    private static ulong GetSystemMenu(ApiCallContext c)
    {
        var hwnd = c.Arg(0);
        if (hwnd == 0) return 0;
        // bRevert = TRUE throws the existing menu away and returns the default one; the caller then
        // gets a fresh handle from the next call.
        if (c.Arg(1) != 0) return 0;
        return MenuFor(hwnd);
    }

    [VirtualApi("user32.dll", "DeleteMenu", ApiCategory.Gui)]
    private static ulong DeleteMenu(ApiCallContext c) => GuestMenus.IsMenu((nint)(long)c.Arg(0))
        ? (GuestMenus.Delete((nint)(long)c.Arg(0), c.Arg32(1), c.Arg32(2)) ? 1UL : 0UL) : IsMenu(c.Arg(0)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "RemoveMenu", ApiCategory.Gui)]
    private static ulong RemoveMenu(ApiCallContext c) => GuestMenus.IsMenu((nint)(long)c.Arg(0))
        ? (GuestMenus.Remove((nint)(long)c.Arg(0), c.Arg32(1), c.Arg32(2)) ? 1UL : 0UL) : IsMenu(c.Arg(0)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "EnableMenuItem", ApiCategory.Gui)]
    private static ulong EnableMenuItem(ApiCallContext c) => GuestMenus.IsMenu((nint)(long)c.Arg(0))
        ? GuestMenus.EnableMenuItem((nint)(long)c.Arg(0), c.Arg32(1), c.Arg32(2)) : IsMenu(c.Arg(0)) ? 0UL : 1UL;

    [VirtualApi("user32.dll", "LoadMenuW", ApiCategory.Gui)]
    private static ulong LoadMenuW(ApiCallContext c) => GuestMenus.Load(c, c.Arg(0),
        c.Arg(1) <= ushort.MaxValue ? $"#{c.Arg(1)}" : c.ReadUnicodeString(c.Arg(1)));

    [VirtualApi("user32.dll", "GetSubMenu", ApiCategory.Gui)]
    private static ulong GetSubMenu(ApiCallContext c) => (ulong)(long)GuestMenus.GetSubMenu((nint)(long)c.Arg(0), c.ArgInt32(1));

    [VirtualApi("user32.dll", "GetMenuItemCount", ApiCategory.Gui)]
    private static ulong GetMenuItemCount(ApiCallContext c) => unchecked((ulong)(long)GuestMenus.GetMenuItemCount((nint)(long)c.Arg(0)));

    [VirtualApi("user32.dll", "GetMenuItemID", ApiCategory.Gui)]
    private static ulong GetMenuItemID(ApiCallContext c) => GuestMenus.GetMenuItemID((nint)(long)c.Arg(0), c.ArgInt32(1));

    [VirtualApi("user32.dll", "GetMenuState", ApiCategory.Gui)]
    private static ulong GetMenuState(ApiCallContext c) => GuestMenus.GetMenuState((nint)(long)c.Arg(0), c.Arg32(1), c.Arg32(2));

    [VirtualApi("user32.dll", "CheckMenuItem", ApiCategory.Gui)]
    private static ulong CheckMenuItem(ApiCallContext c) => GuestMenus.CheckMenuItem((nint)(long)c.Arg(0), c.Arg32(1), c.Arg32(2));

    [VirtualApi("user32.dll", "DestroyMenu", ApiCategory.Gui)]
    private static ulong DestroyMenu(ApiCallContext c) => GuestMenus.DestroyMenu((nint)(long)c.Arg(0)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "GetMenu", ApiCategory.Gui)]
    private static ulong GetMenu(ApiCallContext c) => GuiLibrary.GetManager(c.Runtime).GetMenu(c.Arg(0));

    [VirtualApi("user32.dll", "SetMenu", ApiCategory.Gui)]
    private static ulong SetMenu(ApiCallContext c) => GuiLibrary.GetManager(c.Runtime).SetMenu(c.Arg(0), c.Arg(1)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "DrawMenuBar", ApiCategory.Gui)]
    private static ulong DrawMenuBar(ApiCallContext c)
    {
        GuiLibrary.GetManager(c.Runtime).RefreshMenu(c.Arg(0));
        return c.Arg(0) != 0 ? 1UL : 0UL;
    }

    [VirtualApi("user32.dll", "GetMenuBarInfo", ApiCategory.Gui)]
    private static ulong GetMenuBarInfo(ApiCallContext c)
    {
        c.SetLastError(0);
        return 0;
    }

    // The same pair one layer down, for guest code that reaches win32u directly.
    [VirtualApi("win32u.dll", "NtUserGetSystemMenu", ApiCategory.Gui)]
    private static ulong NtUserGetSystemMenu(ApiCallContext c) => c.Arg(0) != 0 && c.Arg(1) == 0 ? MenuFor(c.Arg(0)) : 0;

    [VirtualApi("win32u.dll", "NtUserDeleteMenu", ApiCategory.Gui)]
    private static ulong NtUserDeleteMenu(ApiCallContext c) => IsMenu(c.Arg(0)) ? 1UL : 0UL;
}
