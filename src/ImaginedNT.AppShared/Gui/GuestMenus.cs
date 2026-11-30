using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.AppShared.Gui;

public sealed record GuestMenuItem(string Text, uint Id, uint State, GuestMenuItem[] Children);

public static class GuestMenus
{
    public static ulong Load(ApiCallContext ctx, ulong instance, string name)
    {
        var mapped = instance == 0 ? ctx.Process.Image : ctx.Process.FindModule(instance);
        var module = (nint)(long)instance;
        if (mapped?.Image.Path is { } path)
        {
            try { module = ctx.Runtime.ResourceModules.Load(ctx.Process.FileSystem.MapImagePath(path), out _); }
            catch (Exception ex)
            {
                ctx.Runtime.Trace.Warn($"menu resource module load failed: {ex.Message}", ctx.Process.Id, ctx.Thread.Id);
                return 0;
            }
        }
        if (module == 0) return 0;
        nint namePointer = 0;
        try
        {
            namePointer = name.StartsWith('#') && ushort.TryParse(name.AsSpan(1), out var id)
                ? (nint)id : Marshal.StringToHGlobalUni(name);
            return (ulong)(long)LoadMenuW(module, namePointer);
        }
        finally { if ((ulong)(long)namePointer > ushort.MaxValue) Marshal.FreeHGlobal(namePointer); }
    }

    public static GuestMenuItem[] Snapshot(ulong menu)
    {
        var handle = (nint)(long)menu;
        var count = GetMenuItemCount(handle);
        if (count <= 0) return [];
        var items = new GuestMenuItem[count];
        for (var i = 0; i < count; i++)
        {
            var text = new StringBuilder(512);
            GetMenuStringW(handle, (uint)i, text, text.Capacity, 0x400);
            var submenu = GetSubMenu(handle, i);
            items[i] = new(text.ToString(), GetMenuItemID(handle, i), GetMenuState(handle, (uint)i, 0x400),
                submenu == 0 ? [] : Snapshot((ulong)(long)submenu));
        }
        return items;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint LoadMenuW(nint instance, nint name);
    [DllImport("user32.dll")] public static extern bool IsMenu(nint menu);
    [DllImport("user32.dll")] public static extern bool DestroyMenu(nint menu);
    [DllImport("user32.dll")] public static extern int GetMenuItemCount(nint menu);
    [DllImport("user32.dll")] public static extern nint GetSubMenu(nint menu, int position);
    [DllImport("user32.dll")] public static extern uint GetMenuItemID(nint menu, int position);
    [DllImport("user32.dll")] public static extern uint GetMenuState(nint menu, uint item, uint flags);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetMenuStringW(nint menu, uint item, StringBuilder text, int capacity, uint flags);
    [DllImport("user32.dll", EntryPoint = "DeleteMenu")] public static extern bool Delete(nint menu, uint item, uint flags);
    [DllImport("user32.dll", EntryPoint = "RemoveMenu")] public static extern bool Remove(nint menu, uint item, uint flags);
    [DllImport("user32.dll")] public static extern uint EnableMenuItem(nint menu, uint item, uint flags);
    [DllImport("user32.dll")] public static extern uint CheckMenuItem(nint menu, uint item, uint flags);
}
