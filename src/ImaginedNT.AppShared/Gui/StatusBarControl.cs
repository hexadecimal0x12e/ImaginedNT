using System.Text;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.AppShared.Gui;

public sealed record StatusBarPartSnapshot(int Right, string Text, uint Style);
public sealed record StatusBarSnapshot(StatusBarPartSnapshot[] Parts, uint Background);

internal sealed class StatusBarState(string text)
{
    public int[] Edges = [-1];
    public string?[] Text = new string?[256];
    public uint[] Styles = new uint[256];
    public string SimpleText = text;
    public uint SimpleStyle;
    public bool Simple;
    public int MinimumHeight;
    public ulong Font;
    public bool Unicode = true;
    public uint Background = 0xFF000000;

    public StatusBarSnapshot Snapshot() => new(Simple
        ? [new(-1, SimpleText, SimpleStyle)]
        : Edges.Select((right, i) => new StatusBarPartSnapshot(right, Text[i] ?? string.Empty, Styles[i])).ToArray(), Background);
}

internal static class StatusBarControl
{
    internal const string ClassName = "msctls_statusbar32";

    internal static bool Handles(uint message) => message is
        Win32.WM_CREATE or Win32.WM_SIZE or Win32.WM_SETTEXT or Win32.WM_GETTEXT or Win32.WM_GETTEXTLENGTH or
        0x0030 or 0x0031 or 0x0401 or 0x0402 or 0x0403 or 0x0404 or 0x0406 or 0x0407 or 0x0408 or
        0x0409 or 0x040A or 0x040B or 0x040C or 0x040D or 0x040E or 0x2001 or 0x2005 or 0x2006;

    internal static ulong Handle(ApiCallContext ctx, WindowManager manager, GuestWindow window,
        uint message, ulong wParam, long lParam)
    {
        var state = window.StatusBar!;
        var pointer = unchecked((ulong)lParam);
        switch (message)
        {
            case Win32.WM_CREATE:
                state.Text[0] = window.Title;
                Resize(manager, window);
                return 0;
            case Win32.WM_SIZE:
                Resize(manager, window);
                return 0;
            case 0x0030: // WM_SETFONT
                state.Font = wParam;
                Resize(manager, window);
                return 0;
            case 0x0031: // WM_GETFONT
                return state.Font;
            case 0x0404: // SB_SETPARTS
            {
                if (wParam is < 1 or > 256 || !ctx.Memory.IsReadable(pointer, wParam * 4)) return 0;
                var edges = new int[(int)wParam];
                for (var i = 0; i < edges.Length; i++)
                {
                    edges[i] = ctx.Read<int>(pointer + (ulong)i * 4);
                    if (edges[i] < -1 || (edges[i] == -1 && i != edges.Length - 1) ||
                        (i > 0 && edges[i] != -1 && edges[i] < edges[i - 1])) return 0;
                }
                state.Edges = edges;
                return 1;
            }
            case 0x0406: // SB_GETPARTS
            {
                var count = (int)Math.Min(wParam, (ulong)state.Edges.Length);
                if (pointer != 0)
                {
                    if (!ctx.Memory.IsWritable(pointer, (ulong)count * 4)) return 0;
                    for (var i = 0; i < count; i++) ctx.Write(pointer + (ulong)i * 4, state.Edges[i]);
                }
                return (ulong)state.Edges.Length;
            }
            case 0x0407: // SB_GETBORDERS
                if (!ctx.Memory.IsWritable(pointer, 12)) return 0;
                ctx.Write(pointer, 1);
                ctx.Write(pointer + 4, 1);
                ctx.Write(pointer + 8, 2);
                return 1;
            case 0x0408: // SB_SETMINHEIGHT; applied on the next WM_SIZE
                state.MinimumHeight = (int)Math.Min(wParam, 32767UL);
                return 0;
            case 0x0409: // SB_SIMPLE
                state.Simple = wParam != 0;
                return 0;
            case 0x040E: // SB_ISSIMPLE
                return state.Simple ? 1UL : 0UL;
            case 0x040A: // SB_GETRECT
            {
                if (wParam >= (ulong)state.Edges.Length || !ctx.Memory.IsWritable(pointer, 16)) return 0;
                var i = (int)wParam;
                var left = i == 0 ? 1 : state.Edges[i - 1] + 1;
                var right = state.Edges[i] == -1 ? window.Width - 1 : state.Edges[i] - 1;
                ctx.Write(pointer, new NativeRect(left, 1, Math.Max(left, right), Math.Max(1, window.Height - 1)));
                return 1;
            }
            case 0x2001: // SB_SETBKCOLOR
            {
                var previous = state.Background;
                state.Background = (uint)lParam;
                return previous;
            }
            case 0x2005: // SB_SETUNICODEFORMAT
            {
                var previous = state.Unicode;
                state.Unicode = wParam != 0;
                return previous ? 1UL : 0UL;
            }
            case 0x2006:
                return state.Unicode ? 1UL : 0UL;
        }

        var part = message is Win32.WM_SETTEXT or Win32.WM_GETTEXT or Win32.WM_GETTEXTLENGTH
            ? 0 : (int)(wParam & 0xFF);
        if (part != 255 && part >= state.Edges.Length) return 0;
        if (message is Win32.WM_SETTEXT or 0x0401 or 0x040B)
        {
            var style = message == Win32.WM_SETTEXT ? 0u : (uint)wParam & 0xFF00;
            if ((style & 0x1000) != 0)
            {
                ctx.Runtime.Trace.Warn("status bar owner-drawn parts are unsupported", ctx.Process.Id, ctx.Thread.Id);
                return 0;
            }
            var text = pointer == 0 ? string.Empty : message == 0x0401
                ? ctx.ReadAnsiString(pointer) : ctx.ReadUnicodeString(pointer);
            if (part == 255)
            {
                state.SimpleText = text;
                state.SimpleStyle = style;
            }
            else
            {
                state.Text[part] = text;
                state.Styles[part] = style;
                if (part == 0) window.Title = text;
            }
            return 1;
        }
        var value = part == 255 ? state.SimpleText : state.Text[part] ?? string.Empty;
        var flags = part == 255 ? state.SimpleStyle : state.Styles[part];
        var ansi = message is 0x0402 or 0x0403;
        var bytes = (ansi ? Encoding.Latin1 : Encoding.Unicode).GetBytes(value);
        var length = ansi ? bytes.Length : value.Length;
        if (message is Win32.WM_GETTEXT or 0x0402 or 0x040D)
        {
            var capacity = message == Win32.WM_GETTEXT ? (int)Math.Min(wParam, int.MaxValue) : length + 1;
            if (capacity <= 0 || pointer == 0) return 0;
            var count = Math.Min(length, capacity - 1);
            var size = ansi ? 1 : 2;
            if (!ctx.Memory.IsWritable(pointer, (ulong)(count + 1) * (ulong)size)) return 0;
            ctx.WriteBytes(pointer, bytes.AsSpan(0, count * size).ToArray());
            if (ansi) ctx.Write<byte>(pointer + (ulong)count, 0);
            else ctx.Write<ushort>(pointer + (ulong)count * 2, 0);
            length = count;
        }
        return ((ulong)length & 0xFFFF) | ((ulong)flags << 16);
    }

    private static void Resize(WindowManager manager, GuestWindow window)
    {
        if (!manager.GetWindowRect(window.Parent, out _, out var client)) return;
        var style = window.Style;
        var height = (style & 0x40) != 0 ? window.Height : Math.Max(22, window.StatusBar!.MinimumHeight + 2);
        manager.MoveWindow(window.Handle, (style & 0x80) != 0 ? window.X : 0,
            (style & 3) == 1 ? 0 : (style & 3) == 2 ? window.Y : Math.Max(0, client.Height - height),
            (style & 0x40) != 0 ? window.Width : client.Width, height);
    }
}
