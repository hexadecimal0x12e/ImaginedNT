using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ImaginedNT.AppShared.Gui;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.Gui;

internal sealed class GdiDrawing(WindowManager windows) : IWindowDrawing, IDisposable
{
    private sealed class SurfaceState(GdiSurface surface)
    {
        public GdiSurface Surface { get; } = surface;
        public bool Erase = true;
        public bool Invalid = true;
        public int DrawingThread = Environment.CurrentManagedThreadId;
        public Stack<int> PaintStates { get; } = new();
    }

    private readonly object _gate = new();
    private readonly Dictionary<ulong, SurfaceState> _surfaces = new();
    private bool _disposed;

    public ulong GetSystemBrush(int index) => (ulong)GdiNative.GetSysColorBrush(index);

    private SurfaceState? GetSurface(ulong hwnd)
    {
        if (_disposed) return null;
        GuiRect client;
        if (hwnd == 0) client = new(0, 0, windows.ScreenWidth, windows.ScreenHeight);
        else if (!windows.GetWindowRect(hwnd, out _, out client)) return null;
        if (!_surfaces.TryGetValue(hwnd, out var state))
        {
            state = new(new GdiSurface(client.Width, client.Height));
            _surfaces.Add(hwnd, state);
            EraseBackground(hwnd, (ulong)state.Surface.Dc);
        }
        else if (state.Surface.Width != Math.Max(1, client.Width) || state.Surface.Height != Math.Max(1, client.Height))
        {
            state.Surface.Resize(client.Width, client.Height);
            state.Erase = state.Invalid = true;
        }
        return state;
    }

    public ulong GetDC(ulong hwnd)
    {
        lock (_gate)
        {
            var state = GetSurface(hwnd);
            if (state is null) return 0;
            state.DrawingThread = Environment.CurrentManagedThreadId;
            return (ulong)state.Surface.Dc;
        }
    }

    public ulong BeginPaint(ApiCallContext ctx)
    {
        lock (_gate)
        {
            if (ctx.Arg(1) == 0) { ctx.SetLastError(87); return 0; }
            var hwnd = ctx.Arg(0);
            var state = GetSurface(hwnd);
            if (state is null) { ctx.SetLastError(1400); return 0; }
            var surface = state.Surface;
            state.DrawingThread = Environment.CurrentManagedThreadId;
            state.PaintStates.Push(GdiNative.SaveDC(surface.Dc));
            GdiNative.IntersectClipRect(surface.Dc, 0, 0, surface.Width, surface.Height);
            var erase = state.Erase;
            state.Erase = state.Invalid = false;
            var erased = !erase || WindowApis.SendCore(ctx, windows, hwnd, Win32.WM_ERASEBKGND, (ulong)surface.Dc, 0) != 0;
            ctx.Write(ctx.Arg(1), new NativePaintStruct
            {
                Hdc = (ulong)surface.Dc, Erase = erased ? 0 : 1,
                Paint = new NativeRect(0, 0, surface.Width, surface.Height)
            });
            return (ulong)surface.Dc;
        }
    }

    public bool EndPaint(ulong hwnd, ulong dc)
    {
        lock (_gate)
        {
            if (!_surfaces.TryGetValue(hwnd, out var state) || (ulong)state.Surface.Dc != dc || state.PaintStates.Count == 0) return false;
            var saved = state.PaintStates.Pop();
            if (saved != 0) GdiNative.RestoreDC(state.Surface.Dc, saved);
            state.Surface.Publish();
            return true;
        }
    }

    public bool ReleaseDC(ulong hwnd, ulong dc)
    {
        lock (_gate)
        {
            if (!_surfaces.TryGetValue(hwnd, out var state) || (ulong)state.Surface.Dc != dc) return false;
            state.Surface.Publish();
            return true;
        }
    }

    public unsafe int ScrollWindow(ApiCallContext ctx)
    {
        const uint invalidate = 0x0002, erase = 0x0004;
        var hwnd = ctx.Arg(0);
        var flags = ctx.Arg32(7);
        var region = ctx.HandleArg(5);
        var temporaryRegion = region == 0;
        int regionType;
        lock (_gate)
        {
            if (GetSurface(hwnd) is not { } state) { ctx.SetLastError(1400); return 0; }
            var surface = state.Surface;
            var client = new NativeRect(0, 0, surface.Width, surface.Height);
            if (temporaryRegion)
            {
                region = GdiNative.CreateRectRgn(0, 0, 0, 0);
                if (region == 0) { ctx.SetLastError(Marshal.GetLastPInvokeError()); return 0; }
            }
            try
            {
                var scroll = ctx.Arg(3) == 0 ? &client : (NativeRect*)ctx.Arg(3);
                var clip = ctx.Arg(4) == 0 ? &client : (NativeRect*)ctx.Arg(4);
                if (GdiNative.ScrollDC(surface.Dc, ctx.ArgInt32(1), ctx.ArgInt32(2), scroll, clip,
                    region, (NativeRect*)ctx.Arg(6)) == 0)
                {
                    ctx.SetLastError(Marshal.GetLastPInvokeError());
                    return 0;
                }
                regionType = GdiNative.GetRgnBox(region, out _);
            }
            finally
            {
                if (temporaryRegion) GdiNative.DeleteObject(region);
            }
            if (state.PaintStates.Count == 0) surface.Publish();
        }
        if (regionType > 1 && (flags & (invalidate | erase)) != 0)
        {
            Invalidate(hwnd, (flags & erase) != 0);
            windows.PostMessage(hwnd, Win32.WM_PAINT, 0, 0);
        }
        return regionType;
    }

    public bool EraseBackground(ulong hwnd, ulong dc)
    {
        if (!windows.TryGetWindow(hwnd, out var window) || window is null || window.BackgroundBrush == 0 ||
            !windows.GetWindowRect(hwnd, out _, out var client)) return false;
        var rect = new NativeRect(0, 0, client.Width, client.Height);
        var brush = window.BackgroundBrush <= 31 ? GetSystemBrush((int)window.BackgroundBrush - 1) : window.BackgroundBrush;
        return GdiNative.FillRect((nint)dc, ref rect, (nint)brush) != 0;
    }

    public void Invalidate(ulong hwnd, bool erase)
    {
        lock (_gate)
        {
            // UI invalidation must not replace a bitmap while the guest is drawing into its DC.
            if (_disposed || !_surfaces.TryGetValue(hwnd, out var state)) return;
            state.Invalid = true;
            state.Erase |= erase;
        }
    }

    public bool GetUpdateRect(ulong hwnd, out NativeRect rect)
    {
        lock (_gate)
        {
            var state = GetSurface(hwnd);
            rect = state is { Invalid: true } ? new(0, 0, state.Surface.Width, state.Surface.Height) : default;
            return state is { Invalid: true };
        }
    }

    public void Validate(ulong hwnd)
    {
        lock (_gate)
            if (_surfaces.TryGetValue(hwnd, out var state)) state.Invalid = state.Erase = false;
    }

    public void Present(ulong hwnd)
    {
        lock (_gate)
        {
            if (!_surfaces.TryGetValue(hwnd, out var state) || state.PaintStates.Count != 0) return;
            state.Surface.Publish();
        }
    }

    public GdiFrame? GetFrame(ulong hwnd)
    {
        lock (_gate) return _surfaces.GetValueOrDefault(hwnd)?.Surface.Frame;
    }

    public bool PresentDc(ulong dc)
    {
        lock (_gate)
            foreach (var state in _surfaces.Values)
                if ((ulong)state.Surface.Dc == dc)
                {
                    if (state.PaintStates.Count == 0) state.Surface.Publish();
                    return true;
                }
        return false;
    }

    public ulong WindowFromDC(ulong dc)
    {
        lock (_gate) return _surfaces.FirstOrDefault(p => (ulong)p.Value.Surface.Dc == dc).Key;
    }

    public void Flush()
    {
        lock (_gate)
            foreach (var state in _surfaces.Values)
                if (state.DrawingThread == Environment.CurrentManagedThreadId) state.Surface.Publish();
    }

    public void Prune(IReadOnlyList<WindowSnapshot> snapshots)
    {
        var handles = snapshots.Select(s => s.Handle).ToHashSet();
        lock (_gate)
            foreach (var hwnd in _surfaces.Keys.Where(h => h != 0 && !handles.Contains(h) && !windows.TryGetWindow(h, out _)).ToArray())
            {
                _surfaces[hwnd].Surface.Dispose();
                _surfaces.Remove(hwnd);
            }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            foreach (var state in _surfaces.Values) state.Surface.Dispose();
            _surfaces.Clear();
        }
    }
}

internal static class GdiApis
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, HashSet<int>> UnsupportedEscapes = new();
    private static readonly ConditionalWeakTable<ImaginedProcess, HashSet<string>> DrawFailures = new();

    [VirtualApi("win32u.dll", "NtGdiExtEscape", ApiCategory.Gui)]
    private static ulong ExtEscape(ApiCallContext c)
    {
        var escapes = UnsupportedEscapes.GetOrCreateValue(c.Runtime);
        lock (escapes)
            if (escapes.Add(c.ArgInt32(3))) c.Runtime.Trace.Warn($"GDI escape unsupported: code=0x{c.Arg32(3):X}, input={c.Arg32(4)}, output={c.Arg32(6)}", c.Process.Id, c.Thread.Id);
        c.SetLastError(50);
        return 0;
    }

    [VirtualApi("gdi32.dll", "GdiDllInitialize", ApiCategory.Gui, "gdi32full!GdiDllInitialize")]
    private static ulong GdiDllInitialize(ApiCallContext c)
    {
        if (!GuiLibrary.TryGetManager(c.Runtime, out var manager) || manager?.Drawing is null) return 0xC0000001;
        if (c.Arg32(1) == 1) c.Runtime.Trace.Info("GDI client connected to the virtual compositor", c.Process.Id, c.Thread.Id);
        return 0;
    }

    private static GdiDrawing Drawing(ApiCallContext ctx) => (GdiDrawing)GuiLibrary.GetManager(ctx.Runtime).Drawing!;

    [VirtualApi("gdi32.dll", "GetTextMetricsW", ApiCategory.Gui, "gdi32full!GetTextMetricsW")]
    [VirtualApi("gdi32.dll", "CreateFontIndirectW", ApiCategory.Gui, "gdi32full!CreateFontIndirectW")]
    [VirtualApi("gdi32.dll", "TranslateCharsetInfo", ApiCategory.Gui, "gdi32full!TranslateCharsetInfo")]
    [VirtualApi("gdi32.dll", "SetDCBrushColor", ApiCategory.Gui, "gdi32full!SetDCBrushColor")]
    [VirtualApi("gdi32.dll", "GetStockObject", ApiCategory.Gui, "gdi32full!GetStockObject")]
    [VirtualApi("gdi32.dll", "SelectObject", ApiCategory.Gui, "gdi32full!SelectObject")]
    [VirtualApi("gdi32.dll", "DeleteDC", ApiCategory.Gui, "gdi32full!DeleteDC")]
    [VirtualApi("gdi32.dll", "CreateCompatibleDC", ApiCategory.Gui, "gdi32full!CreateCompatibleDC")]
    [VirtualApi("gdi32.dll", "SetBkColor", ApiCategory.Gui, "gdi32full!SetBkColor")]
    [VirtualApi("gdi32.dll", "PatBlt", ApiCategory.Gui, "gdi32full!PatBlt")]
    [VirtualApi("gdi32.dll", "CreateSolidBrush", ApiCategory.Gui, "gdi32full!CreateSolidBrush")]
    [VirtualApi("gdi32.dll", "CreatePen", ApiCategory.Gui, "gdi32full!CreatePen")]
    [VirtualApi("gdi32.dll", "Rectangle", ApiCategory.Gui, "gdi32full!Rectangle")]
    [VirtualApi("gdi32.dll", "Ellipse", ApiCategory.Gui, "gdi32full!Ellipse")]
    [VirtualApi("gdi32.dll", "MoveToEx", ApiCategory.Gui, "gdi32full!MoveToEx")]
    [VirtualApi("gdi32.dll", "LineTo", ApiCategory.Gui, "gdi32full!LineTo")]
    [VirtualApi("gdi32.dll", "CreateCompatibleBitmap", ApiCategory.Gui, "gdi32full!CreateCompatibleBitmap")]
    [VirtualApi("gdi32.dll", "BitBlt", ApiCategory.Gui, "gdi32full!BitBlt")]
    [VirtualApi("gdi32.dll", "GetCharABCWidthsW", ApiCategory.Gui, "gdi32full!GetCharABCWidthsW")]
    [VirtualApi("gdi32.dll", "SetTextColor", ApiCategory.Gui, "gdi32full!SetTextColor")]
    [VirtualApi("gdi32.dll", "SetBkMode", ApiCategory.Gui, "gdi32full!SetBkMode")]
    [VirtualApi("gdi32.dll", "TextOutW", ApiCategory.Gui, "gdi32full!TextOutW")]
    [VirtualApi("user32.dll", "DrawTextW", ApiCategory.Gui)]
    [VirtualApi("gdi32.dll", "GetTextFaceW", ApiCategory.Gui, "gdi32full!GetTextFaceW")]
    [VirtualApi("gdi32.dll", "GetTextExtentPoint32W", ApiCategory.Gui, "gdi32full!GetTextExtentPoint32W")]
    [VirtualApi("gdi32.dll", "PolyTextOutW", ApiCategory.Gui, "gdi32full!PolyTextOutW")]
    [VirtualApi("gdi32.dll", "ExtTextOutW", ApiCategory.Gui, "gdi32full!ExtTextOutW")]
    [VirtualApi("gdi32.dll", "GetCharWidth32W", ApiCategory.Gui, "gdi32full!GetCharWidth32W")]
    [VirtualApi("gdi32.dll", "DeleteObject", ApiCategory.Gui, "gdi32full!DeleteObject")]
    private static unsafe ulong CallGdi(ApiCallContext ctx)
    {
        // GetDC lends out the compositor's window DC. Only the surface owns its lifetime.
        if ((ctx.Name is "DeleteDC" or "DeleteObject") && Drawing(ctx).PresentDc(ctx.Arg(0)))
            return 1;

        // The compositor returns native HDCs. Use the same GDI instance for their operations.
        var target = ctx.Runtime.NativeApis.Resolve(ctx.Module == "user32" ? "user32.dll" : "gdi32.dll", ctx.Name, null, out _);
        if (target == 0)
        {
            ctx.SetLastError(127);
            return 0;
        }
        var call = (delegate* unmanaged<ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong>)target;
        var result = call(ctx.Arg(0), ctx.Arg(1), ctx.Arg(2), ctx.Arg(3), ctx.Arg(4),
            ctx.Arg(5), ctx.Arg(6), ctx.Arg(7), ctx.Arg(8));
        if (ctx.Name is "BitBlt" or "PolyTextOutW" or "ExtTextOutW")
        {
            if ((uint)result != 0) Drawing(ctx).PresentDc(ctx.Arg(0));
            else
            {
                var error = ctx.LastError;
                var failures = DrawFailures.GetOrCreateValue(ctx.Process);
                lock (failures)
                    if (failures.Add(ctx.Name))
                        ctx.Runtime.Trace.Warn($"{ctx.Name} failed: dc=0x{ctx.Arg(0):X}, error={error}", ctx.Process.Id, ctx.Thread.Id);
            }
        }
        return result;
    }

    [VirtualApi("user32.dll", "GetDC", ApiCategory.Gui)]
    private static ulong GetDC(ApiCallContext ctx)
    {
        try
        {
            var dc = Drawing(ctx).GetDC(ctx.Arg(0));
            if (dc == 0) ctx.SetLastError(1400);
            return dc;
        }
        catch (Win32Exception ex)
        {
            ctx.Runtime.Trace.Error($"GetDC failed: {ex}", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(ex.NativeErrorCode);
            return 0;
        }
    }

    [VirtualApi("user32.dll", "GetDCEx", ApiCategory.Gui)]
    private static ulong GetDCEx(ApiCallContext ctx)
    {
        if (ctx.Arg(1) != 0 || (ctx.Arg32(2) & (1 | 0x40 | 0x80)) != 0)
        {
            ctx.SetLastError(50);
            return 0;
        }
        return GetDC(ctx);
    }

    [VirtualApi("user32.dll", "BeginPaint", ApiCategory.Gui)]
    private static ulong BeginPaint(ApiCallContext ctx) => Drawing(ctx).BeginPaint(ctx);

    [VirtualApi("user32.dll", "FillRect", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "InvertRect", ApiCategory.Gui)]
    private static ulong FillRect(ApiCallContext ctx)
    {
        if (!ctx.Memory.IsReadable(ctx.Arg(1), 16))
        {
            ctx.SetLastError(87);
            return 0;
        }
        var rect = ctx.Read<NativeRect>(ctx.Arg(1));
        if (ctx.Name == "FillRect")
            return (ulong)GdiNative.FillRect(ctx.HandleArg(0), ref rect, ctx.HandleArg(2));
        if (!GdiNative.InvertRect(ctx.HandleArg(0), ref rect)) return 0;
        Drawing(ctx).PresentDc(ctx.Arg(0));
        return 1;
    }

    [VirtualApi("user32.dll", "EndPaint", ApiCategory.Gui)]
    private static ulong EndPaint(ApiCallContext ctx) => ctx.Arg(1) != 0 &&
        Drawing(ctx).EndPaint(ctx.Arg(0), ctx.Read<NativePaintStruct>(ctx.Arg(1)).Hdc) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "ReleaseDC", ApiCategory.Gui)]
    private static ulong ReleaseDC(ApiCallContext ctx) => Drawing(ctx).ReleaseDC(ctx.Arg(0), ctx.Arg(1)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "ScrollDC", ApiCategory.Gui)]
    private static unsafe ulong ScrollDC(ApiCallContext ctx)
    {
        if (!ValidateScrollRects(ctx)) return 0;
        if (GdiNative.ScrollDC(ctx.HandleArg(0), ctx.ArgInt32(1), ctx.ArgInt32(2),
            (NativeRect*)ctx.Arg(3), (NativeRect*)ctx.Arg(4), ctx.HandleArg(5), (NativeRect*)ctx.Arg(6)) == 0)
        {
            ctx.SetLastError(Marshal.GetLastPInvokeError());
            return 0;
        }
        Drawing(ctx).PresentDc(ctx.Arg(0));
        return 1;
    }

    [VirtualApi("user32.dll", "ScrollWindowEx", ApiCategory.Gui)]
    private static ulong ScrollWindowEx(ApiCallContext ctx)
    {
        var manager = GuiLibrary.GetManager(ctx.Runtime);
        if (!manager.TryGetWindow(ctx.Arg(0), out var window) || window is null || window.Desktop != ctx.Thread.Desktop)
        {
            ctx.SetLastError(1400);
            return 0;
        }
        return ValidateScrollRects(ctx) ? (ulong)Drawing(ctx).ScrollWindow(ctx) : 0;
    }

    private static bool ValidateScrollRects(ApiCallContext ctx)
    {
        if ((ctx.Arg(3) == 0 || ctx.Memory.IsReadable(ctx.Arg(3), 16)) &&
            (ctx.Arg(4) == 0 || ctx.Memory.IsReadable(ctx.Arg(4), 16)) &&
            (ctx.Arg(6) == 0 || ctx.Memory.IsWritable(ctx.Arg(6), 16))) return true;
        ctx.SetLastError(998);
        return false;
    }

    [VirtualApi("user32.dll", "WindowFromDC", ApiCategory.Gui)]
    private static ulong WindowFromDC(ApiCallContext ctx) => Drawing(ctx).WindowFromDC(ctx.Arg(0));

    [VirtualApi("user32.dll", "GetUpdateRect", ApiCategory.Gui)]
    private static ulong GetUpdateRect(ApiCallContext ctx)
    {
        var invalid = Drawing(ctx).GetUpdateRect(ctx.Arg(0), out var rect);
        if (ctx.Arg(1) != 0) ctx.Write(ctx.Arg(1), rect);
        return invalid ? 1UL : 0UL;
    }

    [VirtualApi("gdi32.dll", "GdiFlush", ApiCategory.Gui, "gdi32full!GdiFlush")]
    private static ulong Flush(ApiCallContext ctx)
    {
        var result = GdiNative.GdiFlush();
        Drawing(ctx).Flush();
        return result ? 1UL : 0UL;
    }
}
