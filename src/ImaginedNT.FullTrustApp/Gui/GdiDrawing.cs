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
    private static readonly nint HostGdi = NativeLibrary.Load(Path.Combine(Environment.SystemDirectory, "gdi32.dll"));
    private static readonly nint HostUser = NativeLibrary.Load(Path.Combine(Environment.SystemDirectory, "user32.dll"));

    [VirtualApi("win32u.dll", "NtGdiExtEscape", ApiCategory.Gui)]
    private static ulong ExtEscape(ApiCallContext c)
    {
        if (c.Arg32(3) == 0x13 && c.Arg32(4) == 0x30 && c.Arg(5) != 0 &&
            Path.GetFileName(c.Process.ImagePath).Equals("fontdrvhost.exe", StringComparison.OrdinalIgnoreCase) &&
            c.Read<uint>(c.Arg(5)) == 0)
        {
            // Win2D/GDI renders fonts directly, so no kernel font requests are queued here.
            while (!c.Thread.TerminationRequested && !c.Process.IsTerminating) Thread.Sleep(50);
            throw new GuestThreadExitException(c.Thread.TerminationExitCode);
        }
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
    [VirtualApi("gdi32.dll", "GetDeviceCaps", ApiCategory.Gui, "gdi32full!GetDeviceCaps")]
    [VirtualApi("gdi32.dll", "CreateBitmap", ApiCategory.Gui, "gdi32full!CreateBitmap")]
    [VirtualApi("gdi32.dll", "CreateDIBPatternBrushPt", ApiCategory.Gui, "gdi32full!CreateDIBPatternBrushPt")]
    [VirtualApi("gdi32.dll", "CreateHalftonePalette", ApiCategory.Gui, "gdi32full!CreateHalftonePalette")]
    [VirtualApi("gdi32.dll", "CreatePatternBrush", ApiCategory.Gui, "gdi32full!CreatePatternBrush")]
    [VirtualApi("gdi32.dll", "ExtCreateRegion", ApiCategory.Gui, "gdi32full!ExtCreateRegion")]
    [VirtualApi("gdi32.dll", "GetRegionData", ApiCategory.Gui, "gdi32full!GetRegionData")]
    [VirtualApi("gdi32.dll", "GetBkColor", ApiCategory.Gui, "gdi32full!GetBkColor")]
    [VirtualApi("gdi32.dll", "GetBkMode", ApiCategory.Gui, "gdi32full!GetBkMode")]
    [VirtualApi("gdi32.dll", "GetBrushOrgEx", ApiCategory.Gui, "gdi32full!GetBrushOrgEx")]
    [VirtualApi("gdi32.dll", "GetCurrentObject", ApiCategory.Gui, "gdi32full!GetCurrentObject")]
    [VirtualApi("gdi32.dll", "GetDCBrushColor", ApiCategory.Gui, "gdi32full!GetDCBrushColor")]
    [VirtualApi("gdi32.dll", "GetDIBits", ApiCategory.Gui, "gdi32full!GetDIBits")]
    [VirtualApi("gdi32.dll", "GetLayout", ApiCategory.Gui, "gdi32full!GetLayout")]
    [VirtualApi("gdi32.dll", "GetObjectA", ApiCategory.Gui, "gdi32full!GetObjectA")]
    [VirtualApi("gdi32.dll", "GetObjectType", ApiCategory.Gui, "gdi32full!GetObjectType")]
    [VirtualApi("gdi32.dll", "GetObjectW", ApiCategory.Gui, "gdi32full!GetObjectW")]
    [VirtualApi("gdi32.dll", "GetPixel", ApiCategory.Gui, "gdi32full!GetPixel")]
    [VirtualApi("gdi32.dll", "GetSystemPaletteEntries", ApiCategory.Gui, "gdi32full!GetSystemPaletteEntries")]
    [VirtualApi("gdi32.dll", "GetTextAlign", ApiCategory.Gui, "gdi32full!GetTextAlign")]
    [VirtualApi("gdi32.dll", "GetTextColor", ApiCategory.Gui, "gdi32full!GetTextColor")]
    [VirtualApi("gdi32.dll", "GetTextExtentExPointW", ApiCategory.Gui, "gdi32full!GetTextExtentExPointW")]
    [VirtualApi("gdi32.dll", "GetViewportExtEx", ApiCategory.Gui, "gdi32full!GetViewportExtEx")]
    [VirtualApi("gdi32.dll", "GetViewportOrgEx", ApiCategory.Gui, "gdi32full!GetViewportOrgEx")]
    [VirtualApi("gdi32.dll", "GetWindowExtEx", ApiCategory.Gui, "gdi32full!GetWindowExtEx")]
    [VirtualApi("gdi32.dll", "GetWorldTransform", ApiCategory.Gui, "gdi32full!GetWorldTransform")]
    [VirtualApi("gdi32.dll", "LPtoDP", ApiCategory.Gui, "gdi32full!LPtoDP")]
    [VirtualApi("gdi32.dll", "ModifyWorldTransform", ApiCategory.Gui, "gdi32full!ModifyWorldTransform")]
    [VirtualApi("gdi32.dll", "OffsetWindowOrgEx", ApiCategory.Gui, "gdi32full!OffsetWindowOrgEx")]
    [VirtualApi("gdi32.dll", "RealizePalette", ApiCategory.Gui, "gdi32full!RealizePalette")]
    [VirtualApi("gdi32.dll", "RectVisible", ApiCategory.Gui, "gdi32full!RectVisible")]
    [VirtualApi("gdi32.dll", "SelectPalette", ApiCategory.Gui, "gdi32full!SelectPalette")]
    [VirtualApi("gdi32.dll", "SetBrushOrgEx", ApiCategory.Gui, "gdi32full!SetBrushOrgEx")]
    [VirtualApi("gdi32.dll", "SetGraphicsMode", ApiCategory.Gui, "gdi32full!SetGraphicsMode")]
    [VirtualApi("gdi32.dll", "SetLayout", ApiCategory.Gui, "gdi32full!SetLayout")]
    [VirtualApi("gdi32.dll", "SetPixel", ApiCategory.Gui, "gdi32full!SetPixel")]
    [VirtualApi("gdi32.dll", "SetStretchBltMode", ApiCategory.Gui, "gdi32full!SetStretchBltMode")]
    [VirtualApi("gdi32.dll", "SetTextAlign", ApiCategory.Gui, "gdi32full!SetTextAlign")]
    [VirtualApi("gdi32.dll", "SetViewportOrgEx", ApiCategory.Gui, "gdi32full!SetViewportOrgEx")]
    [VirtualApi("gdi32.dll", "SetWindowOrgEx", ApiCategory.Gui, "gdi32full!SetWindowOrgEx")]
    [VirtualApi("gdi32.dll", "SetWorldTransform", ApiCategory.Gui, "gdi32full!SetWorldTransform")]
    [VirtualApi("gdi32.dll", "StretchBlt", ApiCategory.Gui, "gdi32full!StretchBlt")]
    [VirtualApi("gdi32.dll", "StretchDIBits", ApiCategory.Gui, "gdi32full!StretchDIBits")]
    [VirtualApi("gdi32.dll", "GdiAlphaBlend", ApiCategory.Gui, "gdi32full!GdiAlphaBlend")]
    [VirtualApi("gdi32.dll", "GdiGradientFill", ApiCategory.Gui, "gdi32full!GdiGradientFill")]
    [VirtualApi("gdi32.dll", "GdiTransparentBlt", ApiCategory.Gui, "gdi32full!GdiTransparentBlt")]
    [VirtualApi("gdi32.dll", "CreateDIBSection", ApiCategory.Gui, "gdi32full!CreateDIBSection")]
    [VirtualApi("gdi32.dll", "GetTextExtentPointW", ApiCategory.Gui, "gdi32full!GetTextExtentPointW")]
    [VirtualApi("gdi32.dll", "CreateRectRgn", ApiCategory.Gui, "gdi32full!CreateRectRgn")]
    [VirtualApi("gdi32.dll", "CreateRectRgnIndirect", ApiCategory.Gui, "gdi32full!CreateRectRgnIndirect")]
    [VirtualApi("gdi32.dll", "CreatePolygonRgn", ApiCategory.Gui, "gdi32full!CreatePolygonRgn")]
    [VirtualApi("gdi32.dll", "CombineRgn", ApiCategory.Gui, "gdi32full!CombineRgn")]
    [VirtualApi("gdi32.dll", "OffsetRgn", ApiCategory.Gui, "gdi32full!OffsetRgn")]
    [VirtualApi("gdi32.dll", "SetRectRgn", ApiCategory.Gui, "gdi32full!SetRectRgn")]
    [VirtualApi("gdi32.dll", "GetRgnBox", ApiCategory.Gui, "gdi32full!GetRgnBox")]
    [VirtualApi("gdi32.dll", "SelectClipRgn", ApiCategory.Gui, "gdi32full!SelectClipRgn")]
    [VirtualApi("gdi32.dll", "ExtSelectClipRgn", ApiCategory.Gui, "gdi32full!ExtSelectClipRgn")]
    [VirtualApi("gdi32.dll", "GetClipRgn", ApiCategory.Gui, "gdi32full!GetClipRgn")]
    [VirtualApi("gdi32.dll", "GetClipBox", ApiCategory.Gui, "gdi32full!GetClipBox")]
    [VirtualApi("gdi32.dll", "GetRandomRgn", ApiCategory.Gui, "gdi32full!GetRandomRgn")]
    [VirtualApi("gdi32.dll", "IntersectClipRect", ApiCategory.Gui, "gdi32full!IntersectClipRect")]
    [VirtualApi("gdi32.dll", "SaveDC", ApiCategory.Gui, "gdi32full!SaveDC")]
    [VirtualApi("gdi32.dll", "RestoreDC", ApiCategory.Gui, "gdi32full!RestoreDC")]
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
        if (!NativeLibrary.TryGetExport(ctx.Module == "user32" ? HostUser : HostGdi, ctx.Name, out var target))
        {
            ctx.SetLastError(127);
            return 0;
        }
        var call = (delegate* unmanaged<ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong>)target;
        var result = call(ctx.Arg(0), ctx.Arg(1), ctx.Arg(2), ctx.Arg(3), ctx.Arg(4),
            ctx.Arg(5), ctx.Arg(6), ctx.Arg(7), ctx.Arg(8), ctx.Arg(9), ctx.Arg(10), ctx.Arg(11), ctx.Arg(12));
        if (ctx.Name is "BitBlt" or "StretchBlt" or "GdiAlphaBlend" or "GdiGradientFill" or
            "GdiTransparentBlt" or "PolyTextOutW" or "ExtTextOutW")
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
        if (ctx.Name == "StretchDIBits" && unchecked((int)result) is not (0 or -1))
            Drawing(ctx).PresentDc(ctx.Arg(0));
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
    [VirtualApi("user32.dll", "DrawFocusRect", ApiCategory.Gui)]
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
        var dc = ctx.HandleArg(0);
        var drawn = ctx.Name == "DrawFocusRect" ? GdiNative.DrawFocusRect(dc, ref rect) : GdiNative.InvertRect(dc, ref rect);
        if (!drawn) return 0;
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
