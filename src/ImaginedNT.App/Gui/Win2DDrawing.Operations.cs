using System.Runtime.CompilerServices;
using System.Text;
using ImaginedNT.AppShared.Gui;
using ImaginedNT.Core.Runtime;
using Microsoft.Graphics.Canvas;
using Microsoft.Graphics.Canvas.Text;
using Windows.Foundation;
using Windows.Graphics.DirectX;
using Windows.UI;
using Windows.UI.Text;

namespace ImaginedNT.App.Gui;

internal sealed partial class Win2DDrawing
{
    private const ulong StockBase = 0x100;
    private const ulong SystemBrushBase = 0x200;
    private ulong _nextHandle = 0x10000;
    private ulong NextHandle() => ++_nextHandle;
    private readonly Dictionary<ulong, Win2DSurface> _memoryDcs = [];
    private readonly Dictionary<ulong, object> _objects = [];
    private readonly ConditionalWeakTable<ImaginedProcess, HashSet<string>> _unsupported = new();

    private sealed record Brush(Color Color);
    private sealed record Pen(Color Color, float Width);
    private sealed record Font(string Face, float Size, ushort Weight, bool Italic);
    private sealed record Region(Rect Bounds);
    private sealed record Dib(CanvasRenderTarget Bitmap, ImaginedProcess Process, ulong Address, bool BottomUp)
    {
        public byte[] CopyRows(byte[] bytes)
        {
            int width = (int)Bitmap.SizeInPixels.Width, height = (int)Bitmap.SizeInPixels.Height;
            if (BottomUp)
            {
                var flipped = new byte[bytes.Length];
                for (int y = 0; y < height; y++)
                    Buffer.BlockCopy(bytes, y * width * 4, flipped, (height - y - 1) * width * 4, width * 4);
                bytes = flipped;
            }
            for (int i = 3; i < bytes.Length; i += 4) bytes[i] = 255;
            return bytes;
        }

        public void Load()
        {
            var length = (int)Bitmap.SizeInPixels.Width * (int)Bitmap.SizeInPixels.Height * 4;
            Bitmap.SetPixelBytes(CopyRows(Process.Memory.ReadBytes(Address, length)));
        }

        public void Store() => Process.Memory.WriteBytes(Address, CopyRows(Bitmap.GetPixelBytes()));
        public void Delete()
        {
            Bitmap.Dispose();
            Process.Heap.Free(Address);
        }
    }

    private ulong AddObject(object value)
    {
        var handle = NextHandle();
        _objects.Add(handle, value);
        return handle;
    }

    private void DisposeObjects()
    {
        foreach (var dc in _memoryDcs.Values) dc.Dispose();
        foreach (var bitmap in _objects.Values.OfType<CanvasRenderTarget>()) bitmap.Dispose();
        foreach (var dib in _objects.Values.OfType<Dib>()) dib.Bitmap.Dispose();
        _memoryDcs.Clear();
        _objects.Clear();
    }

    private Win2DSurface? FindDc(ulong handle) => _memoryDcs.GetValueOrDefault(handle) ??
        _surfaces.Values.FirstOrDefault(state => state.Surface.Dc == handle)?.Surface;
    private Dib? SelectedDib(Win2DSurface dc) => _objects.GetValueOrDefault(dc.Current.Bitmap) as Dib;
    private CanvasRenderTarget? SelectedBitmap(Win2DSurface dc) =>
        SelectedDib(dc)?.Bitmap ?? _objects.GetValueOrDefault(dc.Current.Bitmap) as CanvasRenderTarget;
    private CanvasRenderTarget Target(Win2DSurface dc) => SelectedBitmap(dc) ?? dc.Target;
    private static Color ColorRef(uint value) => Color.FromArgb(255, (byte)value, (byte)(value >> 8), (byte)(value >> 16));
    private static uint ColorRef(Color value) => (uint)(value.R | value.G << 8 | value.B << 16);
    private Color SystemColor(ulong index) => ColorRef(windows.GetSysColorRef((int)index));

    private Color? BrushColor(ulong id, Win2DSurface dc) => _objects.GetValueOrDefault(id) switch
    {
        Brush brush => brush.Color,
        _ when id >= SystemBrushBase && id < SystemBrushBase + 32 => SystemColor(id - SystemBrushBase),
        _ => (id - StockBase) switch
        {
            1 => Colors.White, 2 => Colors.LightGray, 3 => Colors.Gray, 4 => Colors.DarkGray, 5 => Colors.Black,
            19 => ColorRef(dc.Current.BrushColor), _ => null
        }
    };

    private Pen? GetPen(Win2DSurface dc) => _objects.GetValueOrDefault(dc.Current.Pen) as Pen ?? ((dc.Current.Pen - StockBase) switch
    {
        7 => new(Colors.White, 1), 8 => new(Colors.Black, 1), 20 => new(ColorRef(dc.Current.PenColor), 1), _ => null
    });

    private bool Fill(ulong handle, NativeRect rect, ulong brush) => DrawRect(handle, rect, brush, "FillRect");

    public bool DrawRect(ulong handle, NativeRect rect, ulong brush, string operation)
    {
        lock (_gate)
        {
            if (FindDc(handle) is not { } dc) return false;
            var r = Win2DSurface.Rect(rect);
            if (operation == "FillRect")
            {
                if (brush is >= 1 and <= 32) brush = GetSystemBrush((int)brush - 1);
                if (BrushColor(brush, dc) is not { } color) return false;
                dc.Draw(ds => ds.FillRectangle(r, color), SelectedBitmap(dc));
            }
            else if (operation == "DrawFocusRect")
            {
                var style = new Microsoft.Graphics.Canvas.Geometry.CanvasStrokeStyle
                {
                    DashStyle = Microsoft.Graphics.Canvas.Geometry.CanvasDashStyle.Dot
                };
                using (style) dc.Draw(ds => ds.DrawRectangle(r, Colors.Black, 1, style), SelectedBitmap(dc));
                PresentDc(handle);
            }
            else
            {
                var target = Target(dc);
                var bounds = Intersect(r, new Rect(0, 0, target.SizeInPixels.Width, target.SizeInPixels.Height));
                if (bounds.Width <= 0 || bounds.Height <= 0) return true;
                int x = (int)bounds.X, y = (int)bounds.Y, w = (int)bounds.Width, h = (int)bounds.Height;
                var bytes = target.GetPixelBytes(x, y, w, h);
                for (int i = 0; i < bytes.Length; i += 4)
                {
                    bytes[i] ^= 255;
                    bytes[i + 1] ^= 255;
                    bytes[i + 2] ^= 255;
                    bytes[i + 3] = 255;
                }
                using var image = CanvasBitmap.CreateFromBytes(target, bytes, w, h, DirectXPixelFormat.B8G8R8A8UIntNormalized);
                dc.Draw(ds => ds.DrawImage(image, x, y), SelectedBitmap(dc));
                PresentDc(handle);
            }
            return true;
        }
    }

    private static Rect Intersect(Rect a, Rect b)
    {
        var x = Math.Max(a.X, b.X);
        var y = Math.Max(a.Y, b.Y);
        return new(x, y, Math.Max(0, Math.Min(a.Right, b.Right) - x), Math.Max(0, Math.Min(a.Bottom, b.Bottom) - y));
    }

    private static NativeRect Native(Rect r) => new((int)r.X, (int)r.Y, (int)r.Right, (int)r.Bottom);
    private static Rect Box(int x, int y, int w, int h) => new(x, y, Math.Max(0, w), Math.Max(0, h));

    private void Blit(Win2DSurface dest, Rect destination, CanvasBitmap source, Rect sourceRect, float opacity = 1,
        CanvasBlend blend = CanvasBlend.Copy)
    {
        var dib = SelectedDib(dest);
        dib?.Load();
        CanvasBitmap? copy = null;
        if (ReferenceEquals(Target(dest), source))
            copy = CanvasBitmap.CreateFromBytes(source.Device, source.GetPixelBytes(), (int)source.SizeInPixels.Width,
                (int)source.SizeInPixels.Height, source.Format);
        using (copy)
            dest.Draw(ds =>
            {
                ds.Blend = blend;
                ds.DrawImage(copy ?? source, destination, sourceRect, opacity, CanvasImageInterpolation.NearestNeighbor);
            }, SelectedBitmap(dest));
        dib?.Store();
    }

    private int Scroll(Win2DSurface dc, ApiCallContext c, int firstRect)
    {
        var target = Target(dc);
        var bounds = new Rect(0, 0, target.SizeInPixels.Width, target.SizeInPixels.Height);
        var scroll = c.Arg(firstRect) == 0 ? bounds : Intersect(bounds, Win2DSurface.Rect(c.Read<NativeRect>(c.Arg(firstRect))));
        var clip = c.Arg(firstRect + 1) == 0 ? bounds : Intersect(bounds, Win2DSurface.Rect(c.Read<NativeRect>(c.Arg(firstRect + 1))));
        var dx = c.ArgInt32(1);
        var dy = c.ArgInt32(2);
        var affected = Intersect(scroll, clip);
        var moved = Intersect(affected, new Rect(scroll.X + dx, scroll.Y + dy, scroll.Width, scroll.Height));
        if (moved.Width > 0 && moved.Height > 0 && (dx != 0 || dy != 0))
            Blit(dc, moved, target, new Rect(moved.X - dx, moved.Y - dy, moved.Width, moved.Height));
        var update = moved.Width == affected.Width && moved.Height == affected.Height ? default : affected;
        if (moved.Width > 0 && moved.Height > 0)
        {
            if (moved.Width == affected.Width && dy != 0)
                update = new(affected.X, dy > 0 ? affected.Y : moved.Bottom, affected.Width, affected.Height - moved.Height);
            else if (moved.Height == affected.Height && dx != 0)
                update = new(dx > 0 ? affected.X : moved.Right, affected.Y, affected.Width - moved.Width, affected.Height);
        }
        if (c.Arg(firstRect + 2) != 0) _objects[c.Arg(firstRect + 2)] = new Region(update);
        if (c.Arg(firstRect + 3) != 0) c.Write(c.Arg(firstRect + 3), Native(update));
        return update.Width == 0 || update.Height == 0 ? 1 : dx != 0 && dy != 0 ? 3 : 2;
    }

    public bool ScrollDc(ApiCallContext c)
    {
        lock (_gate)
        {
            if (FindDc(c.Arg(0)) is not { } dc) return false;
            Scroll(dc, c, 3);
            PresentDc(dc.Dc);
            return true;
        }
    }

    public ulong Call(ApiCallContext c)
    {
        lock (_gate)
        {
            if (_disposed) return 0;
            try { return Dispatch(c); }
            catch (Exception ex) when (ex is ArgumentException or OverflowException or System.Runtime.InteropServices.COMException)
            {
                c.Runtime.Trace.Error($"Win2D {c.Name}: {ex}", c.Process.Id, c.Thread.Id);
                c.SetLastError(87);
                return 0;
            }
        }
    }

    private ulong Dispatch(ApiCallContext c)
    {
        var h = c.Arg(0);
        int A(int i) => c.ArgInt32(i);
        switch (c.Name)
        {
            case "CreateSolidBrush": return AddObject(new Brush(ColorRef(c.Arg32(0))));
            case "CreatePen": return AddObject(new Pen(ColorRef(c.Arg32(2)), A(0) == 5 ? 0 : Math.Max(1, A(1))));
            case "CreateFontIndirectW":
                return AddObject(new Font(c.ReadUnicodeString(h + 28), Math.Max(1, Math.Abs(c.Read<int>(h))),
                (ushort)(c.Read<int>(h + 16) == 0 ? 400 : Math.Clamp(c.Read<int>(h + 16), 1, 999)), c.Read<byte>(h + 20) != 0));
            case "CreateCompatibleDC":
                var dc = new Win2DSurface(NextHandle(), 1, 1);
                _memoryDcs.Add(dc.Dc, dc);
                return dc.Dc;
            case "DeleteDC":
                if (!_memoryDcs.Remove(h, out var deleted)) return PresentDc(h) ? 1UL : 0;
                deleted.Dispose();
                return 1;
            case "DeleteObject":
                if (!_objects.Remove(h, out var obj)) return h is >= StockBase + 1 and <= StockBase + 20 ? 1UL : 0;
                if (obj is Dib dib) dib.Delete();
                else (obj as IDisposable)?.Dispose();
                return 1;
            case "GetStockObject": return A(0) is >= 0 and <= 19 ? h + StockBase + 1 : 0;
            case "CreateDIBSection": return CreateDib(c);
            case "CreateCompatibleBitmap": return NewBitmap(A(1), A(2));
            case "CreateBitmap":
                if (c.Arg(4) != 0) return Unsupported(c);
                return NewBitmap(A(0), A(1));
            case "CreateRectRgn": return AddObject(new Region(Win2DSurface.Rect(new NativeRect(A(0), A(1), A(2), A(3)))));
            case "CreateRectRgnIndirect": return AddObject(new Region(Win2DSurface.Rect(c.Read<NativeRect>(h))));
            case "OffsetRgn":
                if (_objects.GetValueOrDefault(h) is not Region offset) return 0;
                var shifted = new Rect(offset.Bounds.X + A(1), offset.Bounds.Y + A(2), offset.Bounds.Width, offset.Bounds.Height);
                _objects[h] = new Region(shifted);
                return RegionType(shifted);
            case "CombineRgn":
                if (_objects.GetValueOrDefault(h) is not Region || _objects.GetValueOrDefault(c.Arg(1)) is not Region first)
                    return 0;
                if (A(3) == 5)
                {
                    _objects[h] = first;
                    return RegionType(first.Bounds);
                }
                if (A(3) != 1 || _objects.GetValueOrDefault(c.Arg(2)) is not Region second) return Unsupported(c);
                var overlap = Intersect(first.Bounds, second.Bounds);
                _objects[h] = new Region(overlap);
                return RegionType(overlap);
            case "SetRectRgn":
                if (_objects.GetValueOrDefault(h) is not Region) return 0;
                _objects[h] = new Region(Win2DSurface.Rect(new NativeRect(A(1), A(2), A(3), A(4))));
                return 1;
            case "GetRgnBox":
                if (_objects.GetValueOrDefault(h) is not Region region) return 0;
                c.Write(c.Arg(1), Native(region.Bounds));
                return RegionType(region.Bounds);
        }

        if (FindDc(h) is not { } surface) return Unsupported(c);
        var s = surface.Current;
        var bitmap = SelectedBitmap(surface);
        var target = bitmap ?? surface.Target;
        void Draw(Action<CanvasDrawingSession> draw)
        {
            var dib = SelectedDib(surface);
            dib?.Load();
            surface.Draw(draw, bitmap);
            dib?.Store();
        }
        switch (c.Name)
        {
            case "SelectObject":
                var selected = c.Arg(1);
                if (_objects.GetValueOrDefault(selected) is Brush || (selected - StockBase) is >= 1 and <= 6 or 19 ||
                    selected >= SystemBrushBase && selected < SystemBrushBase + 32)
                {
                    surface.Current = s with { Brush = selected };
                    return s.Brush;
                }
                if (_objects.GetValueOrDefault(selected) is Pen || (selected - StockBase) is >= 7 and <= 9 or 20)
                {
                    surface.Current = s with { Pen = selected };
                    return s.Pen;
                }
                if (_objects.GetValueOrDefault(selected) is Font || (selected - StockBase) is >= 11 and <= 18)
                {
                    surface.Current = s with { Font = selected };
                    return s.Font;
                }
                if (_memoryDcs.ContainsKey(h) &&
                    (_objects.GetValueOrDefault(selected) is CanvasRenderTarget or Dib || selected == StockBase + 10))
                {
                    surface.Current = s with { Bitmap = selected == StockBase + 10 ? 0 : selected };
                    return s.Bitmap == 0 ? StockBase + 10 : s.Bitmap;
                }
                return 0;
            case "SaveDC": return (ulong)surface.Save();
            case "RestoreDC": return surface.Restore(A(1)) ? 1UL : 0;
            case "GetBkColor": return s.Background;
            case "SetBkColor": surface.Current = s with { Background = c.Arg32(1) }; return s.Background;
            case "GetTextColor": return s.Text;
            case "SetTextColor": surface.Current = s with { Text = c.Arg32(1) }; return s.Text;
            case "GetBkMode": return (ulong)s.BackgroundMode;
            case "SetBkMode": surface.Current = s with { BackgroundMode = A(1) }; return (ulong)s.BackgroundMode;
            case "GetDCBrushColor": return s.BrushColor;
            case "SetDCBrushColor": surface.Current = s with { BrushColor = c.Arg32(1) }; return s.BrushColor;
            case "IntersectClipRect":
                var clip = Win2DSurface.Rect(new NativeRect(A(1), A(2), A(3), A(4)));
                surface.Current = s with { Clip = s.Clip is { } old ? Intersect(old, clip) : clip };
                return RegionType(surface.Current.Clip.Value);
            case "SelectClipRgn":
                if (c.Arg(1) == 0) { surface.Current = s with { Clip = null }; return 2; }
                if (_objects.GetValueOrDefault(c.Arg(1)) is not Region r) return 0;
                surface.Current = s with { Clip = r.Bounds };
                return RegionType(r.Bounds);
            case "GetClipBox":
                var bounds = s.Clip ?? new Rect(0, 0, target.SizeInPixels.Width, target.SizeInPixels.Height);
                c.Write(c.Arg(1), Native(bounds));
                return RegionType(bounds);
            case "SetViewportOrgEx":
            case "SetWindowOrgEx":
                var sign = c.Name == "SetViewportOrgEx" ? 1 : -1;
                if (c.Arg(3) != 0) c.Write(c.Arg(3), (s.OriginX * sign, s.OriginY * sign));
                surface.Current = s with { OriginX = A(1) * sign, OriginY = A(2) * sign };
                return 1;
            case "MoveToEx":
                if (c.Arg(3) != 0) c.Write(c.Arg(3), (s.X, s.Y));
                surface.Current = s with { X = A(1), Y = A(2) };
                return 1;
            case "LineTo":
                if (GetPen(surface) is { Width: > 0 } line)
                    Draw(ds => ds.DrawLine(s.X, s.Y, A(1), A(2), line.Color, line.Width));
                surface.Current = s with { X = A(1), Y = A(2) };
                return 1;
            case "Rectangle":
            case "Ellipse":
                var rect = Win2DSurface.Rect(new NativeRect(A(1), A(2), A(3), A(4)));
                Draw(ds =>
                {
                    float rx = (float)rect.Width / 2, ry = (float)rect.Height / 2;
                    float x = (float)rect.X + rx, y = (float)rect.Y + ry;
                    if (BrushColor(s.Brush, surface) is { } brush)
                    {
                        if (c.Name == "Rectangle") ds.FillRectangle(rect, brush);
                        else ds.FillEllipse(x, y, rx, ry, brush);
                    }
                    if (GetPen(surface) is { Width: > 0 } pen)
                    {
                        if (c.Name == "Rectangle") ds.DrawRectangle(rect, pen.Color, pen.Width);
                        else ds.DrawEllipse(x, y, rx, ry, pen.Color, pen.Width);
                    }
                });
                return 1;
            case "PatBlt":
                var color = c.Arg32(5) switch
                {
                    0x00000042 => Colors.Black, 0x00ff0062 => Colors.White,
                    0x00f00021 => BrushColor(s.Brush, surface), _ => null
                };
                if (color is not { } pat) return Unsupported(c);
                Draw(ds => ds.FillRectangle(Box(A(1), A(2), A(3), A(4)), pat));
                return 1;
            case "BitBlt":
            case "StretchBlt":
            case "GdiAlphaBlend":
                if (FindDc(c.Arg(5)) is not { } source) return 0;
                bool bit = c.Name == "BitBlt", alpha = c.Name == "GdiAlphaBlend";
                if (!alpha && c.Arg32(bit ? 8 : 10) != 0x00cc0020) return Unsupported(c);
                if (!ReferenceEquals(source, surface)) SelectedDib(source)?.Load();
                Blit(surface, Box(A(1), A(2), A(3), A(4)),
                    Target(source), Box(A(6), A(7), A(bit ? 3 : 8), A(bit ? 4 : 9)),
                    alpha ? ((c.Arg32(10) >> 16) & 255) / 255f : 1, alpha ? CanvasBlend.SourceOver : CanvasBlend.Copy);
                PresentDc(h);
                return 1;
            case "StretchDIBits":
                return StretchDib(c, surface);
            case "SetPixel":
                var pixel = c.Arg32(3);
                Draw(ds => ds.FillRectangle(A(1), A(2), 1, 1, ColorRef(pixel)));
                return pixel;
            case "GetPixel":
                if (A(1) < 0 || A(2) < 0 || A(1) >= target.SizeInPixels.Width || A(2) >= target.SizeInPixels.Height)
                    return uint.MaxValue;
                SelectedDib(surface)?.Load();
                return ColorRef(target.GetPixelColors(A(1), A(2), 1, 1)[0]);
            case "GetDeviceCaps":
                return A(1) switch
                {
                    2 => 1, 8 or 118 => (ulong)windows.ScreenWidth, 10 or 117 => (ulong)windows.ScreenHeight,
                    12 => 32, 14 => 1, 38 => 1, 88 or 90 => 96, _ => 0
                };
            case "GetCurrentObject":
                return A(1) switch { 1 => s.Pen, 2 => s.Brush, 6 => s.Font, 7 => s.Bitmap, _ => 0 };
            case "TextOutW":
            case "ExtTextOutW":
            case "DrawTextW":
            case "PolyTextOutW":
                return PolyText(c, surface);
            case "GetTextExtentExPointW":
            case "GetTextExtentPoint32W":
            case "GetTextExtentPointW":
            case "GetTextFaceW":
            case "GetTextMetricsW":
                return Text(c, surface);
            default: return Unsupported(c);
        }
    }

    private ulong CreateDib(ApiCallContext c)
    {
        var header = c.Arg(1);
        if (c.Arg(4) != 0 || c.Arg32(2) != 0 || !c.Memory.IsReadable(header, 40) ||
            !c.Memory.IsWritable(c.Arg(3), 8) || c.Read<uint>(header) < 40 ||
            c.Read<ushort>(header + 14) != 32 || c.Read<uint>(header + 16) != 0)
            return Unsupported(c);
        int w = c.Read<int>(header + 4), signedHeight = c.Read<int>(header + 8);
        if (w is < 1 or > 8192 || signedHeight is < -8192 or 0 or > 8192) return 0;
        int h = Math.Abs(signedHeight);
        var bitmap = new CanvasRenderTarget(CanvasDevice.GetSharedDevice(), w, h, 96);
        ulong address = 0;
        try
        {
            address = c.Process.Heap.Allocate((ulong)(w * h * 4), zero: true);
            if (address == 0) return 0;
            c.Write(c.Arg(3), address);
            return AddObject(new Dib(bitmap, c.Process, address, signedHeight > 0));
        }
        finally
        {
            if (address == 0) bitmap.Dispose();
        }
    }

    private ulong StretchDib(ApiCallContext c, Win2DSurface surface)
    {
        var header = c.Arg(10);
        if (c.Arg32(12) != 0x00cc0020 || c.Arg32(11) != 0 ||
            !c.Memory.IsReadable(header, 40) || c.Read<uint>(header) < 40 || c.Read<uint>(header + 16) != 0)
            return Unsupported(c);
        int width = c.Read<int>(header + 4), signedHeight = c.Read<int>(header + 8);
        int bpp = c.Read<ushort>(header + 14);
        if (width is < 1 or > 8192 || signedHeight is < -8192 or 0 or > 8192 || bpp is not (24 or 32))
            return Unsupported(c);
        int height = Math.Abs(signedHeight), stride = (width * (bpp / 8) + 3) & ~3;
        if (!c.Memory.IsReadable(c.Arg(9), (ulong)(stride * height))) return 0;
        var source = c.ReadBytes(c.Arg(9), stride * height);
        var pixels = new byte[width * height * 4];
        for (var y = 0; y < height; y++)
        {
            int input = (signedHeight > 0 ? height - y - 1 : y) * stride;
            int output = y * width * 4;
            for (var x = 0; x < width; x++, input += bpp / 8, output += 4)
            {
                pixels[output] = source[input];
                pixels[output + 1] = source[input + 1];
                pixels[output + 2] = source[input + 2];
                pixels[output + 3] = 255;
            }
        }
        using var bitmap = CanvasBitmap.CreateFromBytes(Target(surface), pixels, width, height,
            DirectXPixelFormat.B8G8R8A8UIntNormalized);
        int srcHeight = c.ArgInt32(8), srcY = c.ArgInt32(6);
        if (srcHeight <= 0 || c.ArgInt32(7) <= 0 || c.ArgInt32(3) <= 0 || c.ArgInt32(4) <= 0)
            return Unsupported(c);
        Blit(surface, Box(c.ArgInt32(1), c.ArgInt32(2), c.ArgInt32(3), c.ArgInt32(4)), bitmap,
            Box(c.ArgInt32(5), signedHeight > 0 ? height - srcY - srcHeight : srcY, c.ArgInt32(7), srcHeight));
        PresentDc(surface.Dc);
        return (ulong)srcHeight;
    }

    private static ulong RegionType(Rect r) => r.Width == 0 || r.Height == 0 ? 1UL : 2UL;

    private ulong NewBitmap(int w, int h)
    {
        if (w is < 1 or > 16384 || h is < 1 or > 16384) return 0;
        var bitmap = new CanvasRenderTarget(CanvasDevice.GetSharedDevice(), w, h, 96);
        using (var ds = bitmap.CreateDrawingSession()) ds.Clear(Colors.Black);
        return AddObject(bitmap);
    }

    private ulong Unsupported(ApiCallContext c)
    {
        if (_unsupported.GetOrCreateValue(c.Process).Add(c.Name))
            c.Runtime.Trace.Warn($"Win2D: unsupported {c.Name}", c.Process.Id, c.Thread.Id);
        c.SetLastError(50);
        return 0;
    }

    private ulong PolyText(ApiCallContext c, Win2DSurface dc)
    {
        const int entrySize = 56;
        var count = c.ArgInt32(2);
        if (count < 0 || count > 4096 || count != 0 && !c.Memory.IsReadable(c.Arg(1), (ulong)(count * entrySize)))
            return 0;
        for (int i = 0; i < count; i++)
        {
            var entry = c.Arg(1) + (ulong)(i * entrySize);
            var text = new ApiCallContext(c.Process, c.Thread, c.Module, "ExtTextOutW", c.ApiId, c.ReturnAddress,
                [c.Arg(0), c.Read<uint>(entry), c.Read<uint>(entry + 4), c.Read<uint>(entry + 24),
                 entry + 28, c.Read<ulong>(entry + 16), c.Read<uint>(entry + 8), c.Read<ulong>(entry + 48)]);
            if (Text(text, dc, publish: false) == 0) return 0;
        }
        PresentDc(dc.Dc);
        return 1;
    }

    private ulong Text(ApiCallContext c, Win2DSurface dc, bool publish = true)
    {
        var state = dc.Current;
        var font = _objects.GetValueOrDefault(state.Font) as Font ?? new Font("Segoe UI", 12, 400, false);
        if (c.Name == "GetTextFaceW")
        {
            var count = Math.Clamp(c.ArgInt32(1), 0, font.Face.Length + 1);
            if (c.Arg(2) == 0) return (ulong)font.Face.Length + 1;
            if (count == 0) return 0;
            c.WriteBytes(c.Arg(2), Encoding.Unicode.GetBytes(font.Face[..(count - 1)] + "\0"));
            return (ulong)count;
        }
        if (c.Name == "GetTextMetricsW")
        {
            Span<byte> metrics = stackalloc byte[60];
            metrics.Clear();
            var fields = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, int>(metrics);
            fields[0] = (int)Math.Ceiling(font.Size * 1.2);
            fields[1] = (int)Math.Ceiling(font.Size);
            fields[2] = fields[0] - fields[1];
            fields[5] = (int)Math.Ceiling(font.Size / 2);
            fields[6] = fields[1];
            fields[7] = font.Weight;
            fields[9] = fields[10] = 96;
            c.WriteBytes(c.Arg(1), metrics);
            return 1;
        }
        var target = Target(dc);
        using var format = new CanvasTextFormat
        {
            FontFamily = string.IsNullOrEmpty(font.Face) ? "Segoe UI" : font.Face, FontSize = font.Size,
            FontWeight = new FontWeight { Weight = font.Weight },
            FontStyle = font.Italic ? FontStyle.Italic : FontStyle.Normal,
            WordWrapping = CanvasWordWrapping.NoWrap
        };
        var ext = c.Name == "ExtTextOutW";
        var output = c.Name == "TextOutW" || ext;
        var drawText = c.Name == "DrawTextW";
        var pointer = c.Arg(ext ? 5 : output ? 3 : 1);
        var countArg = c.ArgInt32(ext ? 6 : output ? 4 : 2);
        if (countArg < -1 || countArg > 65536 || pointer == 0 && countArg != 0) return 0;
        var text = countArg switch
        {
            -1 => c.ReadUnicodeString(pointer), 0 => "",
            _ => Encoding.Unicode.GetString(c.ReadBytes(pointer, countArg * 2))
        };
        var rect = drawText ? Win2DSurface.Rect(c.Read<NativeRect>(c.Arg(3))) : default;
        var flags = drawText ? c.Arg32(4) : 0;
        if (drawText)
        {
            if ((flags & 0x10) != 0) format.WordWrapping = CanvasWordWrapping.Wrap;
            if ((flags & 1) != 0) format.HorizontalAlignment = CanvasHorizontalAlignment.Center;
            else if ((flags & 2) != 0) format.HorizontalAlignment = CanvasHorizontalAlignment.Right;
            if ((flags & 0x20) != 0) text = text.Replace('\r', ' ').Replace('\n', ' ');
        }
        using var layout = new CanvasTextLayout(target, text, format, (float)rect.Width, (float)rect.Height);
        var size = layout.LayoutBounds;
        int width = (int)Math.Ceiling(size.Width), height = (int)Math.Ceiling(size.Height);
        if (!output && !drawText)
        {
            var extended = c.Name == "GetTextExtentExPointW";
            c.Write(c.Arg(extended ? 6 : 3), (width, height));
            if (extended && (c.Arg(4) != 0 || c.Arg(5) != 0))
            {
                var fit = 0;
                for (var i = 1; i <= text.Length; i++)
                {
                    var extent = i == text.Length ? width : (int)Math.Ceiling(layout.GetCaretPosition(i, false).X);
                    if (extent <= c.ArgInt32(3)) fit = i;
                    if (c.Arg(5) != 0) c.Write(c.Arg(5) + (ulong)((i - 1) * 4), extent);
                }
                if (c.Arg(4) != 0) c.Write(c.Arg(4), fit);
            }
            return 1;
        }
        if ((flags & 0x400) != 0)
        {
            c.Write(c.Arg(3), new NativeRect((int)rect.Left, (int)rect.Top, (int)rect.Left + width, (int)rect.Top + height));
            return (ulong)height;
        }
        float x = drawText ? (float)rect.X : c.ArgInt32(1);
        float y = drawText ? (float)rect.Y : c.ArgInt32(2);
        if (drawText && (flags & 4) != 0) y += ((float)rect.Height - height) / 2;
        else if (drawText && (flags & 8) != 0) y += (float)rect.Height - height;
        var dib = SelectedDib(dc);
        dib?.Load();
        dc.Draw(ds =>
        {
            var hasRect = ext && c.Arg(4) != 0;
            var extRect = hasRect ? Win2DSurface.Rect(c.Read<NativeRect>(c.Arg(4))) : default;
            using var layer = hasRect && (c.Arg32(3) & 4) != 0 ? ds.CreateLayer(1, extRect)
                : drawText && (flags & 0x100) == 0 ? ds.CreateLayer(1, rect) : null;
            if (hasRect && (c.Arg32(3) & 2) != 0) ds.FillRectangle(extRect, ColorRef(state.Background));
            else if (state.BackgroundMode == 2 && !drawText)
                ds.FillRectangle(x, y, width, height, ColorRef(state.Background));
            if (ext && c.Arg(7) != 0 && (c.Arg32(3) & 0x10) == 0)
            {
                var step = (c.Arg32(3) & 0x2000) != 0 ? 8 : 4;
                var offset = c.Arg(7);
                foreach (var character in text)
                {
                    ds.DrawText(character.ToString(), x, y, ColorRef(state.Text), format);
                    x += c.Read<int>(offset);
                    if (step == 8) y += c.Read<int>(offset + 4);
                    offset += (ulong)step;
                }
            }
            else ds.DrawTextLayout(layout, x, y, ColorRef(state.Text));
        }, SelectedBitmap(dc));
        dib?.Store();
        if (ext && publish) PresentDc(dc.Dc);
        return drawText ? (ulong)height : 1;
    }
}
