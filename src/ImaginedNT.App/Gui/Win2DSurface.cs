using Microsoft.Graphics.Canvas;
using Windows.Foundation;
using Windows.UI;
using ImaginedNT.AppShared.Gui;

namespace ImaginedNT.App.Gui;

internal sealed record Win2DFrame(int Width, int Height, byte[] Pixels, long Version);

internal sealed class Win2DSurface : IDisposable
{
    internal sealed record State(ulong Brush = 0x101, ulong Pen = 0x108, ulong Font = 0x10e, ulong Bitmap = 0, uint Text = 0,
        uint Background = 0xffffff, int BackgroundMode = 2, int X = 0, int Y = 0, Rect? Clip = null,
        int OriginX = 0, int OriginY = 0, uint BrushColor = 0xffffff, uint PenColor = 0);

    private static long _version;
    private bool _dirty;
    public ulong Dc { get; }
    public CanvasRenderTarget Target { get; private set; } = null!;
    public int Width { get; private set; }
    public int Height { get; private set; }
    public Win2DFrame? Frame { get; private set; }
    public State Current { get; set; } = new();
    public List<State> Saved { get; } = [];

    public Win2DSurface(ulong dc, int width, int height)
    {
        Dc = dc;
        Resize(width, height);
    }

    public void Resize(int width, int height)
    {
        var target = new CanvasRenderTarget(CanvasDevice.GetSharedDevice(), Math.Max(1, width), Math.Max(1, height), 96);
        using (var ds = target.CreateDrawingSession()) ds.Clear(Colors.Transparent);
        Target?.Dispose();
        Target = target;
        Width = Math.Max(1, width);
        Height = Math.Max(1, height);
        Frame = null;
        _dirty = false;
    }

    public void Draw(Action<CanvasDrawingSession> draw, CanvasRenderTarget? bitmap = null)
    {
        using var ds = (bitmap ?? Target).CreateDrawingSession();
        using var clip = Current.Clip is { } r ? ds.CreateLayer(1, r) : null;
        ds.Transform = System.Numerics.Matrix3x2.CreateTranslation(Current.OriginX, Current.OriginY);
        draw(ds);
        if (bitmap is null) _dirty = true;
    }

    public int Save()
    {
        Saved.Add(Current);
        return Saved.Count;
    }

    public void RestorePaint(int depth)
    {
        if (Saved.Count > depth) Restore(depth + 1);
    }

    public bool Restore(int index)
    {
        var i = index < 0 ? Saved.Count + index : index - 1;
        if (i < 0 || i >= Saved.Count) return false;
        Current = Saved[i];
        Saved.RemoveRange(i, Saved.Count - i);
        return true;
    }

    public void Publish()
    {
        if (!_dirty) return;
        Frame = new(Width, Height, Target.GetPixelBytes(), Interlocked.Increment(ref _version));
        _dirty = false;
    }

    public void Dispose() => Target.Dispose();

    public static Rect Rect(NativeRect rect) => new(rect.Left, rect.Top,
        Math.Max(0, rect.Right - (double)rect.Left), Math.Max(0, rect.Bottom - (double)rect.Top));
}
