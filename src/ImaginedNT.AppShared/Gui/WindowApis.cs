using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.AppShared.Gui;

/// <summary>
/// Minimal managed USER32 backed by <see cref="WindowManager"/>.  It deliberately implements
/// only windowless window management: window classes, creation/show/destroy, the message loop,
/// geometry, z-order, keyboard/mouse messages and the small system-colour/cursor surface a
/// WM_PAINT-less guest needs.  GDI and other drawing APIs are intentionally out of scope; the
/// compositor draws the window chrome and background with App controls.
/// </summary>
public static class WindowApis
{
    private const ulong CursorHandle = 0x0000_0000_0000_1000;
    private const ulong IconHandle = 0x0000_0000_0000_1001;

    private static WindowManager Manager(ApiCallContext ctx) => GuiLibrary.GetManager(ctx.Runtime);

    private static bool TryWindow(ApiCallContext ctx, int argument, out ulong handle, out GuestWindow? window)
    {
        handle = ctx.Arg(argument);
        var manager = Manager(ctx);
        return manager.TryGetWindow(handle, out window) && window is not null && window.Desktop == ctx.Thread.Desktop;
    }

    // --- class registration -----------------------------------------------------

    [VirtualApi("user32.dll", "RegisterClassExW", ApiCategory.Gui)]
    private static ulong RegisterClassExW(ApiCallContext ctx) => RegisterClassExCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "RegisterClassExA", ApiCategory.Gui)]
    private static ulong RegisterClassExA(ApiCallContext ctx) => RegisterClassExCore(ctx, ansi: true);

    [VirtualApi("user32.dll", "RegisterClassW", ApiCategory.Gui)]
    private static ulong RegisterClassW(ApiCallContext ctx) => RegisterClassCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "RegisterClassA", ApiCategory.Gui)]
    private static ulong RegisterClassA(ApiCallContext ctx) => RegisterClassCore(ctx, ansi: true);

    private static ulong RegisterClassExCore(ApiCallContext ctx, bool ansi)
    {
        var address = ctx.Arg(0);
        if (address == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var size = ctx.Read<uint>(address);
        if (size < 72)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        return RegisterClassAt(ctx, address, ansi, extended: true);
    }

    private static ulong RegisterClassCore(ApiCallContext ctx, bool ansi)
    {
        var address = ctx.Arg(0);
        if (address == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        return RegisterClassAt(ctx, address, ansi, extended: false);
    }

    private static ulong RegisterClassAt(ApiCallContext ctx, ulong address, bool ansi, bool extended)
    {
        var style = ctx.Read<uint>(address + (extended ? 4UL : 0UL));
        var wndProc = ctx.Read<ulong>(address + 8);
        var instance = ctx.Read<ulong>(address + 24);
        var background = ctx.Read<ulong>(address + 48);
        var menuPointer = ctx.Read<ulong>(address + 56);
        var namePointer = ctx.Read<ulong>(address + 64);
        if (namePointer == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var name = ansi ? ctx.ReadAnsiString(namePointer) : ctx.ReadUnicodeString(namePointer);
        var menu = menuPointer switch
        {
            0 => null,
            <= ushort.MaxValue => $"#{menuPointer}",
            _ => ansi ? ctx.ReadAnsiString(menuPointer) : ctx.ReadUnicodeString(menuPointer)
        };
        var info = Manager(ctx).RegisterClass(ctx.Process.Id, name, wndProc, style, background, instance, menu);
        if (info is null)
        {
            // CLASS_ALREADY_EXISTS (1410) for duplicates, otherwise invalid parameter.
            ctx.SetLastError(1410);
            return 0;
        }
        return info.Atom;
    }

    [VirtualApi("user32.dll", "UnregisterClassW", ApiCategory.Gui)]
    private static ulong UnregisterClassW(ApiCallContext ctx) => UnregisterClassCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "UnregisterClassA", ApiCategory.Gui)]
    private static ulong UnregisterClassA(ApiCallContext ctx) => UnregisterClassCore(ctx, ansi: true);

    private static ulong UnregisterClassCore(ApiCallContext ctx, bool ansi)
    {
        var pointer = ctx.Arg(0);
        string name;
        if (pointer == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        if (pointer <= 0xFFFF) name = "#" + pointer;
        else name = ansi ? ctx.ReadAnsiString(pointer) : ctx.ReadUnicodeString(pointer);
        return Manager(ctx).UnregisterClass(ctx.Process.Id, name) ? 1UL : 0UL;
    }

    // --- window creation and lifetime -------------------------------------------

    [VirtualApi("user32.dll", "CreateWindowExW", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "CreateWindowInBand", ApiCategory.Gui)]
    private static ulong CreateWindowExW(ApiCallContext ctx) => CreateWindowExCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "CreateWindowExA", ApiCategory.Gui)]
    private static ulong CreateWindowExA(ApiCallContext ctx) => CreateWindowExCore(ctx, ansi: true);

    private static ulong CreateWindowExCore(ApiCallContext ctx, bool ansi)
    {
        var manager = Manager(ctx);
        var exStyle = ctx.Arg32(0);
        var classPointer = ctx.Arg(1);
        var titlePointer = ctx.Arg(2);
        var style = ctx.Arg32(3);
        var x = unchecked((int)ctx.Arg32(4));
        var y = unchecked((int)ctx.Arg32(5));
        var width = unchecked((int)ctx.Arg32(6));
        var height = unchecked((int)ctx.Arg32(7));
        var parent = ctx.Arg(8);
        var menu = ctx.Arg(9);
        var instance = ctx.Arg(10);
        var createParam = ctx.Arg(11);

        WindowClassInfo? windowClass;
        if (classPointer == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        if (classPointer <= 0xFFFF)
        {
            windowClass = manager.FindClass(ctx.Process.Id, (ushort)classPointer);
        }
        else
        {
            var className = ansi ? ctx.ReadAnsiString(classPointer) : ctx.ReadUnicodeString(classPointer);
            windowClass = manager.FindClass(ctx.Process.Id, className);
        }
        if (windowClass is null)
        {
            ctx.SetLastError(1407); // ERROR_CANNOT_FIND_WND_CLASS
            return 0;
        }

        var title = titlePointer == 0 ? string.Empty
            : ansi ? ctx.ReadAnsiString(titlePointer)
            : ctx.ReadUnicodeString(titlePointer);

        if (ctx.Thread.DesktopHandle != 0 && !ctx.TryGetObject(ctx.Thread.DesktopHandle, out _, 2))
        {
            ctx.SetLastError(Win32Error.AccessDenied);
            return 0;
        }

        if ((style & Win32.WS_CHILD) == 0 && menu == 0 && windowClass.MenuName is { Length: > 0 } menuName)
        {
            menu = GuestMenus.Load(ctx, instance == 0 ? windowClass.Instance : instance, menuName);
            if (menu == 0) ctx.Runtime.Trace.Warn($"window class menu load failed: class='{windowClass.Name}', menu='{menuName}'", ctx.Process.Id, ctx.Thread.Id);
        }
        var window = manager.CreateWindow(ctx.Process.Id, ctx.Thread.Id, windowClass, title, style, exStyle,
            x, y, width, height, parent, menu, instance, ctx.Name == "CreateWindowInBand" ? ctx.Arg32(12) : 1u);
        if (window is null)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }

        var createStructAddress = ctx.Process.Heap.Allocate((ulong)Marshal.SizeOf<NativeCreateStruct>(),
            zero: true, threadId: ctx.Thread.Id);
        try
        {
            if (createStructAddress != 0)
            {
                ctx.Write(createStructAddress, new NativeCreateStruct
                {
                    CreateParams = createParam,
                    Instance = instance,
                    Menu = menu,
                    Parent = parent,
                    Height = height,
                    Width = width,
                    Y = y,
                    X = x,
                    Style = style,
                    Name = titlePointer,
                    ClassName = classPointer,
                    ExStyle = exStyle
                });
            }
            if (SendCore(ctx, manager, window.Handle, Win32.WM_NCCREATE, 0, unchecked((long)createStructAddress)) == 0)
            {
                manager.RemoveWindow(window.Handle);
                return 0;
            }
            var created = SendCore(ctx, manager, window.Handle, Win32.WM_CREATE, 0,
                unchecked((long)createStructAddress));
            if (created == unchecked((ulong)(long)-1))
            {
                DestroyWindowCore(ctx, manager, window.Handle);
                return 0;
            }
        }
        finally
        {
            if (createStructAddress != 0) ctx.Process.Heap.Free(createStructAddress, ctx.Thread.Id);
        }

        if ((style & (Win32.WS_MAXIMIZE | Win32.WS_MINIMIZE)) != 0)
        {
            var visible = window.Visible;
            if ((style & Win32.WS_MAXIMIZE) != 0) manager.ShowWindow(window.Handle, Win32.SW_SHOWMAXIMIZED);
            if ((style & Win32.WS_MINIMIZE) != 0) manager.ShowWindow(window.Handle, Win32.SW_SHOWMINIMIZED);
            manager.SetVisible(window.Handle, visible);
        }
        if ((style & Win32.WS_VISIBLE) != 0)
            SendCore(ctx, manager, window.Handle, Win32.WM_SHOWWINDOW, 1, 0);
        return window.Handle;
    }

    [VirtualApi("user32.dll", "DestroyWindow", ApiCategory.Gui)]
    private static ulong DestroyWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.TryGetWindow(handle, out _))
        {
            ctx.SetLastError(1400); // ERROR_INVALID_WINDOW_HANDLE
            return 0;
        }
        DestroyWindowCore(ctx, manager, handle);
        return 1;
    }

    internal static void DestroyWindowCore(ApiCallContext ctx, WindowManager manager, ulong handle)
    {
        if (!manager.TryGetWindow(handle, out _)) return;
        foreach (var child in manager.GetChildren(handle))
            DestroyWindowCore(ctx, manager, child.Handle);
        SendCore(ctx, manager, handle, Win32.WM_DESTROY, 0, 0);
        SendCore(ctx, manager, handle, Win32.WM_NCDESTROY, 0, 0);
        manager.RemoveWindow(handle);
    }

    // --- window procedure dispatch ---------------------------------------------

    [VirtualApi("user32.dll", "DefWindowProcW", ApiCategory.Gui)]
    private static ulong DefWindowProcW(ApiCallContext ctx) => DefaultProcCore(ctx, Manager(ctx), ctx.Arg(0),
        ctx.Arg32(1), ctx.Arg(2), unchecked((long)ctx.Arg(3)));

    [VirtualApi("user32.dll", "DefWindowProcA", ApiCategory.Gui)]
    private static ulong DefWindowProcA(ApiCallContext ctx) => DefaultProcCore(ctx, Manager(ctx), ctx.Arg(0),
        ctx.Arg32(1), ctx.Arg(2), unchecked((long)ctx.Arg(3)));

    [VirtualApi("user32.dll", "CallWindowProcW", ApiCategory.Gui)]
    private static ulong CallWindowProcW(ApiCallContext ctx) => CallProcCore(ctx, Manager(ctx), ctx.Arg(0),
        ctx.Arg(1), ctx.Arg32(2), ctx.Arg(3), unchecked((long)ctx.Arg(4)));

    [VirtualApi("user32.dll", "CallWindowProcA", ApiCategory.Gui)]
    private static ulong CallWindowProcA(ApiCallContext ctx) => CallProcCore(ctx, Manager(ctx), ctx.Arg(0),
        ctx.Arg(1), ctx.Arg32(2), ctx.Arg(3), unchecked((long)ctx.Arg(4)));

    private static ulong CallProcCore(ApiCallContext ctx, WindowManager manager, ulong wndProc, ulong handle,
        uint message, ulong wParam, long lParam)
    {
        if (wndProc == 0) return DefaultProcCore(ctx, manager, handle, message, wParam, lParam);
        if (ctx.Thread.IsManagedHosted && !ctx.Process.IsTerminating)
        {
            var result = ctx.Thread.InvokeGuest(wndProc, [handle, message, wParam, unchecked((ulong)lParam)]);
            manager.Drawing?.Present(handle);
            return result;
        }
        return DefaultProcCore(ctx, manager, handle, message, wParam, lParam);
    }

    internal static ulong SendCore(ApiCallContext ctx, WindowManager manager, ulong handle, uint message,
        ulong wParam, long lParam)
    {
        if (handle == 0) return 0;
        if (!manager.TryGetWindow(handle, out var window) || window is null) return 0;
        if (window.Desktop != ctx.Thread.Desktop) { ctx.SetLastError(Win32Error.AccessDenied); return 0; }
        var wndProc = window.WndProc;
        if (wndProc != 0 && ctx.Thread.IsManagedHosted && !ctx.Process.IsTerminating)
        {
            var result = ctx.Thread.InvokeGuest(wndProc, [handle, message, wParam, unchecked((ulong)lParam)]);
            manager.Drawing?.Present(handle);
            return result;
        }
        return DefaultProcCore(ctx, manager, handle, message, wParam, lParam);
    }

    internal static ulong DefaultProcCore(ApiCallContext ctx, WindowManager manager, ulong handle, uint message,
        ulong wParam, long lParam)
    {
        if (handle == 0 || !manager.TryGetWindow(handle, out var window) || window is null) return 0;
        if (window.StatusBar is not null && StatusBarControl.Handles(message))
            return manager.UpdateStatusBar(() => StatusBarControl.Handle(ctx, manager, window, message, wParam, lParam));
        if (window.ClassName.Equals("EDIT", StringComparison.OrdinalIgnoreCase))
        {
            if (message == 0x00BD)
            {
                var buffer = LocalMemoryApis.WriteLocalText(ctx, window.EditBuffer, manager.GetTitle(handle));
                if (buffer != 0) window.EditBuffer = buffer;
                else ctx.SetLastError(Win32Error.NotEnoughMemory);
                return buffer;
            }
            if (message == 0x00BC)
            {
                if (wParam == 0 || LocalMemoryApis.ReadLocalText(ctx, wParam) is not { } text) return 0;
                window.EditBuffer = wParam;
                manager.SetTitle(handle, text);
                return 0;
            }
        }
        if (window.ClassName.Equals("EDIT", StringComparison.OrdinalIgnoreCase) && message == Win32.WM_CHAR)
        {
            if ((window.Style & 0x800) != 0) return 0;
            var text = manager.GetTitle(handle);
            var character = (char)wParam;
            if (character == '\b')
            {
                if (text.Length == 0) return 0;
                text = text[..^1];
            }
            else if (character == '\r' && (window.Style & 0x4) != 0) text += "\r\n";
            else if (!char.IsControl(character)) text += character;
            else return 0;
            manager.SetTitle(handle, text);
            manager.PostCommand(window.Parent, handle, 0x300);
            return 0;
        }
        switch (message)
        {
            case Win32.WM_NCCREATE:
                return 1;
            case Win32.WM_CREATE:
            case Win32.WM_NCCALCSIZE:
            case Win32.WM_GETMINMAXINFO:
            case Win32.WM_DESTROY:
            case Win32.WM_MOVE:
            case Win32.WM_SIZE:
            case Win32.WM_ACTIVATE:
            case Win32.WM_SHOWWINDOW:
            case Win32.WM_COMMAND:
            case Win32.WM_TIMER:
            case Win32.WM_KEYDOWN:
            case Win32.WM_KEYUP:
            case Win32.WM_CHAR:
            case Win32.WM_SYSKEYDOWN:
            case Win32.WM_SYSKEYUP:
            case Win32.WM_SYSCHAR:
            case Win32.WM_MOUSEMOVE:
            case Win32.WM_LBUTTONDOWN:
            case Win32.WM_LBUTTONUP:
            case Win32.WM_RBUTTONDOWN:
            case Win32.WM_RBUTTONUP:
            case Win32.WM_MBUTTONDOWN:
            case Win32.WM_MBUTTONUP:
            case Win32.WM_MOUSEWHEEL:
            case Win32.WM_NCMOUSEMOVE:
            case Win32.WM_NCLBUTTONDOWN:
            case Win32.WM_NCLBUTTONUP:
                return 0;
            case Win32.WM_CLOSE:
                if (manager.GetWindowProcessId(handle) is var pid && pid != 0 &&
                    pid == ctx.Process.Id) manager.NotifyWindowClosed(pid);
                DestroyWindowCore(ctx, manager, handle);
                return 0;
            case Win32.WM_SYSCOMMAND:
                switch (wParam & 0xFFF0)
                {
                    case Win32.SC_CLOSE:
                        SendCore(ctx, manager, handle, Win32.WM_CLOSE, 0, 0);
                        break;
                    case Win32.SC_MINIMIZE:
                        if ((window.Style & Win32.WS_MINIMIZEBOX) != 0)
                            manager.ShowWindow(handle, Win32.SW_MINIMIZE);
                        break;
                    case Win32.SC_MAXIMIZE:
                        if ((window.Style & Win32.WS_MAXIMIZEBOX) != 0)
                            manager.ShowWindow(handle, Win32.SW_SHOWMAXIMIZED);
                        break;
                    case Win32.SC_RESTORE:
                        manager.ShowWindow(handle, Win32.SW_RESTORE);
                        break;
                }
                return 0;
            case Win32.WM_SETTEXT:
                manager.SetTitle(handle, lParam == 0 ? string.Empty : ctx.ReadUnicodeString(unchecked((ulong)lParam)));
                return 1;
            case Win32.WM_GETTEXT:
                return WriteGuestString(ctx, unchecked((ulong)lParam), unchecked((int)wParam), manager.GetTitle(handle), ansi: false);
            case Win32.WM_GETTEXTLENGTH:
                return (ulong)manager.GetTitle(handle).Length;
            case Win32.WM_ERASEBKGND:
                return manager.Drawing is null || manager.Drawing.EraseBackground(handle, wParam) ? 1UL : 0UL;
            case Win32.WM_PAINT:
                manager.Drawing?.Validate(handle);
                return 0;
            case Win32.WM_MOUSEACTIVATE:
                return Win32.MA_ACTIVATE;
            case Win32.WM_SETCURSOR:
                return 1;
            case Win32.WM_NCHITTEST:
            {
                var x = Win32.PointX(lParam);
                var y = Win32.PointY(lParam);
                var hit = manager.HitTest(x, y);
                return hit.Region switch
                {
                    WindowHitRegion.Caption => Win32.HTCAPTION,
                    WindowHitRegion.Client => Win32.HTCLIENT,
                    WindowHitRegion.Border => Win32.HTBORDER,
                    _ => Win32.HTNOWHERE
                };
            }
            default:
                return 0;
        }
    }

    // --- show, move and geometry ------------------------------------------------

    [VirtualApi("user32.dll", "ShowWindow", ApiCategory.Gui)]
    private static ulong ShowWindow(ApiCallContext ctx) => ShowWindowCore(ctx);

    [VirtualApi("user32.dll", "ShowWindowAsync", ApiCategory.Gui)]
    private static ulong ShowWindowAsync(ApiCallContext ctx) => ShowWindowCore(ctx);

    private static ulong ShowWindowCore(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        var command = unchecked((int)ctx.Arg32(1));
        if (!manager.TryGetWindow(handle, out var window) || window is null)
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var previous = manager.IsVisible(handle);
        var visible = command != Win32.SW_HIDE;
        manager.ShowWindow(handle, command);
        SendCore(ctx, manager, handle, Win32.WM_SHOWWINDOW, visible ? 1UL : 0UL, 0);
        return previous ? 1UL : 0UL;
    }

    [VirtualApi("user32.dll", "UpdateWindow", ApiCategory.Gui)]
    private static ulong UpdateWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.IsVisible(handle)) return 0;
        SendCore(ctx, manager, handle, Win32.WM_PAINT, 0, 0);
        return 1;
    }

    [VirtualApi("user32.dll", "MoveWindow", ApiCategory.Gui)]
    private static ulong MoveWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.GetWindowPosition(handle, out var previous))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var x = unchecked((int)ctx.Arg32(1));
        var y = unchecked((int)ctx.Arg32(2));
        var width = unchecked((int)ctx.Arg32(3));
        var height = unchecked((int)ctx.Arg32(4));
        var repaint = ctx.ArgBool(5);
        manager.MoveWindow(handle, x, y, width, height);
        if (width != previous.Width || height != previous.Height)
            SendWindowPosChanged(ctx, manager, handle, 0, Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
        if (x != previous.X || y != previous.Y)
            SendCore(ctx, manager, handle, Win32.WM_MOVE, 0, Win32.MakePoint(x, y));
        if ((width != previous.Width || height != previous.Height) &&
            manager.GetWindowRect(handle, out _, out var client))
            SendCore(ctx, manager, handle, Win32.WM_SIZE, Win32.SIZE_RESTORED, Win32.MakeSize(client.Width, client.Height));
        if (repaint)
        {
            manager.Drawing?.Invalidate(handle, erase: true);
            SendCore(ctx, manager, handle, Win32.WM_PAINT, 0, 0);
        }
        return 1;
    }

    [VirtualApi("user32.dll", "SetWindowPos", ApiCategory.Gui)]
    private static ulong SetWindowPos(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.GetWindowPosition(handle, out var previous))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var insertAfter = ctx.Arg(1);
        var x = unchecked((int)ctx.Arg32(2));
        var y = unchecked((int)ctx.Arg32(3));
        var width = unchecked((int)ctx.Arg32(4));
        var height = unchecked((int)ctx.Arg32(5));
        var flags = ctx.Arg32(6);

        if ((flags & Win32.SWP_NOMOVE) != 0)
        {
            x = previous.X;
            y = previous.Y;
        }
        if ((flags & Win32.SWP_NOSIZE) != 0)
        {
            width = previous.Width;
            height = previous.Height;
        }
        manager.MoveWindow(handle, x, y, width, height);
        if ((flags & Win32.SWP_NOZORDER) == 0) manager.SetZOrder(handle, insertAfter);
        if ((flags & Win32.SWP_SHOWWINDOW) != 0) manager.SetVisible(handle, true);
        if ((flags & Win32.SWP_HIDEWINDOW) != 0) manager.SetVisible(handle, false);
        if (x != previous.X || y != previous.Y || width != previous.Width || height != previous.Height ||
            (flags & (Win32.SWP_FRAMECHANGED | Win32.SWP_SHOWWINDOW | Win32.SWP_HIDEWINDOW)) != 0)
        {
            if (width == previous.Width && height == previous.Height) flags |= Win32.SWP_NOSIZE;
            if (x == previous.X && y == previous.Y) flags |= Win32.SWP_NOMOVE;
            SendWindowPosChanged(ctx, manager, handle, insertAfter, flags);
        }
        if (x != previous.X || y != previous.Y)
            SendCore(ctx, manager, handle, Win32.WM_MOVE, 0, Win32.MakePoint(x, y));
        if ((width != previous.Width || height != previous.Height) &&
            manager.GetWindowRect(handle, out _, out var client))
        {
            SendCore(ctx, manager, handle, Win32.WM_SIZE, Win32.SIZE_RESTORED, Win32.MakeSize(client.Width, client.Height));
            if ((flags & Win32.SWP_NOREDRAW) == 0)
            {
                manager.Drawing?.Invalidate(handle, erase: true);
                manager.PostMessage(handle, Win32.WM_PAINT, 0, 0);
            }
        }
        return 1;
    }

    [VirtualApi("user32.dll", "GetWindowRect", ApiCategory.Gui)]
    private static ulong GetWindowRect(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        if (!manager.GetWindowRect(ctx.Arg(0), out var rect, out _))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var output = ctx.Arg(1);
        if (output == 0) return 0;
        ctx.Write(output, new NativeRect(rect.X, rect.Y, rect.Right, rect.Bottom));
        return 1;
    }

    [VirtualApi("user32.dll", "GetClientRect", ApiCategory.Gui)]
    private static ulong GetClientRect(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        if (!manager.GetWindowRect(ctx.Arg(0), out _, out var client))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var output = ctx.Arg(1);
        if (output == 0) return 0;
        ctx.Write(output, new NativeRect(0, 0, client.Width, client.Height));
        return 1;
    }

    [VirtualApi("user32.dll", "ClientToScreen", ApiCategory.Gui)]
    private static ulong ClientToScreen(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var output = ctx.Arg(1);
        if (output == 0 || !manager.GetWindowRect(ctx.Arg(0), out _, out var client))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var point = ctx.Read<NativePoint>(output);
        ctx.Write(output, new NativePoint { X = point.X + client.X, Y = point.Y + client.Y });
        return 1;
    }

    [VirtualApi("user32.dll", "ScreenToClient", ApiCategory.Gui)]
    private static ulong ScreenToClient(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var output = ctx.Arg(1);
        if (output == 0 || !manager.GetWindowRect(ctx.Arg(0), out _, out var client))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var point = ctx.Read<NativePoint>(output);
        ctx.Write(output, new NativePoint { X = point.X - client.X, Y = point.Y - client.Y });
        return 1;
    }

    // --- text and window state --------------------------------------------------

    [VirtualApi("user32.dll", "SetWindowTextW", ApiCategory.Gui)]
    private static ulong SetWindowTextW(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.TryGetWindow(handle, out _))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        return SendCore(ctx, manager, handle, Win32.WM_SETTEXT, 0, unchecked((long)ctx.Arg(1)));
    }

    [VirtualApi("user32.dll", "SetWindowTextA", ApiCategory.Gui)]
    private static ulong SetWindowTextA(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.TryGetWindow(handle, out _))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var text = ctx.Arg(1) == 0 ? string.Empty : ctx.ReadAnsiString(ctx.Arg(1));
        manager.SetTitle(handle, text);
        return 1;
    }

    [VirtualApi("user32.dll", "GetWindowTextW", ApiCategory.Gui)]
    private static ulong GetWindowTextW(ApiCallContext ctx) => GetWindowTextCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "InternalGetWindowText", ApiCategory.Gui, "win32u!NtUserInternalGetWindowText")]
    private static ulong InternalGetWindowText(ApiCallContext ctx) =>
        TryWindow(ctx, 0, out _, out _) ? GetWindowTextCore(ctx, ansi: false) : 0;

    [VirtualApi("user32.dll", "GetWindowTextA", ApiCategory.Gui)]
    private static ulong GetWindowTextA(ApiCallContext ctx) => GetWindowTextCore(ctx, ansi: true);

    private static ulong GetWindowTextCore(ApiCallContext ctx, bool ansi)
    {
        var title = Manager(ctx).GetTitle(ctx.Arg(0));
        return WriteGuestString(ctx, ctx.Arg(1), unchecked((int)ctx.Arg32(2)), title, ansi);
    }

    [VirtualApi("user32.dll", "GetWindowTextLengthW", ApiCategory.Gui)]
    private static ulong GetWindowTextLengthW(ApiCallContext ctx) => (ulong)Manager(ctx).GetTitle(ctx.Arg(0)).Length;

    [VirtualApi("user32.dll", "GetWindowTextLengthA", ApiCategory.Gui)]
    private static ulong GetWindowTextLengthA(ApiCallContext ctx) => (ulong)Manager(ctx).GetTitle(ctx.Arg(0)).Length;

    [VirtualApi("user32.dll", "GetClassNameW", ApiCategory.Gui)]
    private static ulong GetClassNameW(ApiCallContext ctx) => GetClassNameCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "GetClassNameA", ApiCategory.Gui)]
    private static ulong GetClassNameA(ApiCallContext ctx) => GetClassNameCore(ctx, ansi: true);

    private static ulong GetClassNameCore(ApiCallContext ctx, bool ansi)
    {
        if (!Manager(ctx).TryGetWindow(ctx.Arg(0), out var window) || window is null) return 0;
        return WriteGuestString(ctx, ctx.Arg(1), unchecked((int)ctx.Arg32(2)), window.ClassName, ansi);
    }

    [VirtualApi("user32.dll", "SetWindowLongPtrW", ApiCategory.Gui)]
    private static ulong SetWindowLongPtrW(ApiCallContext ctx) => SetWindowLongCore(ctx, usesPointer: true);

    [VirtualApi("user32.dll", "SetWindowLongPtrA", ApiCategory.Gui)]
    private static ulong SetWindowLongPtrA(ApiCallContext ctx) => SetWindowLongCore(ctx, usesPointer: true);

    [VirtualApi("user32.dll", "SetWindowLongW", ApiCategory.Gui)]
    private static ulong SetWindowLongW(ApiCallContext ctx) => SetWindowLongCore(ctx, usesPointer: false);

    private static ulong SetWindowLongCore(ApiCallContext ctx, bool usesPointer)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        var index = unchecked((int)ctx.Arg32(1));
        var value = ctx.Arg(2);
        if (!manager.TryGetWindow(handle, out var window) || window is null)
        {
            ctx.SetLastError(1400);
            return 0;
        }
        switch (index)
        {
            case Win32.GWL_WNDPROC:
            {
                var old = window.WndProc;
                manager.SetWindowProc(handle, value);
                return old;
            }
            case Win32.GWL_STYLE:
            {
                var old = window.Style;
                manager.SetStyle(handle, unchecked((uint)value));
                return old;
            }
            case Win32.GWL_EXSTYLE:
            {
                var old = window.ExStyle;
                manager.SetExStyle(handle, (uint)value);
                return old;
            }
            case Win32.GWL_USERDATA:
            {
                var old = window.UserData;
                manager.SetUserData(handle, value);
                return old;
            }
            case Win32.GWL_HINSTANCE:
                return window.Instance;
            case Win32.GWL_HWNDPARENT:
                return window.Owner;
            case Win32.GWL_ID:
                return (ulong)window.ControlId;
            default:
                return 0;
        }
    }

    [VirtualApi("user32.dll", "GetWindowLongPtrW", ApiCategory.Gui)]
    private static ulong GetWindowLongPtrW(ApiCallContext ctx) => GetWindowLongCore(ctx);

    [VirtualApi("user32.dll", "GetWindowLongPtrA", ApiCategory.Gui)]
    private static ulong GetWindowLongPtrA(ApiCallContext ctx) => GetWindowLongCore(ctx);

    [VirtualApi("user32.dll", "GetWindowLongW", ApiCategory.Gui)]
    private static ulong GetWindowLongW(ApiCallContext ctx) => GetWindowLongCore(ctx);

    private static ulong GetWindowLongCore(ApiCallContext ctx)
    {
        if (!Manager(ctx).TryGetWindow(ctx.Arg(0), out var window) || window is null) return 0;
        return unchecked((int)ctx.Arg32(1)) switch
        {
            Win32.GWL_WNDPROC => window.WndProc,
            Win32.GWL_STYLE => window.Style,
            Win32.GWL_EXSTYLE => window.ExStyle,
            Win32.GWL_USERDATA => window.UserData,
            Win32.GWL_HINSTANCE => window.Instance,
            Win32.GWL_HWNDPARENT => window.Owner,
            Win32.GWL_ID => (ulong)window.ControlId,
            _ => 0
        };
    }

    [VirtualApi("user32.dll", "EnableWindow", ApiCategory.Gui)]
    private static ulong EnableWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.TryGetWindow(handle, out _))
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var wasEnabled = manager.IsEnabled(handle);
        var enable = ctx.ArgBool(1);
        manager.SetEnabled(handle, enable);
        SendCore(ctx, manager, handle, Win32.WM_ENABLE, enable ? 1UL : 0UL, 0);
        return wasEnabled ? 0UL : 1UL;
    }

    [VirtualApi("user32.dll", "IsWindow", ApiCategory.Gui)]
    private static ulong IsWindow(ApiCallContext ctx) =>
        Manager(ctx).TryGetWindow(ctx.Arg(0), out _) || Manager(ctx).IsDesktopWindow(ctx.Arg(0)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "IsWindowVisible", ApiCategory.Gui)]
    private static ulong IsWindowVisible(ApiCallContext ctx) =>
        Manager(ctx).IsVisible(ctx.Arg(0)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "IsWindowEnabled", ApiCategory.Gui)]
    private static ulong IsWindowEnabled(ApiCallContext ctx) =>
        Manager(ctx).IsEnabled(ctx.Arg(0)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "GhostWindowFromHungWindow", ApiCategory.Gui, "win32u!NtUserGhostWindowFromHungWindow")]
    [VirtualApi("user32.dll", "HungWindowFromGhostWindow", ApiCategory.Gui, "win32u!NtUserHungWindowFromGhostWindow")]
    private static ulong GetGhostWindow(ApiCallContext ctx)
    {
        // 此窗口管理器不创建幽灵窗口，查询结果必须为空句柄。
        return 0;
    }

    [VirtualApi("user32.dll", "IsIconic", ApiCategory.Gui)]
    private static ulong IsIconic(ApiCallContext ctx) =>
        TryWindow(ctx, 0, out _, out var window) && window is { Minimized: true } ? 1UL : 0UL;

    [VirtualApi("user32.dll", "IsZoomed", ApiCategory.Gui)]
    private static ulong IsZoomed(ApiCallContext ctx) =>
        TryWindow(ctx, 0, out _, out var window) && window is { Maximized: true } ? 1UL : 0UL;

    [VirtualApi("user32.dll", "IsWindowUnicode", ApiCategory.Gui)]
    private static ulong IsWindowUnicode(ApiCallContext ctx) =>
        Manager(ctx).TryGetWindow(ctx.Arg(0), out _) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "GetDlgCtrlID", ApiCategory.Gui)]
    private static ulong GetDlgCtrlID(ApiCallContext ctx) =>
        Manager(ctx).TryGetWindow(ctx.Arg(0), out var window) && window is not null
            ? (ulong)window.ControlId : 0;

    // --- search, ownership, focus and z-order ----------------------------------

    [VirtualApi("user32.dll", "FindWindowW", ApiCategory.Gui)]
    private static ulong FindWindowW(ApiCallContext ctx) => FindWindowCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "FindWindowA", ApiCategory.Gui)]
    private static ulong FindWindowA(ApiCallContext ctx) => FindWindowCore(ctx, ansi: true);

    private static ulong FindWindowCore(ApiCallContext ctx, bool ansi)
    {
        var classPointer = ctx.Arg(0);
        var titlePointer = ctx.Arg(1);
        string? className = null;
        if (classPointer != 0 && classPointer > 0xFFFF)
            className = ansi ? ctx.ReadAnsiString(classPointer) : ctx.ReadUnicodeString(classPointer);
        string? title = titlePointer == 0 ? null
            : ansi ? ctx.ReadAnsiString(titlePointer) : ctx.ReadUnicodeString(titlePointer);
        return Manager(ctx).FindWindow(className, title, ctx.Thread.Desktop)?.Handle ?? 0;
    }

    [VirtualApi("user32.dll", "EnumDesktopWindows", ApiCategory.Gui)]
    private static ulong EnumDesktopWindows(ApiCallContext ctx)
    {
        var desktop = ctx.Thread.Desktop;
        if (ctx.Arg(0) != 0)
        {
            const uint desktopReadObjects = 0x0001;
            if (!ctx.TryGetObject(ctx.Arg(0), out var obj, desktopReadObjects) || obj is not DesktopObject d || d.IsDisposed)
            {
                ctx.SetLastError(Win32Error.InvalidHandle);
                return 0;
            }
            if (d.SessionId != ctx.Process.SessionId)
            {
                ctx.SetLastError(Win32Error.AccessDenied);
                return 0;
            }
            desktop = d;
        }
        return EnumerateWindows(ctx, Manager(ctx).GetDesktopWindows(desktop), 1);
    }

    [VirtualApi("user32.dll", "EnumWindows", ApiCategory.Gui)]
    private static ulong EnumWindows(ApiCallContext ctx) =>
        EnumerateWindows(ctx, Manager(ctx).GetDesktopWindows(ctx.Thread.Desktop), 0);

    [VirtualApi("user32.dll", "GetWindow", ApiCategory.Gui)]
    private static ulong GetWindow(ApiCallContext ctx) =>
        Manager(ctx).GetRelatedWindow(ctx.Arg(0), ctx.Arg32(1), ctx.Thread.Desktop);

    [VirtualApi("user32.dll", "GetWindowBand", ApiCategory.Gui)]
    private static ulong GetWindowBand(ApiCallContext ctx)
    {
        if (!Manager(ctx).TryGetWindow(ctx.Arg(0), out var window) || window is null ||
            window.Desktop != ctx.Thread.Desktop || !ctx.Memory.IsWritable(ctx.Arg(1), 4)) return 0;
        ctx.Write(ctx.Arg(1), window.Band);
        return 1;
    }

    [VirtualApi("user32.dll", "GetWindowCompositionAttribute", ApiCategory.Gui)]
    private static ulong GetWindowCompositionAttribute(ApiCallContext ctx)
    {
        const uint cloaked = 21;
        var data = ctx.Arg(1);
        if (!ctx.Memory.IsReadable(data, 24) || ctx.Read<uint>(data) != cloaked ||
            ctx.Read<ulong>(data + 16) < 4 ||
            !Manager(ctx).TryGetWindow(ctx.Arg(0), out var window) || window is null ||
            window.Desktop != ctx.Thread.Desktop) return 0;
        var output = ctx.Read<ulong>(data + 8);
        if (!ctx.Memory.IsWritable(output, 4)) return 0;
        ctx.Write(output, 0u);
        return 1;
    }

    [VirtualApi("user32.dll", "EnumThreadWindows", ApiCategory.Gui)]
    private static ulong EnumThreadWindows(ApiCallContext ctx) =>
        EnumerateWindows(ctx, Manager(ctx).GetDesktopWindows(ctx.Thread.Desktop, ctx.ArgInt32(0)), 1);

    private static ulong EnumerateWindows(ApiCallContext ctx, ulong[] windows, int callbackIndex)
    {
        if (ctx.Arg(callbackIndex) == 0) { ctx.SetLastError(Win32Error.InvalidParameter); return 0; }
        foreach (var handle in windows)
            if (Manager(ctx).TryGetWindow(handle, out _) &&
                (uint)ctx.Thread.InvokeGuest(ctx.Arg(callbackIndex), [handle, ctx.Arg(callbackIndex + 1)]) == 0) return 0;
        return 1;
    }

    [VirtualApi("user32.dll", "GetParent", ApiCategory.Gui)]
    private static ulong GetParent(ApiCallContext ctx) =>
        Manager(ctx).TryGetWindow(ctx.Arg(0), out var window) && window is not null
            ? window.Parent != 0 ? window.Parent : window.Owner : 0;

    [VirtualApi("user32.dll", "SetParent", ApiCategory.Gui)]
    private static ulong SetParent(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (!manager.TryGetWindow(handle, out var window) || window is null) return 0;
        var old = window.Parent;
        return manager.SetParent(handle, ctx.Arg(1)) ? old : 0;
    }

    [VirtualApi("user32.dll", "GetForegroundWindow", ApiCategory.Gui)]
    private static ulong GetForegroundWindow(ApiCallContext ctx) => Manager(ctx).GetDesktopFocus(ctx.Thread.Desktop).Foreground;

    [VirtualApi("user32.dll", "SetForegroundWindow", ApiCategory.Gui)]
    private static ulong SetForegroundWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        if (!manager.TryGetWindow(ctx.Arg(0), out var window) || window?.Desktop != ctx.Thread.Desktop) return 0;
        manager.Activate(ctx.Arg(0));
        return 1;
    }

    [VirtualApi("user32.dll", "GetActiveWindow", ApiCategory.Gui)]
    private static ulong GetActiveWindow(ApiCallContext ctx) => Manager(ctx).GetDesktopFocus(ctx.Thread.Desktop).Foreground;

    [VirtualApi("user32.dll", "SetActiveWindow", ApiCategory.Gui)]
    private static ulong SetActiveWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var previous = manager.GetDesktopFocus(ctx.Thread.Desktop).Foreground;
        if (!manager.TryGetWindow(ctx.Arg(0), out var window) || window?.Desktop != ctx.Thread.Desktop) return previous;
        manager.Activate(ctx.Arg(0));
        return previous;
    }

    [VirtualApi("user32.dll", "GetFocus", ApiCategory.Gui)]
    private static ulong GetFocus(ApiCallContext ctx) => Manager(ctx).GetDesktopFocus(ctx.Thread.Desktop).Focus;

    [VirtualApi("user32.dll", "GetCapture", ApiCategory.Gui)]
    private static ulong GetCapture(ApiCallContext ctx) => Manager(ctx).GetCapture(ctx.Thread);

    [VirtualApi("user32.dll", "SetCapture", ApiCategory.Gui, "win32u!NtUserSetCapture")]
    private static ulong SetCapture(ApiCallContext ctx) =>
        Manager(ctx).SetCapture(ctx.Thread, ctx.Arg(0), out var previous) ? previous : 0;

    [VirtualApi("user32.dll", "ReleaseCapture", ApiCategory.Gui)]
    private static ulong ReleaseCapture(ApiCallContext ctx) =>
        Manager(ctx).SetCapture(ctx.Thread, 0, out _) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "GetGUIThreadInfo", ApiCategory.Gui, "win32u!NtUserGetGUIThreadInfo")]
    private static ulong GetGuiThreadInfo(ApiCallContext ctx)
    {
        const int size = 72;
        var output = ctx.Arg(1);
        if (!ctx.Memory.IsReadable(output, 4) || ctx.Read<uint>(output) != size ||
            !ctx.Memory.IsWritable(output, size))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }

        var manager = Manager(ctx);
        var desktop = ctx.Thread.Desktop;
        var (focus, foreground) = manager.GetDesktopFocus(desktop);
        var id = ctx.ArgInt32(0);
        ImaginedThread? target;
        if (id == 0)
            target = manager.TryGetWindow(foreground, out var active) ? active?.Thread : null;
        else
            target = ctx.Runtime.Processes.Where(p => p.SessionId == ctx.Process.SessionId)
                .Select(p => p.FindThreadByVirtualId(id))
                .FirstOrDefault(t => t is not null && t.Desktop == desktop);
        if (target is null || target.IsFinished)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }

        var info = new NativeGuiThreadInfo { Size = size, Capture = manager.GetCapture(target) };
        if (manager.TryGetWindow(foreground, out var activeWindow) && activeWindow?.Thread == target)
            info.Active = foreground;
        if (manager.TryGetWindow(focus, out var focusedWindow) && focusedWindow?.Thread == target)
            info.Focus = focus;
        ctx.Write(output, info);
        return 1;
    }

    [VirtualApi("user32.dll", "SetFocus", ApiCategory.Gui)]
    private static ulong SetFocus(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var previous = manager.GetDesktopFocus(ctx.Thread.Desktop).Focus;
        if (ctx.Arg(0) != 0 && (!manager.TryGetWindow(ctx.Arg(0), out var window) || window?.Desktop != ctx.Thread.Desktop)) return previous;
        manager.SetFocus(ctx.Arg(0), ctx.Thread.Desktop);
        return previous;
    }

    [VirtualApi("user32.dll", "BringWindowToTop", ApiCategory.Gui)]
    private static ulong BringWindowToTop(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        if (!manager.TryGetWindow(ctx.Arg(0), out _)) return 0;
        manager.BringToFront(ctx.Arg(0));
        return 1;
    }

    [VirtualApi("user32.dll", "GetDesktopWindow", ApiCategory.Gui)]
    private static ulong GetDesktopWindow(ApiCallContext ctx) => Manager(ctx).GetDesktopWindow(ctx.Thread.Desktop);

    [VirtualApi("user32.dll", "GetWindowThreadProcessId", ApiCategory.Gui)]
    private static ulong GetWindowThreadProcessId(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        if (!manager.TryGetWindow(ctx.Arg(0), out var window) || window is null) return 0;
        if (ctx.Arg(1) != 0) ctx.Write(ctx.Arg(1), (uint)window.ProcessId);
        return (ulong)window.ThreadId;
    }

    // --- message loop -----------------------------------------------------------

    [VirtualApi("user32.dll", "GetMessageW", ApiCategory.Gui)]
    private static ulong GetMessageW(ApiCallContext ctx) => GetMessageCore(ctx);

    [VirtualApi("user32.dll", "GetMessageA", ApiCategory.Gui)]
    private static ulong GetMessageA(ApiCallContext ctx) => GetMessageCore(ctx);

    private static ulong GetMessageCore(ApiCallContext ctx)
    {
        var messagePointer = ctx.Arg(0);
        if (messagePointer == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return unchecked((ulong)(long)-1);
        }
        var manager = Manager(ctx);
        var cancelled = () => ctx.Thread.TerminationRequested || ctx.Process.IsTerminating;
        if (!manager.GetMessage(ctx.Thread.Id, ctx.Arg(1), ctx.Arg32(2), ctx.Arg32(3), cancelled,
            out var message, sent => DispatchSentMessage(ctx, manager, sent)))
            return 0;
        WriteMessage(ctx, messagePointer, message);
        return message.Message == Win32.WM_QUIT ? 0UL : 1UL;
    }

    [VirtualApi("user32.dll", "PeekMessageW", ApiCategory.Gui)]
    private static ulong PeekMessageW(ApiCallContext ctx) => PeekMessageCore(ctx);

    [VirtualApi("user32.dll", "PeekMessageA", ApiCategory.Gui)]
    private static ulong PeekMessageA(ApiCallContext ctx) => PeekMessageCore(ctx);

    private static ulong PeekMessageCore(ApiCallContext ctx)
    {
        var messagePointer = ctx.Arg(0);
        if (messagePointer == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var remove = (ctx.Arg32(4) & Win32.PM_REMOVE) != 0;
        var manager = Manager(ctx);
        manager.DispatchSentMessages(ctx.Thread.Id, sent => DispatchSentMessage(ctx, manager, sent));
        if (!manager.PeekMessage(ctx.Thread.Id, ctx.Arg(1), ctx.Arg32(2), ctx.Arg32(3), remove, out var message))
            return 0;
        WriteMessage(ctx, messagePointer, message);
        return 1;
    }

    [VirtualApi("user32.dll", "TranslateMessage", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "TranslateMessageEx", ApiCategory.Gui)]
    // The compositor already queues character messages.
    private static ulong TranslateMessage(ApiCallContext ctx) => 0;

    [VirtualApi("user32.dll", "DispatchMessageW", ApiCategory.Gui)]
    private static ulong DispatchMessageW(ApiCallContext ctx) => DispatchMessageCore(ctx);

    [VirtualApi("user32.dll", "DispatchMessageA", ApiCategory.Gui)]
    private static ulong DispatchMessageA(ApiCallContext ctx) => DispatchMessageCore(ctx);

    private static ulong DispatchMessageCore(ApiCallContext ctx)
    {
        var pointer = ctx.Arg(0);
        if (pointer == 0) return 0;
        var message = ctx.Read<NativeMessage>(pointer);
        if (message.Message == Win32.WM_TIMER && message.LParam != 0)
        {
            ctx.Thread.InvokeGuest(unchecked((ulong)message.LParam), [message.Hwnd, Win32.WM_TIMER, message.WParam, message.Time]);
            return 0;
        }
        if (message.Hwnd == 0) return 0;
        var manager = Manager(ctx);
        if (message.Message == Win32.WM_WINDOWPOSCHANGED && message.LParam == 0)
            return SendWindowPosChanged(ctx, manager, message.Hwnd, 0, Win32.SWP_NOZORDER | Win32.SWP_NOACTIVATE);
        return SendCore(ctx, manager, message.Hwnd, message.Message, message.WParam, message.LParam);
    }

    private static ulong SendWindowPosChanged(ApiCallContext ctx, WindowManager manager, ulong handle,
        ulong insertAfter, uint flags)
    {
        if (!manager.TryGetWindow(handle, out var window) || window is null || window.ProcessId != ctx.Process.Id ||
            window.Desktop != ctx.Thread.Desktop ||
            !manager.GetWindowRect(handle, out var rect, out _)) return 0;
        var address = ctx.Process.Heap.Allocate((ulong)Marshal.SizeOf<NativeWindowPos>(), zero: true, threadId: ctx.Thread.Id);
        if (address == 0) return 0;
        try
        {
            ctx.Write(address, new NativeWindowPos
            {
                Hwnd = handle,
                InsertAfter = insertAfter,
                X = window.X,
                Y = window.Y,
                Width = rect.Width,
                Height = rect.Height,
                Flags = flags
            });
            return SendCore(ctx, manager, handle, Win32.WM_WINDOWPOSCHANGED, 0, unchecked((long)address));
        }
        finally
        {
            ctx.Process.Heap.Free(address, ctx.Thread.Id);
        }
    }

    [VirtualApi("user32.dll", "PostMessageW", ApiCategory.Gui)]
    private static ulong PostMessageW(ApiCallContext ctx) => PostMessageCore(ctx);

    [VirtualApi("user32.dll", "PostMessageA", ApiCategory.Gui)]
    private static ulong PostMessageA(ApiCallContext ctx) => PostMessageCore(ctx);

    private static ulong PostMessageCore(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        var message = ctx.Arg32(1);
        var wParam = ctx.Arg(2);
        var lParam = ctx.Arg(3);
        if (handle == 0)
            return manager.PostThreadMessage(ctx.Thread.Id, message, wParam, unchecked((long)lParam)) ? 1UL : 0UL;
        if (handle == 0xFFFF)
        {
            foreach (var hwnd in manager.GetDesktopWindows(ctx.Thread.Desktop))
                manager.PostMessage(hwnd, message, wParam, unchecked((long)lParam));
            return 1;
        }
        if (!manager.TryGetWindow(handle, out var window) || window?.Desktop != ctx.Thread.Desktop)
        {
            ctx.SetLastError(Win32Error.AccessDenied);
            return 0;
        }
        return manager.PostMessage(handle, message, wParam, unchecked((long)lParam)) ? 1UL : 0UL;
    }

    [VirtualApi("user32.dll", "PostThreadMessageW", ApiCategory.Gui)]
    private static ulong PostThreadMessageW(ApiCallContext ctx) => PostThreadMessageCore(ctx);

    [VirtualApi("user32.dll", "PostThreadMessageA", ApiCategory.Gui)]
    private static ulong PostThreadMessageA(ApiCallContext ctx) => PostThreadMessageCore(ctx);

    private static ulong PostThreadMessageCore(ApiCallContext ctx)
    {
        var threadId = unchecked((int)ctx.Arg32(0));
        if (threadId == 0) return 0;
        var target = ctx.Runtime.Processes.Where(p => p.SessionId == ctx.Process.SessionId)
            .SelectMany(p => p.Threads).FirstOrDefault(t => t.Id == threadId);
        target ??= ctx.Process.Threads.FirstOrDefault(t => t.NativeId == ctx.Arg32(0));
        if (target is null || target.Desktop != ctx.Thread.Desktop) { ctx.SetLastError(Win32Error.AccessDenied); return 0; }
        return Manager(ctx).PostThreadMessage(target.Id, ctx.Arg32(1), ctx.Arg(2),
            unchecked((long)ctx.Arg(3))) ? 1UL : 0UL;
    }

    [VirtualApi("user32.dll", "SendMessageW", ApiCategory.Gui)]
    private static ulong SendMessageW(ApiCallContext ctx) => SendMessageCore(ctx);

    [VirtualApi("user32.dll", "SendMessageA", ApiCategory.Gui)]
    private static ulong SendMessageA(ApiCallContext ctx) => SendMessageCore(ctx);

    private static ulong SendMessageCore(ApiCallContext ctx) =>
        SendCore(ctx, Manager(ctx), ctx.Arg(0), ctx.Arg32(1), ctx.Arg(2), unchecked((long)ctx.Arg(3)));

    [VirtualApi("user32.dll", "SendMessageTimeoutW", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "SendMessageTimeoutA", ApiCategory.Gui)]
    private static ulong SendMessageTimeout(ApiCallContext ctx)
    {
        if (!TryWindow(ctx, 0, out var handle, out var window) || window is null)
        {
            ctx.SetLastError(1400);
            return 0;
        }
        var output = ctx.Arg(6);
        if (output != 0 && !ctx.Memory.IsWritable(output, 8))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }

        var manager = Manager(ctx);
        var message = ctx.Arg32(1);
        var lParam = unchecked((long)ctx.Arg(3));
        ulong result;
        if (window.ThreadId == ctx.Thread.Id)
            result = SendCore(ctx, manager, handle, message, ctx.Arg(2), lParam);
        else
        {
            // These messages carry scalar values and need no cross-process marshalling.
            if (lParam != 0 || (message != 0x007F &&
                (message != Win32.WM_SYSCOMMAND || (ctx.Arg32(2) & 0xFFF0) != Win32.SC_CLOSE)))
            {
                ctx.SetLastError(Win32Error.NotSupported);
                return 0;
            }
            var reply = new TaskCompletionSource<ulong>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (!manager.PostSentMessage(handle, message, ctx.Arg(2), lParam, reply))
            {
                ctx.SetLastError(1400);
                return 0;
            }
            var deadline = Environment.TickCount64 + ctx.Arg32(5);
            while (!reply.Task.IsCompleted && !ctx.Process.IsTerminating && !ctx.Thread.TerminationRequested)
            {
                var remaining = deadline - Environment.TickCount64;
                if (remaining <= 0) break;
                if ((ctx.Arg32(4) & 1) == 0)
                    manager.DispatchSentMessages(ctx.Thread.Id, sent => DispatchSentMessage(ctx, manager, sent));
                if (!reply.Task.IsCompleted) Thread.Sleep((int)Math.Min(remaining, 5));
            }
            if (!reply.Task.IsCompletedSuccessfully)
            {
                reply.TrySetCanceled();
                ctx.SetLastError(1460);
                return 0;
            }
            result = reply.Task.Result;
        }
        if (output != 0) ctx.Write(output, result);
        return 1;
    }

    private static void DispatchSentMessage(ApiCallContext ctx, WindowManager manager, SentWindowMessage sent)
    {
        if (sent.Result.Task.IsCompleted) return;
        var message = sent.Message;
        if (!manager.TryGetWindow(message.Hwnd, out var window) || window?.ThreadId != ctx.Thread.Id)
        {
            sent.Result.TrySetCanceled();
            return;
        }
        try
        {
            sent.Result.TrySetResult(SendCore(ctx, manager, message.Hwnd, message.Message, message.WParam, message.LParam));
        }
        finally
        {
            sent.Result.TrySetCanceled();
        }
    }

    [VirtualApi("user32.dll", "PostQuitMessage", ApiCategory.Gui)]
    private static ulong PostQuitMessage(ApiCallContext ctx)
    {
        Manager(ctx).PostQuitMessage(ctx.Thread.Id, unchecked((int)ctx.Arg32(0)));
        return 0;
    }

    [VirtualApi("user32.dll", "GetMessagePos", ApiCategory.Gui)]
    private static ulong GetMessagePos(ApiCallContext ctx)
    {
        var (x, y) = Manager(ctx).GetCursorPosition();
        return (uint)(ushort)x | ((uint)(ushort)y << 16);
    }

    [VirtualApi("user32.dll", "GetMessageTime", ApiCategory.Gui)]
    private static ulong GetMessageTime(ApiCallContext ctx) => unchecked((uint)Environment.TickCount64);

    [VirtualApi("user32.dll", "GetLastInputInfo", ApiCategory.Gui)]
    private static ulong GetLastInputInfo(ApiCallContext ctx)
    {
        if (!ctx.Memory.IsWritable(ctx.Arg(0), 8) || ctx.Read<uint>(ctx.Arg(0)) != 8)
        {
            ctx.SetLastError(87);
            return 0;
        }
        ctx.Write(ctx.Arg(0) + 4, ctx.Runtime.LastInputTick);
        return 1;
    }

    [VirtualApi("user32.dll", "WaitMessage", ApiCategory.Gui)]
    private static ulong WaitMessage(ApiCallContext ctx) => 1;

    // --- system metrics and cursor ---------------------------------------------

    [VirtualApi("user32.dll", "GetDpiForSystem", ApiCategory.Gui, "win32u!NtUserGetDpiForCurrentProcess")]
    private static ulong GetDpiForSystem(ApiCallContext ctx) => 96;

    [VirtualApi("user32.dll", "GetDpiForWindow", ApiCategory.Gui)]
    private static ulong GetDpiForWindow(ApiCallContext ctx) =>
        Manager(ctx).GetWindowRect(ctx.Arg(0), out _, out _) ? 96UL : 0;

    [VirtualApi("user32.dll", "GetSystemMetrics", ApiCategory.Gui)]
    private static ulong GetSystemMetrics(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        return ctx.ArgInt32(0) switch
        {
            Win32.SM_CXSCREEN => (ulong)manager.ScreenWidth,
            Win32.SM_CYSCREEN => (ulong)manager.ScreenHeight,
            Win32.SM_CXVSCROLL => 17,
            Win32.SM_CYHSCROLL => 17,
            Win32.SM_CYCAPTION => WindowGeometry.CaptionHeight,
            Win32.SM_CXBORDER => WindowGeometry.BorderWidth,
            Win32.SM_CYBORDER => WindowGeometry.BorderWidth,
            Win32.SM_CXFRAME => 4,
            Win32.SM_CYFRAME => 4,
            Win32.SM_CXMIN => 112,
            Win32.SM_CYMIN => 28,
            Win32.SM_CXMAXIMIZED => (ulong)manager.ScreenWidth,
            Win32.SM_CYMAXIMIZED => (ulong)manager.ScreenHeight,
            _ => 0
        };
    }

    [VirtualApi("user32.dll", "GetCursorPos", ApiCategory.Gui)]
    private static ulong GetCursorPos(ApiCallContext ctx)
    {
        var output = ctx.Arg(0);
        if (output == 0) return 0;
        var (x, y) = Manager(ctx).GetCursorPosition();
        ctx.Write(output, new NativePoint { X = x, Y = y });
        return 1;
    }

    [VirtualApi("user32.dll", "GetCursorInfo", ApiCategory.Gui, "win32u!NtUserGetCursorInfo")]
    private static ulong GetCursorInfo(ApiCallContext ctx)
    {
        var output = ctx.Arg(0);
        if (!ctx.Memory.IsReadable(output, 4) || ctx.Read<uint>(output) != 24 ||
            !ctx.Memory.IsWritable(output, 24))
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var (x, y) = Manager(ctx).GetCursorPosition();
        ctx.Write(output + 4, 1u); // CURSOR_SHOWING
        ctx.Write(output + 8, CursorHandle);
        ctx.Write(output + 16, new NativePoint { X = x, Y = y });
        return 1;
    }

    [VirtualApi("user32.dll", "GetDoubleClickTime", ApiCategory.Gui, "win32u!NtUserGetDoubleClickTime")]
    private static ulong GetDoubleClickTime(ApiCallContext ctx) => 500;

    [VirtualApi("user32.dll", "SetCursorPos", ApiCategory.Gui)]
    private static ulong SetCursorPos(ApiCallContext ctx)
    {
        Manager(ctx).SetCursorPosition(ctx.ArgInt32(0), ctx.ArgInt32(1));
        return 1;
    }

    [VirtualApi("user32.dll", "LoadCursorW", ApiCategory.Gui)]
    private static ulong LoadCursorW(ApiCallContext ctx) => CursorHandle;

    [VirtualApi("user32.dll", "LoadCursorA", ApiCategory.Gui)]
    private static ulong LoadCursorA(ApiCallContext ctx) => CursorHandle;

    [VirtualApi("user32.dll", "LoadIconW", ApiCategory.Gui)]
    private static ulong LoadIconW(ApiCallContext ctx) => IconHandle;

    [VirtualApi("user32.dll", "LoadIconA", ApiCategory.Gui)]
    private static ulong LoadIconA(ApiCallContext ctx) => IconHandle;

    [VirtualApi("shell32.dll", "ExtractIconExW", ApiCategory.Gui)]
    [VirtualApi("shell32.dll", "ExtractIconExA", ApiCategory.Gui)]
    private static ulong ExtractIconEx(ApiCallContext ctx)
    {
        // Guest window chrome has no per-window icon.
        ctx.SetLastError(Win32Error.NotSupported);
        return uint.MaxValue;
    }

    [VirtualApi("user32.dll", "LoadImageW", ApiCategory.Gui)]
    private static ulong LoadImageW(ApiCallContext ctx) => IconHandle;

    [VirtualApi("user32.dll", "LoadImageA", ApiCategory.Gui)]
    private static ulong LoadImageA(ApiCallContext ctx) => IconHandle;

    [VirtualApi("user32.dll", "SetCursor", ApiCategory.Gui)]
    private static ulong SetCursor(ApiCallContext ctx) => 0;

    [VirtualApi("user32.dll", "GetCursor", ApiCategory.Gui)]
    private static ulong GetCursor(ApiCallContext ctx) => CursorHandle;

    // --- keyboard state ---------------------------------------------------------

    [VirtualApi("user32.dll", "VkKeyScanW", ApiCategory.Gui)]
    private static ulong VkKeyScan(ApiCallContext ctx) => unchecked((ushort)HostVkKeyScan((ushort)ctx.Arg32(0)));

    [VirtualApi("user32.dll", "MapVirtualKeyW", ApiCategory.Gui)]
    private static ulong MapVirtualKey(ApiCallContext ctx) => HostMapVirtualKey(ctx.Arg32(0), ctx.Arg32(1));

    [DllImport("user32.dll", EntryPoint = "VkKeyScanW", ExactSpelling = true)]
    private static extern short HostVkKeyScan(ushort character);

    [DllImport("user32.dll", EntryPoint = "MapVirtualKeyW", ExactSpelling = true)]
    private static extern uint HostMapVirtualKey(uint code, uint mapType);

    [VirtualApi("user32.dll", "GetKeyState", ApiCategory.Gui)]
    private static ulong GetKeyState(ApiCallContext ctx)
    {
        var state = Manager(ctx).GetKeyState(ctx.ArgInt32(0));
        return unchecked((ulong)(long)(short)state);
    }

    [VirtualApi("user32.dll", "GetAsyncKeyState", ApiCategory.Gui)]
    private static ulong GetAsyncKeyState(ApiCallContext ctx)
    {
        var state = Manager(ctx).GetKeyState(ctx.ArgInt32(0));
        return unchecked((ulong)(long)(short)state);
    }

    [VirtualApi("user32.dll", "GetKeyboardState", ApiCategory.Gui)]
    private static ulong GetKeyboardState(ApiCallContext ctx)
    {
        var output = ctx.Arg(0);
        if (output == 0) return 0;
        ctx.WriteBytes(output, Manager(ctx).GetKeyboardState());
        return 1;
    }

    // --- timers and invalidation -----------------------------------------------

    [VirtualApi("user32.dll", "SetTimer", ApiCategory.Gui)]
    private static ulong SetTimer(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        if (!manager.TryGetWindow(ctx.Arg(0), out var window) || window?.Thread != ctx.Thread) return 0;
        return manager.SetTimer(ctx.Arg(0), ctx.Arg(1), ctx.Arg32(2), ctx.Arg(3));
    }

    [VirtualApi("user32.dll", "KillTimer", ApiCategory.Gui)]
    private static ulong KillTimer(ApiCallContext ctx) =>
        Manager(ctx).KillTimer(ctx.Arg(0), ctx.Arg(1)) ? 1UL : 0UL;

    [VirtualApi("user32.dll", "InvalidateRect", ApiCategory.Gui)]
    private static ulong InvalidateRect(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (handle == 0) return 0;
        manager.Drawing?.Invalidate(handle, ctx.ArgBool(2));
        manager.PostMessage(handle, Win32.WM_PAINT, 0, 0);
        return 1;
    }

    [VirtualApi("user32.dll", "ValidateRect", ApiCategory.Gui)]
    private static ulong ValidateRect(ApiCallContext ctx)
    {
        Manager(ctx).Drawing?.Validate(ctx.Arg(0));
        return 1;
    }

    [VirtualApi("user32.dll", "RedrawWindow", ApiCategory.Gui)]
    private static ulong RedrawWindow(ApiCallContext ctx)
    {
        var manager = Manager(ctx);
        var handle = ctx.Arg(0);
        if (handle == 0) return 0;
        manager.Drawing?.Invalidate(handle, (ctx.Arg32(3) & 4) != 0);
        SendCore(ctx, manager, handle, Win32.WM_PAINT, 0, 0);
        return 1;
    }

    // --- system colours and misc -------------------------------------------------

    [VirtualApi("user32.dll", "GetSysColor", ApiCategory.Gui)]
    private static ulong GetSysColor(ApiCallContext ctx) => Manager(ctx).GetSysColorRef(ctx.ArgInt32(0));

    [VirtualApi("user32.dll", "GetSysColorBrush", ApiCategory.Gui)]
    private static ulong GetSysColorBrush(ApiCallContext ctx)
    {
        var index = Math.Clamp(ctx.ArgInt32(0), 0, 30);
        return Manager(ctx).Drawing?.GetSystemBrush(index) ?? (ulong)(index + 1);
    }

    [VirtualApi("user32.dll", "MessageBeep", ApiCategory.Gui)]
    private static ulong MessageBeep(ApiCallContext ctx) => 1;

    [VirtualApi("user32.dll", "MessageBoxW", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "MessageBoxExW", ApiCategory.Gui)]
    private static ulong MessageBoxW(ApiCallContext ctx) => MessageBoxCore(ctx, ansi: false);

    [VirtualApi("user32.dll", "MessageBoxA", ApiCategory.Gui)]
    [VirtualApi("user32.dll", "MessageBoxExA", ApiCategory.Gui)]
    private static ulong MessageBoxA(ApiCallContext ctx) => MessageBoxCore(ctx, ansi: true);

    private static ulong MessageBoxCore(ApiCallContext ctx, bool ansi)
    {
        var textPointer = ctx.Arg(1);
        var captionPointer = ctx.Arg(2);
        var text = textPointer == 0 ? string.Empty
            : ansi ? ctx.ReadAnsiString(textPointer) : ctx.ReadUnicodeString(textPointer);
        var caption = captionPointer == 0 ? string.Empty
            : ansi ? ctx.ReadAnsiString(captionPointer) : ctx.ReadUnicodeString(captionPointer);
        var request = Manager(ctx).RequestMessageBox(ctx.Process.Id, ctx.Thread.Id, ctx.Arg(0), text, caption,
            ctx.Arg32(3), ctx.Thread.Desktop);
        if (request is null)
        {
            ctx.SetLastError(Win32Error.NotSupported);
            return 0;
        }
        return request.Completion.GetAwaiter().GetResult();
    }

    // --- helpers ----------------------------------------------------------------

    private static ulong WriteGuestString(ApiCallContext ctx, ulong buffer, int capacity, string text, bool ansi)
    {
        if (buffer == 0 || capacity <= 0) return 0;
        text ??= string.Empty;
        var count = Math.Min(text.Length, capacity - 1);
        if (ansi)
        {
            var bytes = Encoding.Latin1.GetBytes(text[..count]);
            ctx.WriteBytes(buffer, bytes);
            ctx.Write<byte>(buffer + (ulong)bytes.Length, 0);
        }
        else
        {
            var bytes = Encoding.Unicode.GetBytes(text[..count]);
            ctx.WriteBytes(buffer, bytes);
            ctx.Write<ushort>(buffer + (ulong)bytes.Length, 0);
        }
        return (ulong)count;
    }

    private static void WriteMessage(ApiCallContext ctx, ulong pointer, WindowMessage message)
    {
        ctx.Write(pointer, new NativeMessage
        {
            Hwnd = message.Hwnd,
            Message = message.Message,
            WParam = message.WParam,
            LParam = message.LParam,
            Time = message.Time,
            PointX = message.X,
            PointY = message.Y
        });
    }
}
