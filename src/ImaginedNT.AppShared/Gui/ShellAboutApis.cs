using System.Reflection;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.AppShared.Gui;

internal static class ShellAboutApis
{
    internal const string BannerClass = "ImaginedNT.About.Banner";
    internal const string DividerClass = "ImaginedNT.About.Divider";
    internal const string DetailsClass = "ImaginedNT.About.Details";

    [VirtualApi("shell32.dll", "ShellAboutW", ApiCategory.Gui)]
    private static ulong ShellAboutW(ApiCallContext ctx) => Show(ctx, ansi: false);

    [VirtualApi("shell32.dll", "ShellAboutA", ApiCategory.Gui)]
    private static ulong ShellAboutA(ApiCallContext ctx) => Show(ctx, ansi: true);

    private static ulong Show(ApiCallContext ctx, bool ansi)
    {
        if (ctx.Arg(1) == 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }

        string Read(ulong address) => ansi ? ctx.ReadAnsiString(address) : ctx.ReadUnicodeString(address);
        var app = Read(ctx.Arg(1)).Split('#', 2);
        var extra = ctx.Arg(2) == 0 ? "" : Read(ctx.Arg(2));
        var manager = GuiLibrary.GetManager(ctx.Runtime);
        var process = ctx.Process.Id;
        var thread = ctx.Thread.Id;
        var owner = ctx.Arg(0);
        const int width = 562;
        var extraHeight = string.IsNullOrWhiteSpace(extra) ? 0 : 20 + 16 * extra.Count(c => c == '\n');
        var height = 450 + extraHeight;
        var dialog = manager.CreateWindow(process, thread, manager.FindClass(process, "STATIC")!,
            app.Length == 2 ? app[0] : $"关于“{app[0]}”", Win32.WS_CAPTION | Win32.WS_SYSMENU,
            0, Math.Max(0, (manager.ScreenWidth - width) / 2), Math.Max(0, (manager.ScreenHeight - height) / 2),
            width, height, owner, 0, 0);
        if (dialog is null) return 0;

        ulong AddControl(string kind, string text, int x, int y, int w, int h, ulong id = 0) =>
            manager.CreateWindow(process, thread, manager.FindClass(process, kind) ?? new WindowClassInfo
            {
                Name = kind,
                ProcessId = process,
                BackgroundBrush = dialog.BackgroundBrush,
                BuiltIn = true
            }, text, Win32.WS_CHILD | Win32.WS_VISIBLE, 0, x, y, w, h, dialog.Handle, id, 0)?.Handle ?? 0;

        var restoreOwner = owner != 0 && manager.IsEnabled(owner);
        try
        {
            var asb = Assembly.GetEntryAssembly();
            var edition = asb?.GetName().Name == "ImaginedNT.FullTrustApp" ? " FullTrust" : " UWP";
            var config = asb?.GetCustomAttribute<AssemblyConfigurationAttribute>()?.Configuration;
            var commit = (asb?.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.1.2+unknown commit").Split('+').Last();
            var details = 
                $"""
                {(app.Length == 2 ? app[1] : app[0])}
                ImaginedNT Simulator {typeof(ImaginedRuntime).Assembly.GetName().Version}{edition}
                {config} build {commit}
                Runtime: {RuntimeInformation.FrameworkDescription}
                Simulated Windows Version: {ctx.Runtime.Options.SimulatedWindowsVersion?.ToString() ?? "Unknown"}
                {(extraHeight == 0 ? "" : $"{extra}\n")}
                ImaginedNT 是一个用户态 NT 内核模拟器，和真实的 NT 内核无关。
                版权所有 hexadecimal0x12e 2026
                https://github.com/hexadecimal0x12e/ImaginedNT
                """;
                
            AddControl(BannerClass, "ImaginedNT", 20, 10, 520, 69);
            AddControl(DividerClass, "", 19, 86, 520, 1);
            AddControl(DetailsClass, details, 64, 96, 478, 126 + extraHeight);
            var ok = AddControl("BUTTON", "确定", 459, 237 + extraHeight, 90, 27, 1);
            if (ok == 0) return 0;

            if (restoreOwner) manager.SetEnabled(owner, false);
            manager.SetVisible(dialog.Handle, true);
            manager.Activate(dialog.Handle);
            var cancelled = () => ctx.Thread.TerminationRequested || ctx.Process.IsTerminating;
            while (manager.GetMessage(thread, 0, 0, 0, cancelled, out var message))
            {
                if (message.Message == Win32.WM_QUIT)
                {
                    manager.PostQuitMessage(thread, unchecked((int)message.WParam));
                    return 0;
                }
                if (message.Hwnd == dialog.Handle &&
                    (message.Message == Win32.WM_CLOSE ||
                     (message.Message == Win32.WM_SYSCOMMAND && (message.WParam & 0xFFF0) == Win32.SC_CLOSE) ||
                     (message.Message == Win32.WM_COMMAND && message.LParam == (long)ok)))
                    return 1;
                if ((message.Hwnd == dialog.Handle || message.Hwnd == ok) &&
                    message.Message == Win32.WM_KEYDOWN && message.WParam is 0x0D or 0x1B)
                    return 1;
                if (message.Hwnd != 0)
                    WindowApis.SendCore(ctx, manager, message.Hwnd, message.Message, message.WParam, message.LParam);
            }
            return 0;
        }
        finally
        {
            manager.RemoveWindow(dialog.Handle);
            if (restoreOwner)
            {
                manager.SetEnabled(owner, true);
                manager.Activate(owner);
            }
        }
    }
}
