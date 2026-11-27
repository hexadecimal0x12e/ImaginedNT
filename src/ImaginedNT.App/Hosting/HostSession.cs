using System.Runtime.InteropServices;
using ImaginedNT.AppShared.Terminal;
using ImaginedNT.AppShared.Gui;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Runtime;
using ImaginedNT.App.Gui;
using ImaginedNT.FullTrustApp.MockWindows;

namespace ImaginedNT.FullTrustApp.Hosting;

internal sealed class HostSession : IAsyncDisposable
{
    private readonly TerminalInput _input = new();
    private readonly TerminalOutput _output = new();
    private readonly TraceLog _log;
    private Task<ProcessExitInfo>? _run;
    private readonly TaskCompletionSource<ProcessExitInfo> _idle = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private Task<ImaginedProcess>? _insert;
    private Task? _stop;
    private bool _disposed;
    public ImaginedRuntime Runtime { get; }
    public WindowManager Windows { get; }
    public VirtualWindowsSystem System { get; }
    private Win2DDrawing Drawing { get; }

    public HostSession(RuntimeOptions options, TraceLog log)
    {
        if (RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException("ImaginedNT 运行时需要 x64。");
        _log = log;
        ImaginedNT.Core.Io.HostFileSystem.CreateDirectory(options.SandboxRoot!);
        options.StandardInput = _input;
        options.StandardOutput = _output;
        options.StandardError = _output;
        Runtime = new ImaginedRuntime(options, BuiltinApis.Assemblies.Append(typeof(WindowApis).Assembly).Append(typeof(GdiApis).Assembly)
            .Distinct().ToArray());
        if (Runtime.Options.WindowsInstallationRoot is { } root &&
            ImaginedNT.Core.Io.HostFileSystem.FileExists(Path.Combine(root, "Windows", "System32", "logoncontroller.dll")))
        {
            // LogonUI activates {0bdc6fc7-83e3-46a4-bfa0-1bc14dbf8b38} and receives the logon
            // controller interface {e76c5d5b-7ad9-4496-9efd-dfa08ec700bb}.  Keeping the server out
            // of the generic COM server list stops unrelated CoCreateInstance calls (svchost,
            // Netlogon) from mapping the whole logon UI stack into their processes.
            Runtime.Com.RegisterGuestOnlyClass(new Guid("0bdc6fc7-83e3-46a4-bfa0-1bc14dbf8b38"), "logoncontroller.dll");
            Runtime.Com.RegisterGuestOnlyClass(new Guid("e76c5d5b-7ad9-4496-9efd-dfa08ec700bb"), "logoncontroller.dll");
            Runtime.Trace.Info("registered guest LogonUI COM server: logoncontroller.dll", 0);
        }
        Windows = GuiLibrary.Attach(Runtime, new WindowManager(Runtime, useLightTheme: true, respectWindowBorderStyle: true));
        Drawing = new Win2DDrawing(Windows);
        Windows.Drawing = Drawing;
        System = new VirtualWindowsSystem(Runtime);
        Runtime.Trace.Info($"host session ready: source={Runtime.Options.WindowsInstallationRoot}, registry={Runtime.Options.RegistryOverlayRoot}, " +
            $"trace={Runtime.Trace.FilePath}, syscalls={Runtime.Options.InterceptSyscalls}, hostDlls={Runtime.Options.PreferHostSystemDlls}, strictImports={Runtime.Options.FailOnUnresolvedImport}");
    }

    public string ReadOutput() => _output.Drain();
    public Task<ProcessExitInfo> RunAsync() => _run ??= Task.Run(RunCoreAsync);

    private async Task<ProcessExitInfo> RunCoreAsync()
    {
        await System.StartAsync();
        return await _idle.Task;
    }

    public Task<ImaginedProcess> StartProcessAsync(string image, DesktopObject? desktop = null, string arguments = "")
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_stop is not null) throw new InvalidOperationException("此会话正在停止。");
        if (_insert is { IsCompleted: false }) throw new InvalidOperationException("正在添加进程。");
        if (desktop is not null && !Runtime.WindowStations.Contains(desktop)) throw new ArgumentException("桌面不存在或已被删除。");
        return _insert = StartProcessCoreAsync(image, desktop, arguments);
    }

    private async Task<ImaginedProcess> StartProcessCoreAsync(string image, DesktopObject? desktop, string arguments)
    {
        await System.StartAsync();
        if (System.IsStopping) throw new OperationCanceledException();
        var shell = System.GetShell(desktop) ?? throw new InvalidOperationException("请先登录此会话。");
        _ = shell.FileSystem.MapPath(image, shell.CurrentDirectory, FileOperation.Execute);
        var path = shell.FileSystem.MapPath(image, shell.CurrentDirectory, FileOperation.Read);
        var process = await System.StartUserProcessAsync(path, desktop, $"\"{image}\" {arguments}".TrimEnd());
        _log.Info($"host inserted process: pid={process.Id}, user={process.Token.User.Name}, image={image}");
        return process;
    }

    public Task StopAsync() => _stop ??= StopCoreAsync();

    private async Task StopCoreAsync()
    {
        _log.Info("host session stopping");
        System.BeginStop();
        _input.Complete();
        _idle.TrySetResult(new ProcessExitInfo(0, false, TimeSpan.Zero));
        if (_insert is not null)
            try { await _insert; }
            catch (OperationCanceledException) { }
            catch (Exception ex) { _log.Error($"inserted guest failed: {ex}"); }
        Windows.CloseAll();
        await System.StopAsync();
        if (_run is not null)
            try { await _run; }
            catch (OperationCanceledException) { }
            catch (Exception ex) { _log.Error($"guest failed: {ex}"); }
        _log.Info("host session stopped");
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed) return;
        _disposed = true;
        try { await StopAsync(); }
        finally
        {
            try { await Task.Run(Runtime.Dispose); }
            finally
            {
                Drawing.Dispose();
                Windows.Dispose();
                _input.Dispose();
                _output.Dispose();
            }
        }
    }
}
