using System.Diagnostics;
using System.Globalization;
using System.Text;
using ImaginedNT.FullTrustApp.Hosting;

namespace ImaginedNT.FullTrustApp.MockWindows;

/// <summary>
/// Runs the tested host-mode cmd.exe in its own process and bridges its redirected stdin/stdout
/// to the session's console.  An in-process second runtime conflicts with the full Windows
/// installation runtime, so the command interpreter is isolated behind the ImaginedNT.Host
/// entry point (the same path exercised by the command-line host).
/// </summary>
internal sealed class ExternalConsoleShell
{
    private readonly Process _process;
    private readonly VirtualConsole _console;
    private readonly CancellationTokenSource _cancellation = new();
    private readonly Thread _output;
    private readonly Thread _errors;
    private readonly Thread _input;
    private readonly Thread _watch;
    private readonly Encoding _encoding;
    private int _stopped;

    internal int ProcessId => _process.Id;

    private ExternalConsoleShell(Process process, VirtualConsole console, Encoding encoding)
    {
        _process = process;
        _console = console;
        _encoding = encoding;
        _output = new Thread(ReadOutput) { IsBackground = true, Name = "Console shell output" };
        _errors = new Thread(ReadErrors) { IsBackground = true, Name = "Console shell errors" };
        _input = new Thread(PumpInput) { IsBackground = true, Name = "Console shell input" };
        _watch = new Thread(Watch) { IsBackground = true, Name = "Console shell watch" };
    }

    internal static ExternalConsoleShell Start(string userName, VirtualConsole console,
        Action<ExternalConsoleShell, int>? exited)
    {
        var hostDll = FindHost() ?? throw new FileNotFoundException(
            "找不到 ImaginedNT.Host.dll；请先构建 src/ImaginedNT.Host。");
        // Public is visible to both the packaged app and the packaged child host; packaged
        // LocalAppData redirection can otherwise hide seeded files from the command interpreter.
        var shellRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments),
            "ImaginedNT", "console-shell");
        Directory.CreateDirectory(shellRoot);
        SeedShellRoot(shellRoot);
        var encoding = Encoding.GetEncoding(CultureInfo.CurrentCulture.TextInfo.OEMCodePage);
        var start = new ProcessStartInfo
        {
            FileName = FindDotnet(),
            Arguments = $"\"{hostDll}\" run \"C:\\Windows\\System32\\cmd.exe\" --sandbox \"{shellRoot}\"",
            WorkingDirectory = Path.GetDirectoryName(hostDll)!,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            StandardOutputEncoding = encoding
        };
        start.Environment["USERNAME"] = userName;
        start.Environment["USERPROFILE"] = $@"C:\Users\{userName}";
        start.Environment["COMSPEC"] = @"C:\Windows\System32\cmd.exe";
        start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1";
        start.Environment["DOTNET_NOLOGO"] = "1";
        var process = Process.Start(start) ?? throw new InvalidOperationException("无法启动命令提示符宿主。");
        var shell = new ExternalConsoleShell(process, console, encoding) { Exited = exited };
        shell._output.Start();
        shell._errors.Start();
        shell._input.Start();
        shell._watch.Start();
        AppRuntime.Log.Info($"external console shell started: hostPid={process.Id}, host={hostDll}, root={shellRoot}");
        return shell;
    }

    private Action<ExternalConsoleShell, int>? Exited { get; set; }

    private void ReadOutput()
    {
        try
        {
            var reader = _process.StandardOutput;
            var buffer = new char[4096];
            while (!_cancellation.IsCancellationRequested)
            {
                var count = reader.Read(buffer, 0, buffer.Length);
                if (count <= 0) break;
                _console.Write(new string(buffer, 0, count));
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException) { }
        catch (Exception ex) { AppRuntime.Log.Warn($"external console output: {ex}"); }
    }

    private void ReadErrors()
    {
        try
        {
            var reader = _process.StandardError;
            var buffer = new char[2048];
            while (!_cancellation.IsCancellationRequested)
            {
                var count = reader.Read(buffer, 0, buffer.Length);
                if (count <= 0) break;
                var text = new string(buffer, 0, count).Trim();
                if (text.Length == 0) continue;
                if (text.StartsWith("ImaginedNT:", StringComparison.Ordinal))
                    AppRuntime.Log.Info($"console shell host: {text}");
                else
                    _console.WriteLine(text);
            }
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException) { }
        catch (Exception ex) { AppRuntime.Log.Warn($"external console stderr: {ex}"); }
    }

    private void PumpInput()
    {
        try
        {
            var writer = new StreamWriter(_process.StandardInput.BaseStream, _encoding)
            {
                AutoFlush = true,
                NewLine = "\r\n"
            };
            while (!_cancellation.IsCancellationRequested)
            {
                var line = _console.ReadLineAsync(_cancellation.Token).GetAwaiter().GetResult();
                if (line is null) break;
                writer.WriteLine(line);
            }
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or ObjectDisposedException) { }
        catch (Exception ex) { AppRuntime.Log.Warn($"external console input: {ex}"); }
    }

    private void Watch()
    {
        var code = -1;
        try
        {
            _process.WaitForExit();
            code = _process.ExitCode;
        }
        catch (Exception ex) { AppRuntime.Log.Warn($"external console wait: {ex.Message}"); }
        finally
        {
            if (Interlocked.Exchange(ref _stopped, 1) == 0)
            {
                _console.WriteLine($"\r\n命令提示符已退出（代码 {code}）。");
                try { Exited?.Invoke(this, code); }
                catch (Exception ex) { AppRuntime.Log.Warn($"external console exit callback: {ex}"); }
            }
        }
    }

    internal async Task StopAsync()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0) return;
        _cancellation.Cancel();
        try
        {
            if (!_process.HasExited) _process.Kill(entireProcessTree: true);
        }
        catch { }
        await Task.Run(() =>
        {
            _output.Join(2000);
            _errors.Join(2000);
            _input.Join(2000);
            _watch.Join(2000);
        });
        _process.Dispose();
    }

    public ValueTask DisposeAsync() => new(StopAsync());

    private static void SeedShellRoot(string root)
    {
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "docs"));
            var readme = Path.Combine(root, "readme.txt");
            if (!File.Exists(readme))
                File.WriteAllText(readme,
                    "ImaginedNT console shell\r\n" +
                    "======================\r\n" +
                    "This is the guest command prompt's C: drive (a host-mode sandbox).\r\n" +
                    "Try: dir, type readme.txt, echo hello, ver, cd docs, cd .., exit\r\n");
            var hello = Path.Combine(root, "docs", "hello.txt");
            if (!File.Exists(hello))
                File.WriteAllText(hello, "hello from the ImaginedNT console sandbox\r\n");
        }
        catch (Exception ex)
        {
            AppRuntime.Log.Warn($"console shell sandbox seed failed: {ex.Message}");
        }
    }

    private static string FindDotnet()
    {
        var host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        if (!string.IsNullOrWhiteSpace(host) && File.Exists(host)) return host;
        var programFiles = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var dotnet = Path.Combine(programFiles, "dotnet", "dotnet.exe");
        return File.Exists(dotnet) ? dotnet : "dotnet";
    }

    private static string? FindHost()
    {
        var direct = Path.Combine(AppContext.BaseDirectory, "console-host", "ImaginedNT.Host.dll");
        if (File.Exists(direct)) return direct;
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        for (var depth = 0; depth < 10 && directory is not null; depth++, directory = directory.Parent)
        {
            foreach (var configuration in new[] { "Debug", "Release" })
            {
                var candidate = Path.Combine(directory.FullName, "src", "ImaginedNT.Host", "bin",
                    configuration, "net10.0", "ImaginedNT.Host.dll");
                if (File.Exists(candidate)) return candidate;
            }
        }
        return null;
    }
}
