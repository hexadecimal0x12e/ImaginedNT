using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Channels;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal sealed class LogConsole : IDisposable
{
    private const uint CreateNewConsole = 0x10;
    private readonly SafeProcessHandle _process;
    private readonly NamedPipeServerStream _pipe;
    private readonly Channel<string> _lines = Channel.CreateUnbounded<string>(
        new UnboundedChannelOptions { SingleReader = true });
    private readonly CancellationTokenSource _stop = new();

    public Task Output { get; }
    public bool HasExited => WaitForSingleObject(_process, 0) == 0;

    public LogConsole()
    {
        var pipeName = $"ImaginedNT.Log.{Guid.NewGuid():N}";
        _pipe = new NamedPipeServerStream(pipeName, PipeDirection.Out, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
        try
        {
            var script = $$"""
                $ErrorActionPreference = 'Stop'
                $Host.UI.RawUI.WindowTitle = 'ImaginedNT 实时日志'
                [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
                $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', '{{pipeName}}', [IO.Pipes.PipeDirection]::In)
                try {
                    $pipe.Connect(10000)
                    $reader = [IO.StreamReader]::new($pipe, [Text.Encoding]::UTF8)
                    while ($null -ne ($line = $reader.ReadLine())) { [Console]::WriteLine($line) }
                } finally { $pipe.Dispose() }
                """;
            var exe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            var command = new StringBuilder($"\"{exe}\" -NoLogo -NoProfile -NonInteractive -EncodedCommand " +
                Convert.ToBase64String(Encoding.Unicode.GetBytes(script)));
            var startup = new StartupInfo { Size = Marshal.SizeOf<StartupInfo>() };
            if (!CreateProcess(exe, command, 0, 0, false, CreateNewConsole, 0, null, ref startup, out var process))
                throw new Win32Exception(Marshal.GetLastWin32Error());
            _process = new SafeProcessHandle(process.Process, ownsHandle: true);
            CloseHandle(process.Thread);
        }
        catch
        {
            _pipe.Dispose();
            _stop.Dispose();
            throw;
        }

        Output = SendAsync(_stop.Token);
    }

    public void WriteLine(string line) => _lines.Writer.TryWrite(line);

    private async Task SendAsync(CancellationToken token)
    {
        await _pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
        using var writer = new StreamWriter(_pipe, new UTF8Encoding(false), leaveOpen: true);
        while (await _lines.Reader.WaitToReadAsync(token).ConfigureAwait(false))
        {
            for (var i = 0; i < 128 && _lines.Reader.TryRead(out var line); i++)
            {
                token.ThrowIfCancellationRequested();
                await writer.WriteLineAsync(line.AsMemory(), token).ConfigureAwait(false);
            }
            await writer.FlushAsync(token).ConfigureAwait(false);
        }
    }

    public void Dispose()
    {
        _lines.Writer.TryComplete();
        _stop.Cancel();
        if (!HasExited) TerminateProcess(_process, 0);
        _process.Dispose();
        _pipe.Dispose();
        _stop.Dispose();
        _ = Output.Exception;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Size;
        public nint Reserved, Desktop, Title;
        public int X, Y, Width, Height, Columns, Rows, FillAttribute, Flags;
        public short ShowWindow, ReservedSize;
        public nint ReservedData, StandardInput, StandardOutput, StandardError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateProcessW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcess(string application, StringBuilder commandLine, nint processAttributes,
        nint threadAttributes, bool inheritHandles, uint flags, nint environment, string? directory,
        ref StartupInfo startup, out ProcessInformation process);

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle handle, uint milliseconds);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TerminateProcess(SafeProcessHandle process, uint exitCode);

    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint handle);
}
