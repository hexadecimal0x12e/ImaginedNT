using System.Runtime.CompilerServices;
using ImaginedNT.Core.Io;

namespace ImaginedNT.Core.Runtime;

public static class ConsoleOutputBridge
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, Sink> Sinks = new();

    public static void Register(ImaginedRuntime runtime, Func<ImaginedProcess, (Stream Input, Stream Output)?> resolve) =>
        Sinks.Add(runtime, new Sink(resolve));

    public static void BindStandardHandles(ImaginedProcess process)
    {
        if (Sinks.TryGetValue(process.Runtime, out var sink) && sink.BindDeviceHandles?.Invoke(process) == true && sink.OpenDevice is not null &&
            sink.OpenDevice(process, @"\Device\ConDrv\Input") is { } input &&
            sink.OpenDevice(process, @"\Device\ConDrv\Output") is { } output &&
            sink.OpenDevice(process, @"\Device\ConDrv\Error") is { } error)
        {
            using (input)
            using (output)
            using (error) process.BindConsole(input, output, error);
            return;
        }
        if (Resolve(process) is { } console) process.BindConsole(console.Input, console.Output);
    }

    public static bool TryWrite(ImaginedProcess process, ReadOnlySpan<byte> bytes)
        => TryWrite(process, 0, bytes);

    public static bool TryWrite(ImaginedProcess process, ulong handle, ReadOnlySpan<byte> bytes)
    {
        if (Sinks.TryGetValue(process.Runtime, out var sink) && sink.Write is not null &&
            sink.Write(process, handle, bytes.ToArray())) return true;
        if (Resolve(process) is not { } console) return false;
        console.Output.Write(bytes);
        return true;
    }

    public static bool TryRead(ImaginedProcess process, ulong handle, int capacity, bool unicode, out byte[] bytes)
    {
        bytes = [];
        if (!Sinks.TryGetValue(process.Runtime, out var sink) || sink.Read is null) return false;
        var result = sink.Read(process, handle, capacity, unicode);
        bytes = result.Bytes;
        return result.Handled;
    }

    public static FileObject? OpenDevice(ImaginedProcess process, string path) =>
        Sinks.TryGetValue(process.Runtime, out var sink) ? sink.OpenDevice?.Invoke(process, path) : null;

    public static bool ConnectChild(ImaginedProcess parent, ImaginedThread child, bool newConsole, string? title) =>
        Sinks.TryGetValue(parent.Runtime, out var sink) && sink.ConnectChild?.Invoke(parent, child, newConsole, title) == true;

    public static void BindConsole(ImaginedProcess process)
    {
        if (!Sinks.TryGetValue(process.Runtime, out var sink) || sink.OpenDevice is null) return;
        if (sink.OpenDevice(process, @"\Device\ConDrv\Input") is not { } input ||
            sink.OpenDevice(process, @"\Device\ConDrv\Output") is not { } output ||
            sink.OpenDevice(process, @"\Device\ConDrv\Error") is not { } error) return;
        using (input)
        using (output)
        using (error) process.BindConsole(input, output, error);
    }

    private static (Stream Input, Stream Output)? Resolve(ImaginedProcess process) =>
        Sinks.TryGetValue(process.Runtime, out var sink) ? sink.Resolve(process) : null;

    private sealed record Sink(Func<ImaginedProcess, (Stream Input, Stream Output)?> Resolve,
        Func<ImaginedProcess, string, FileObject?>? OpenDevice = null,
        Func<ImaginedProcess, ulong, byte[], bool>? Write = null,
        Func<ImaginedProcess, ulong, int, bool, (bool Handled, byte[] Bytes)>? Read = null,
        Func<ImaginedProcess, bool>? BindDeviceHandles = null,
        Func<ImaginedProcess, ImaginedThread, bool, string?, bool>? ConnectChild = null);

    public static void Register(ImaginedRuntime runtime, Func<ImaginedProcess, (Stream Input, Stream Output)?> resolve,
        Func<ImaginedProcess, string, FileObject?> openDevice,
        Func<ImaginedProcess, ulong, byte[], bool>? write = null,
        Func<ImaginedProcess, ulong, int, bool, (bool Handled, byte[] Bytes)>? read = null,
        Func<ImaginedProcess, bool>? bindDeviceHandles = null,
        Func<ImaginedProcess, ImaginedThread, bool, string?, bool>? connectChild = null) =>
        Sinks.Add(runtime, new Sink(resolve, openDevice, write, read, bindDeviceHandles, connectChild));
}
