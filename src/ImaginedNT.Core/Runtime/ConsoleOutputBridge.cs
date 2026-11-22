using System.Runtime.CompilerServices;

namespace ImaginedNT.Core.Runtime;

public static class ConsoleOutputBridge
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, Sink> Sinks = new();

    public static void Register(ImaginedRuntime runtime, Func<ImaginedProcess, (Stream Input, Stream Output)?> resolve) =>
        Sinks.Add(runtime, new Sink(resolve));

    public static void BindStandardHandles(ImaginedProcess process)
    {
        if (Resolve(process) is { } console) process.BindConsole(console.Input, console.Output);
    }

    public static bool TryWrite(ImaginedProcess process, ReadOnlySpan<byte> bytes)
    {
        if (Resolve(process) is not { } console) return false;
        console.Output.Write(bytes);
        return true;
    }

    private static (Stream Input, Stream Output)? Resolve(ImaginedProcess process) =>
        Sinks.TryGetValue(process.Runtime, out var sink) ? sink.Resolve(process) : null;

    private sealed record Sink(Func<ImaginedProcess, (Stream Input, Stream Output)?> Resolve);
}
