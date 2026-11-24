using ImaginedNT.Core.Diagnostics;

namespace ImaginedNT.Tests;

internal static class TraceLogTests
{
    public static void Register(List<(string, Action)> tests)
    {
        tests.Add(("TraceLog returns the latest event safely", ReturnsLatestEvent));
        tests.Add(("TraceLog publishes written events", PublishesWrittenEvents));
    }

    private static void PublishesWrittenEvents()
    {
        using var log = new TraceLog();
        TraceEvent? written = null;
        log.EventWritten += traceEvent => written = traceEvent;

        log.Info("streamed");

        Assert.Equal("streamed", written?.Message, "published event message");
    }

    private static void ReturnsLatestEvent()
    {
        using var log = new TraceLog();
        Assert.False(log.TryGetLatest(out _), "empty log has no latest event");

        log.Info("first");
        log.Info("latest");

        Assert.True(log.TryGetLatest(out var latest), "non-empty log has a latest event");
        Assert.Equal("latest", latest.Message, "latest event message");
    }
}
