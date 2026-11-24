using System.Runtime.CompilerServices;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal static class VirtualGpuCounterApis
{
    private const uint InvalidHandle = 0xC0000BBC;
    private const uint InvalidArgument = 0xC0000BBD;
    private const uint NoCounter = 0xC0000BB9;
    private const uint NoData = 0x800007D5;

    private sealed class Query
    {
        public bool Collected;
        public HashSet<ulong> Counters { get; } = [];
    }

    private sealed class ProcessQueries
    {
        public ulong NextHandle;
        public Dictionary<ulong, Query> Queries { get; } = [];
        public Dictionary<ulong, Query> Counters { get; } = [];
    }

    private static readonly ConditionalWeakTable<ImaginedProcess, ProcessQueries> States = new();
    private static readonly HashSet<string> Paths = new(StringComparer.OrdinalIgnoreCase)
    {
        @"\GPU Engine(*)\Running Time",
        @"\GPU Engine(*)\Utilization Percentage",
        @"\GPU Adapter Memory(*)\Total Committed",
        @"\GPU Adapter Memory(*)\Dedicated Usage",
        @"\GPU Adapter Memory(*)\Shared Usage",
        @"\GPU Local Adapter Memory(*)\Local Usage",
        @"\GPU Non Local Adapter Memory(*)\Non Local Usage",
        @"\GPU Process Memory(*)\Total Committed",
        @"\GPU Process Memory(*)\Dedicated Usage",
        @"\GPU Process Memory(*)\Shared Usage",
        @"\GPU Process Memory(*)\Local Usage",
        @"\GPU Process Memory(*)\Non Local Usage"
    };

    [VirtualApi("pdh.dll", "PdhOpenQueryW", ApiCategory.System)]
    private static ulong OpenQuery(ApiCallContext c)
    {
        if (c.Arg(0) != 0 || !c.Memory.IsWritable(c.Arg(2), 8)) return InvalidArgument;
        var state = States.GetOrCreateValue(c.Process);
        lock (state)
        {
            var handle = ++state.NextHandle;
            c.Write(c.Arg(2), handle);
            state.Queries.Add(handle, new Query());
        }
        return 0;
    }

    [VirtualApi("pdh.dll", "PdhAddCounterW", ApiCategory.System)]
    private static ulong AddCounter(ApiCallContext c)
    {
        if (c.Arg(1) == 0 || !c.Memory.IsWritable(c.Arg(3), 8)) return InvalidArgument;
        var state = States.GetOrCreateValue(c.Process);
        lock (state)
        {
            if (!state.Queries.TryGetValue(c.Arg(0), out var query)) return InvalidHandle;
            if (!Paths.Contains(c.ReadUnicodeString(c.Arg(1)))) return NoCounter;
            var handle = ++state.NextHandle;
            c.Write(c.Arg(3), handle);
            query.Counters.Add(handle);
            state.Counters.Add(handle, query);
        }
        return 0;
    }

    [VirtualApi("pdh.dll", "PdhCollectQueryData", ApiCategory.System)]
    private static ulong Collect(ApiCallContext c)
    {
        var state = States.GetOrCreateValue(c.Process);
        lock (state)
        {
            if (!state.Queries.TryGetValue(c.Arg(0), out var query)) return InvalidHandle;
            if (query.Counters.Count == 0) return NoData;
            query.Collected = true;
        }
        return 0;
    }

    [VirtualApi("pdh.dll", "PdhGetRawCounterArrayW", ApiCategory.System)]
    [VirtualApi("pdh.dll", "PdhGetFormattedCounterArrayW", ApiCategory.System)]
    private static ulong GetCounterArray(ApiCallContext c)
    {
        var size = c.Name == "PdhGetRawCounterArrayW" ? c.Arg(1) : c.Arg(2);
        var count = c.Name == "PdhGetRawCounterArrayW" ? c.Arg(2) : c.Arg(3);
        if (!c.Memory.IsWritable(size, 4) || !c.Memory.IsWritable(count, 4)) return InvalidArgument;
        var state = States.GetOrCreateValue(c.Process);
        lock (state)
        {
            if (!state.Counters.TryGetValue(c.Arg(0), out var query)) return InvalidHandle;
            if (!query.Collected) return NoData;
            c.Write(size, 0u);
            c.Write(count, 0u);
        }
        return 0;
    }

    [VirtualApi("pdh.dll", "PdhCloseQuery", ApiCategory.System)]
    private static ulong CloseQuery(ApiCallContext c)
    {
        var state = States.GetOrCreateValue(c.Process);
        lock (state)
        {
            if (!state.Queries.Remove(c.Arg(0), out var query)) return InvalidHandle;
            foreach (var counter in query.Counters) state.Counters.Remove(counter);
        }
        return 0;
    }
}
