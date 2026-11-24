using System.Buffers.Binary;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal static class VirtualPerformanceCounterApis
{
    private const int DataHeaderSize = 16;
    private const int ItemHeaderSize = 32;

    private sealed class CounterQuery : NtObject
    {
        public override ObjectType ObjectType => ObjectType.Unknown;
        public List<ulong> ItemMasks { get; } = [];
    }

    [VirtualApi("kernelbase.dll", "PcwCreateQuery", ApiCategory.System,
        "api-ms-win-core-pcw-l1-1-0.dll!PcwCreateQuery")]
    private static ulong CreateQuery(ApiCallContext c)
    {
        if (c.Arg(1) != 0 || !c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.InvalidParameter;
        using var query = new CounterQuery();
        c.Write(c.Arg(0), c.Handles.Create(query, 0));
        return NtStatus.Success;
    }

    [VirtualApi("kernelbase.dll", "PcwAddQueryItem", ApiCategory.System,
        "api-ms-win-core-pcw-l1-1-0.dll!PcwAddQueryItem")]
    private static ulong AddQueryItem(ApiCallContext c)
    {
        if (c.Handles.TryGet(c.Arg(1), 0, out var obj) != NtStatus.Success || obj is not CounterQuery query)
            return NtStatus.InvalidHandle;
        if (!c.Memory.IsWritable(c.Arg(0), 4) ||
            !c.Memory.IsReadable(c.Arg(3), 16) || !c.Memory.IsReadable(c.Arg(4), 16))
            return NtStatus.InvalidParameter;
        lock (query)
        {
            query.ItemMasks.Add(c.Arg(6));
            c.Write(c.Arg(0), (uint)query.ItemMasks.Count);
        }
        return NtStatus.Success;
    }

    [VirtualApi("kernelbase.dll", "PcwCollectData", ApiCategory.System,
        "api-ms-win-core-pcw-l1-1-0.dll!PcwCollectData")]
    private static ulong CollectData(ApiCallContext c)
    {
        if (c.Handles.TryGet(c.Arg(0), 0, out var obj) != NtStatus.Success || obj is not CounterQuery query)
            return NtStatus.InvalidHandle;
        if (!c.Memory.IsWritable(c.Arg(3), 4)) return NtStatus.InvalidParameter;
        lock (query)
        {
            int size = DataHeaderSize + ItemHeaderSize * query.ItemMasks.Count;
            c.Write(c.Arg(3), (uint)size);
            if (c.Arg32(2) < size) return 0x80000005;
            if (!c.Memory.IsWritable(c.Arg(1), (ulong)size)) return NtStatus.AccessViolation;

            // Keep each query item's header even when it has no virtual counter instances.
            var data = new byte[size];
            BinaryPrimitives.WriteInt32LittleEndian(data, size);
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(4), DataHeaderSize);
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(8), query.ItemMasks.Count);
            for (int i = 0; i < query.ItemMasks.Count; i++)
            {
                var item = data.AsSpan(DataHeaderSize + i * ItemHeaderSize, ItemHeaderSize);
                BinaryPrimitives.WriteInt32LittleEndian(item, ItemHeaderSize);
                BinaryPrimitives.WriteInt32LittleEndian(item[4..], ItemHeaderSize);
                BinaryPrimitives.WriteUInt64LittleEndian(item[16..], query.ItemMasks[i]);
            }
            c.WriteBytes(c.Arg(1), data);
        }
        return NtStatus.Success;
    }
}
