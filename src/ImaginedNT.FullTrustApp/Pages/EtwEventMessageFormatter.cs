using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using ImaginedNT.Core.Diagnostics;

namespace ImaginedNT.FullTrustApp.Pages;

internal static class EtwEventMessageFormatter
{
    [StructLayout(LayoutKind.Sequential)]
    private struct EventDescriptor
    {
        public ushort Id;
        public byte Version, Channel, Level, Opcode;
        public ushort Task;
        public ulong Keyword;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventHeader
    {
        public ushort Size, HeaderType, Flags, EventProperty;
        public uint ThreadId, ProcessId;
        public long TimeStamp;
        public Guid ProviderId;
        public EventDescriptor Descriptor;
        public uint KernelTime, UserTime;
        public Guid ActivityId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct EventRecord
    {
        public EventHeader Header;
        public ushort ProcessorIndex;
        public byte LoggerId, Padding;
        public ushort ExtendedDataCount, UserDataLength;
        public IntPtr ExtendedData, UserData, UserContext;
    }

    [DllImport("tdh.dll")]
    private static extern uint TdhGetEventInformation(IntPtr record, uint contextCount, IntPtr context,
        IntPtr buffer, ref uint bufferSize);

    [DllImport("tdh.dll")]
    private static extern uint TdhFormatProperty(IntPtr eventInfo, IntPtr mapInfo, uint pointerSize,
        ushort inType, ushort outType, ushort propertyLength, ushort userDataLength, IntPtr userData,
        ref uint bufferSize, IntPtr buffer, out ushort consumed);

    [DllImport("tdh.dll", CharSet = CharSet.Unicode)]
    private static extern uint TdhGetEventMapInformation(IntPtr record, string mapName, IntPtr buffer, ref uint bufferSize);

    public static string? Format(EtwEventRecord e)
    {
        if (e.Payload.Length > ushort.MaxValue) return null;
        IntPtr payload = IntPtr.Zero, nativeRecord = IntPtr.Zero, info = IntPtr.Zero;
        try
        {
            payload = Marshal.AllocHGlobal(Math.Max(1, e.Payload.Length));
            if (e.Payload.Length != 0) Marshal.Copy(e.Payload, 0, payload, e.Payload.Length);
            var record = new EventRecord
            {
                Header = new EventHeader
                {
                    Size = 80,
                    Flags = 0x40,
                    ProcessId = (uint)e.ProcessId,
                    ThreadId = (uint)e.ThreadId,
                    TimeStamp = e.Timestamp.UtcDateTime.ToFileTimeUtc(),
                    ProviderId = e.ProviderId,
                    Descriptor = new EventDescriptor
                    {
                        Id = e.EventId, Version = e.Version, Level = e.Level, Opcode = e.Opcode,
                        Task = e.Task, Keyword = e.Keyword
                    },
                    ActivityId = e.ActivityId
                },
                UserDataLength = (ushort)e.Payload.Length,
                UserData = payload
            };
            nativeRecord = Marshal.AllocHGlobal(Marshal.SizeOf<EventRecord>());
            Marshal.StructureToPtr(record, nativeRecord, false);

            uint size = 0;
            if (TdhGetEventInformation(nativeRecord, 0, IntPtr.Zero, IntPtr.Zero, ref size) != 122 || size == 0) return null;
            info = Marshal.AllocHGlobal(checked((int)size));
            if (TdhGetEventInformation(nativeRecord, 0, IntPtr.Zero, info, ref size) != 0) return null;

            var messageOffset = Marshal.ReadInt32(info, 76);
            if (messageOffset <= 0 || messageOffset >= size) return null;
            var template = Marshal.PtrToStringUni(IntPtr.Add(info, messageOffset));
            if (string.IsNullOrWhiteSpace(template)) return null;

            var propertyCount = Marshal.ReadInt32(info, 104);
            var values = new List<string>(Math.Min(propertyCount, 64));
            var dataOffset = 0;
            for (var i = 0; i < propertyCount && i < 64; i++)
            {
                if (dataOffset >= e.Payload.Length)
                {
                    values.Add("(null)");
                    continue;
                }
                var property = IntPtr.Add(info, 112 + i * 24);
                var inType = unchecked((ushort)Marshal.ReadInt16(property, 8));
                var outType = unchecked((ushort)Marshal.ReadInt16(property, 10));
                var length = unchecked((ushort)Marshal.ReadInt16(property, 18));
                var mapOffset = Marshal.ReadInt32(property, 12);
                var mapName = mapOffset > 0 && mapOffset < size ? Marshal.PtrToStringUni(IntPtr.Add(info, mapOffset)) : null;
                var map = mapName is null ? IntPtr.Zero : GetMapInfo(nativeRecord, mapName);
                var remaining = (ushort)(e.Payload.Length - dataOffset);
                uint chars = 0;
                var status = TdhFormatProperty(info, map, 8, inType, outType, length, remaining,
                    IntPtr.Add(payload, dataOffset), ref chars, IntPtr.Zero, out var consumed);
                if (status != 122 || chars == 0)
                {
                    if (map != IntPtr.Zero) Marshal.FreeHGlobal(map);
                    values.Add("(unavailable)");
                    continue;
                }
                var text = Marshal.AllocHGlobal(checked((int)chars));
                try
                {
                    status = TdhFormatProperty(info, map, 8, inType, outType, length, remaining,
                        IntPtr.Add(payload, dataOffset), ref chars, text, out consumed);
                    if (status != 0) values.Add("(unavailable)");
                    else values.Add(consumed == 0 ? "(null)" : Marshal.PtrToStringUni(text) ?? "");
                    dataOffset += consumed;
                }
                finally
                {
                    Marshal.FreeHGlobal(text);
                    if (map != IntPtr.Zero) Marshal.FreeHGlobal(map);
                }
            }

            return ReplaceInsertions(template, values);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ArgumentException or OverflowException)
        {
            return null;
        }
        finally
        {
            if (info != IntPtr.Zero) Marshal.FreeHGlobal(info);
            if (nativeRecord != IntPtr.Zero) Marshal.FreeHGlobal(nativeRecord);
            if (payload != IntPtr.Zero) Marshal.FreeHGlobal(payload);
        }
    }

    private static IntPtr GetMapInfo(IntPtr record, string mapName)
    {
        uint size = 0;
        if (TdhGetEventMapInformation(record, mapName, IntPtr.Zero, ref size) != 122 || size == 0) return IntPtr.Zero;
        var map = Marshal.AllocHGlobal(checked((int)size));
        if (TdhGetEventMapInformation(record, mapName, map, ref size) == 0) return map;
        Marshal.FreeHGlobal(map);
        return IntPtr.Zero;
    }

    private static string ReplaceInsertions(string template, IReadOnlyList<string> values) =>
        Regex.Replace(template, @"%([1-9][0-9]*)(?:![^!]*!)?", match =>
        {
            var index = int.Parse(match.Groups[1].Value) - 1;
            return (uint)index < values.Count ? values[index] : "(unavailable)";
        }).TrimEnd('\r', '\n');
}
