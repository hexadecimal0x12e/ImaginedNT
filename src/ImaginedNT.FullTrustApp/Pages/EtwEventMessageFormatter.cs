using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.RegularExpressions;
using ImaginedNT.FullTrustApp.Hosting;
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

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedDataItem
    {
        public ushort Reserved, Type, Linkage, Size;
        public ulong Data;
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

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr EvtOpenPublisherMetadata(IntPtr session, string publisher, string? logFile, uint locale, uint flags);

    [DllImport("wevtapi.dll")]
    private static extern IntPtr EvtOpenEventMetadataEnum(IntPtr publisher, uint flags);

    [DllImport("wevtapi.dll")]
    private static extern IntPtr EvtNextEventMetadata(IntPtr enumeration, uint flags);

    [DllImport("wevtapi.dll")]
    private static extern bool EvtGetEventMetadataProperty(IntPtr metadata, uint property, uint flags,
        uint size, IntPtr buffer, out uint used);

    [DllImport("wevtapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool EvtFormatMessage(IntPtr publisher, IntPtr evt, uint messageId, uint count,
        IntPtr values, uint flags, uint size, StringBuilder? buffer, out uint used);

    [DllImport("wevtapi.dll")]
    private static extern bool EvtClose(IntPtr handle);

    private static readonly HashSet<(Guid Provider, ushort Id, byte Version, byte Channel, uint Status)> DecodeFailures = new();
    private static readonly Dictionary<Guid, string> ProviderNames = new();
    private static readonly Dictionary<(string Provider, ushort Id, byte Version), uint?> MessageIds = new();

    internal static string GetProviderName(Guid id)
    {
        if (ProviderNames.TryGetValue(id, out var name)) return name;
        try
        {
            using var key = global::Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Publishers\{id:B}");
            name = key?.GetValue(null) as string;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or System.IO.IOException)
        {
            AppRuntime.Log.Info($"ETW publisher lookup failed [{id:B}]: {ex}");
            name = null;
        }
        return ProviderNames[id] = string.IsNullOrWhiteSpace(name) ? id.ToString("B") : name;
    }

    private static string? FormatHostMessage(EtwEventRecord e, IReadOnlyList<string> values)
    {
        var name = GetProviderName(e.ProviderId);
        var publisher = EvtOpenPublisherMetadata(IntPtr.Zero, name, null, 0, 0);
        if (publisher == IntPtr.Zero) return null;
        var strings = new List<IntPtr>();
        var variants = IntPtr.Zero;
        try
        {
            var key = (name, e.EventId, e.Version);
            if (!MessageIds.TryGetValue(key, out var messageId))
            {
                messageId = null;
                var enumeration = EvtOpenEventMetadataEnum(publisher, 0);
                if (enumeration == IntPtr.Zero) return null;
                var buffer = Marshal.AllocHGlobal(16);
                try
                {
                    while (true)
                    {
                        var metadata = EvtNextEventMetadata(enumeration, 0);
                        if (metadata == IntPtr.Zero) break;
                        try
                        {
                            if (!EvtGetEventMetadataProperty(metadata, 0, 0, 16, buffer, out _) ||
                                unchecked((uint)Marshal.ReadInt32(buffer)) != e.EventId) continue;
                            if (!EvtGetEventMetadataProperty(metadata, 1, 0, 16, buffer, out _) ||
                                Marshal.ReadInt32(buffer) != e.Version) continue;
                            if (EvtGetEventMetadataProperty(metadata, 7, 0, 16, buffer, out _))
                                messageId = unchecked((uint)Marshal.ReadInt32(buffer));
                            break;
                        }
                        finally { EvtClose(metadata); }
                    }
                }
                finally
                {
                    Marshal.FreeHGlobal(buffer);
                    EvtClose(enumeration);
                }
                MessageIds[key] = messageId;
            }
            if (messageId is null or uint.MaxValue) return null;
            // EVT_VARIANT is 16 bytes on both architectures; insertion values are Unicode strings.
            variants = Marshal.AllocHGlobal(Math.Max(1, values.Count * 16));
            for (var i = 0; i < values.Count; i++)
            {
                var text = Marshal.StringToHGlobalUni(values[i]);
                strings.Add(text);
                var v = IntPtr.Add(variants, i * 16);
                Marshal.WriteInt64(v, 0);
                Marshal.WriteIntPtr(v, text);
                Marshal.WriteInt32(v, 8, 0);
                Marshal.WriteInt32(v, 12, 1);
            }
            EvtFormatMessage(publisher, IntPtr.Zero, messageId.Value, (uint)values.Count, variants, 8, 0, null, out var size);
            if (size == 0 || Marshal.GetLastWin32Error() != 122) return null;
            var result = new StringBuilder(checked((int)size));
            return EvtFormatMessage(publisher, IntPtr.Zero, messageId.Value, (uint)values.Count, variants, 8,
                size, result, out _) ? result.ToString().TrimEnd('\r', '\n') : null;
        }
        finally
        {
            foreach (var text in strings) Marshal.FreeHGlobal(text);
            if (variants != IntPtr.Zero) Marshal.FreeHGlobal(variants);
            EvtClose(publisher);
        }
    }

    private sealed record FormattedMessage(string? Message, string? Information);
    private static readonly ConditionalWeakTable<EtwEventRecord, FormattedMessage> Messages = new();

    public static string? Format(EtwEventRecord e, out string? information)
    {
        var result = Messages.GetValue(e, record =>
        {
            var message = FormatCore(record, out var details);
            return new FormattedMessage(message, details);
        });
        information = result.Information;
        return result.Message;
    }

    private static string? FormatCore(EtwEventRecord e, out string? information)
    {
        information = null;
        if (e.ProviderTraits.Length >= 3)
        {
            var end = Array.IndexOf(e.ProviderTraits, (byte)0, 2);
            if (end > 2) ProviderNames[e.ProviderId] = Encoding.UTF8.GetString(e.ProviderTraits, 2, end - 2);
        }
        if ((e.HeaderFlags & 4) != 0) return Encoding.Unicode.GetString(e.Payload).TrimEnd('\0');
        if (e.Payload.Length > ushort.MaxValue) return null;
        IntPtr payload = IntPtr.Zero, nativeRecord = IntPtr.Zero, info = IntPtr.Zero;
        var extendedBuffers = new List<IntPtr>();
        var extendedData = IntPtr.Zero;
        try
        {
            var extensions = new List<ExtendedDataItem>();
            void AddExtension(ushort type, byte[] bytes)
            {
                if (bytes.Length == 0) return;
                var p = Marshal.AllocHGlobal(bytes.Length);
                extendedBuffers.Add(p);
                Marshal.Copy(bytes, 0, p, bytes.Length);
                extensions.Add(new ExtendedDataItem { Type = type, Size = checked((ushort)bytes.Length), Data = (ulong)p.ToInt64() });
            }
            AddExtension(0xB, e.EventMetadata);
            AddExtension(0xC, e.ProviderTraits);
            if (e.RelatedActivityId != Guid.Empty) AddExtension(1, e.RelatedActivityId.ToByteArray());
            if (extensions.Count != 0)
            {
                extendedData = Marshal.AllocHGlobal(extensions.Count * Marshal.SizeOf<ExtendedDataItem>());
                for (var i = 0; i < extensions.Count; i++)
                    Marshal.StructureToPtr(extensions[i], IntPtr.Add(extendedData, i * Marshal.SizeOf<ExtendedDataItem>()), false);
            }
            payload = Marshal.AllocHGlobal(Math.Max(1, e.Payload.Length));
            if (e.Payload.Length != 0) Marshal.Copy(e.Payload, 0, payload, e.Payload.Length);
            var record = new EventRecord
            {
                Header = new EventHeader
                {
                    Size = 80,
                    EventProperty = e.EventProperty,
                    Flags = (ushort)(e.HeaderFlags | (extensions.Count == 0 ? 0 : 1)),
                    ProcessId = (uint)e.ProcessId,
                    ThreadId = (uint)e.ThreadId,
                    TimeStamp = e.Timestamp.UtcDateTime.ToFileTimeUtc(),
                    ProviderId = e.ProviderId,
                    Descriptor = new EventDescriptor
                    {
                        Id = e.EventId, Version = e.Version, Channel = e.Channel, Level = e.Level, Opcode = e.Opcode,
                        Task = e.Task, Keyword = e.Keyword
                    },
                    ActivityId = e.ActivityId
                },
                ExtendedDataCount = (ushort)extensions.Count,
                ExtendedData = extendedData,
                UserDataLength = (ushort)e.Payload.Length,
                UserData = payload
            };
            nativeRecord = Marshal.AllocHGlobal(Marshal.SizeOf<EventRecord>());
            Marshal.StructureToPtr(record, nativeRecord, false);

            uint size = 0;
            var infoStatus = TdhGetEventInformation(nativeRecord, 0, IntPtr.Zero, IntPtr.Zero, ref size);
            if (infoStatus != 122 || size < 112)
            {
                if (DecodeFailures.Add((e.ProviderId, e.EventId, e.Version, e.Channel, infoStatus)))
                    AppRuntime.Log.Warn($"ETW metadata unavailable [{e.ProviderId:B}/{e.EventId}]: status={infoStatus}, " +
                        $"version={e.Version}, channel={e.Channel}, payload={e.Payload.Length}, " +
                        $"eventMetadata={e.EventMetadata.Length}, providerTraits={e.ProviderTraits.Length}");
                return FormatHostMessage(e, []);
            }
            info = Marshal.AllocHGlobal(checked((int)size));
            if (TdhGetEventInformation(nativeRecord, 0, IntPtr.Zero, info, ref size) != 0) return null;

            var providerOffset = Marshal.ReadInt32(info, 52);
            if (providerOffset > 0 && providerOffset < size &&
                Marshal.PtrToStringUni(IntPtr.Add(info, providerOffset)) is { Length: > 0 } providerName)
                ProviderNames[e.ProviderId] = providerName;
            var messageOffset = Marshal.ReadInt32(info, 76);
            var template = messageOffset > 0 && messageOffset < size
                ? Marshal.PtrToStringUni(IntPtr.Add(info, messageOffset)) : null;

            var propertyCount = Marshal.ReadInt32(info, 100);
            var topLevelCount = Marshal.ReadInt32(info, 104);
            if (propertyCount < 0 || topLevelCount < 0 || topLevelCount > propertyCount ||
                112L + propertyCount * 24L > size) return null;
            var values = new List<string>();
            var numbers = new Dictionary<int, ushort>();
            var dataOffset = 0;

            string ReadProperty(int index, int depth)
            {
                if ((uint)index >= propertyCount || depth > 32) throw new ArgumentException("Invalid ETW property metadata.");
                var property = IntPtr.Add(info, 112 + index * 24);
                var flags = Marshal.ReadInt32(property);
                var count = unchecked((ushort)Marshal.ReadInt16(property, 16));
                var length = unchecked((ushort)Marshal.ReadInt16(property, 18));
                if ((flags & 4) != 0 && !numbers.TryGetValue(count, out count))
                    throw new ArgumentException("ETW array count is unavailable.");
                if ((flags & 2) != 0 && !numbers.TryGetValue(length, out length))
                    throw new ArgumentException("ETW property length is unavailable.");
                var items = new List<string>();
                for (var j = 0; j < count; j++)
                {
                    if ((flags & 1) != 0)
                    {
                        var start = unchecked((ushort)Marshal.ReadInt16(property, 8));
                        var members = unchecked((ushort)Marshal.ReadInt16(property, 10));
                        var fields = new List<string>();
                        for (var k = 0; k < members; k++) fields.Add(ReadProperty(start + k, depth + 1));
                        items.Add(string.Join(", ", fields));
                        continue;
                    }
                    if ((flags & 0x80) != 0) throw new ArgumentException("Unsupported ETW custom schema.");
                    var inType = unchecked((ushort)Marshal.ReadInt16(property, 8));
                    var outType = unchecked((ushort)Marshal.ReadInt16(property, 10));
                    var mapOffset = Marshal.ReadInt32(property, 12);
                    var mapName = mapOffset > 0 && mapOffset < size
                        ? Marshal.PtrToStringUni(IntPtr.Add(info, mapOffset)) : null;
                    var map = mapName is null ? IntPtr.Zero : GetMapInfo(nativeRecord, mapName);
                    var text = IntPtr.Zero;
                    try
                    {
                        var remaining = checked((ushort)(e.Payload.Length - dataOffset));
                        uint chars = 0;
                        var status = TdhFormatProperty(info, map, (e.HeaderFlags & 0x20) != 0 ? 4u : 8u, inType, outType, length, remaining,
                            IntPtr.Add(payload, dataOffset), ref chars, IntPtr.Zero, out var consumed);
                        if (status != 122 || chars == 0) throw new ArgumentException($"ETW property formatting failed: {status}.");
                        text = Marshal.AllocHGlobal(checked((int)chars));
                        status = TdhFormatProperty(info, map, (e.HeaderFlags & 0x20) != 0 ? 4u : 8u, inType, outType, length, remaining,
                            IntPtr.Add(payload, dataOffset), ref chars, text, out consumed);
                        if (status != 0 || consumed > remaining) throw new ArgumentException($"ETW property formatting failed: {status}.");
                        // Counts and lengths refer to the raw integer, before value-map formatting.
                        if (j == 0 && count == 1)
                        {
                            var value = IntPtr.Add(payload, dataOffset);
                            if (inType is 3 or 4 && consumed >= 1) numbers[index] = Marshal.ReadByte(value);
                            else if (inType is 5 or 6 && consumed >= 2) numbers[index] = unchecked((ushort)Marshal.ReadInt16(value));
                            else if (inType is 7 or 8 or 20 && consumed >= 4 && unchecked((uint)Marshal.ReadInt32(value)) <= ushort.MaxValue)
                                numbers[index] = (ushort)Marshal.ReadInt32(value);
                        }
                        items.Add(Marshal.PtrToStringUni(text) ?? "");
                        dataOffset += consumed;
                    }
                    finally
                    {
                        if (text != IntPtr.Zero) Marshal.FreeHGlobal(text);
                        if (map != IntPtr.Zero) Marshal.FreeHGlobal(map);
                    }
                }
                return string.Join(", ", items);
            }

            for (var i = 0; i < topLevelCount; i++) values.Add(ReadProperty(i, 0));
            var eventNameOffset = Marshal.ReadInt32(info, 92);
            var eventName = eventNameOffset > 0 && eventNameOffset < size
                ? Marshal.PtrToStringUni(IntPtr.Add(info, eventNameOffset)) : null;
            information = string.Join("\n", values.Select((value, i) =>
            {
                var offset = Marshal.ReadInt32(info, 112 + i * 24 + 4);
                var name = offset > 0 && offset < size ? Marshal.PtrToStringUni(IntPtr.Add(info, offset)) : null;
                return string.IsNullOrEmpty(name) ? value : $"{name}: {value}";
            }));

            if (!string.IsNullOrWhiteSpace(eventName)) information = eventName + "\n" + information;
            return FormatHostMessage(e, values) ?? (string.IsNullOrWhiteSpace(template) ? null : ReplaceInsertions(template, values));
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or ArgumentException or OverflowException)
        {
            AppRuntime.Log.Info($"ETW message formatting failed [{e.ProviderId:B}/{e.EventId}]: {ex}");
            return null;
        }
        finally
        {
            foreach (var p in extendedBuffers) Marshal.FreeHGlobal(p);
            if (extendedData != IntPtr.Zero) Marshal.FreeHGlobal(extendedData);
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

    private static string ReplaceInsertions(string template, IReadOnlyList<string> values)
    {
        var end = template.IndexOf("%0", StringComparison.Ordinal);
        if (end >= 0) template = template[..end];
        return Regex.Replace(template, @"%%|%[nrbt]|%([1-9][0-9]*)(?:![^!]*!)?", match =>
        {
            if (match.Value == "%%") return "%";
            if (match.Value == "%n") return "\r\n";
            if (match.Value == "%r") return "\r";
            if (match.Value == "%t") return "\t";
            if (match.Value == "%b") return " ";
            var index = int.Parse(match.Groups[1].Value) - 1;
            return (uint)index < values.Count ? values[index] : throw new ArgumentException("ETW message insertion is unavailable.");
        }).TrimEnd('\r', '\n');
    }
}
