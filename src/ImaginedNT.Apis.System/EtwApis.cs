using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class EtwApis
{
    [VirtualApi("advapi32.dll", "StartTraceW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "StartTraceW", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-controller-l1-1-0.dll", "StartTraceW", ApiCategory.System)]
    private static ulong StartTrace(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(1), 2) || !c.Memory.IsWritable(c.Arg(0), 8) || !c.Memory.IsWritable(c.Arg(2), 120)) return 87;
        var name = c.ReadUnicodeString(c.Arg(1));
        if (c.Runtime.Etw.HasActiveSession(name)) return 183;
        var handle = c.Runtime.Etw.StartSession(name);
        c.Write(c.Arg(0), handle);
        c.Write(c.Arg(2) + 8, handle);
        c.Runtime.Trace.Emit(TraceKind.Api, $"ETW session started: {name}, handle=0x{handle:X}", c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("advapi32.dll", "ControlTraceW", ApiCategory.System)]
    [VirtualApi("sechost.dll", "ControlTraceW", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-controller-l1-1-0.dll", "ControlTraceW", ApiCategory.System)]
    private static ulong ControlTrace(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(2), 120)) return 87;
        var handle = c.Arg(0) != 0 ? c.Arg(0) : c.Read<ulong>(c.Arg(2) + 8);
        if (c.Arg32(3) == 1) return c.Runtime.Etw.StopSession(handle) ? 0UL : 4201UL;
        if (c.Arg32(3) is 0 or 2 or 3)
        {
            if (c.Runtime.Etw.FindSession(handle) is not { } session) return 4201;
            c.Write(c.Arg(2) + 88, 0u);
            c.Write(c.Arg(2) + 92, checked((uint)Math.Min(session.EventsWritten, uint.MaxValue)));
            return 0;
        }
        return 87;
    }

    [VirtualApi("advapi32.dll", "EnableTraceEx2", ApiCategory.System)]
    [VirtualApi("sechost.dll", "EnableTraceEx2", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-controller-l1-1-0.dll", "EnableTraceEx2", ApiCategory.System)]
    private static ulong EnableTraceEx2(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(1), 16)) return 87;
        var provider = new Guid(c.ReadBytes(c.Arg(1), 16));
        if (c.Arg32(2) is not (0 or 1)) return 87;
        return c.Runtime.Etw.EnableProvider(c.Arg(0), provider, (byte)c.Arg32(3), c.Arg(4), c.Arg(5), c.Arg32(2) == 1)
            ? 0UL : 4201UL;
    }

    [VirtualApi("advapi32.dll", "EventActivityIdControl", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventActivityIdControl", ApiCategory.System)]
    private static ulong EventActivityIdControl(ApiCallContext c)
    {
        var operation = c.Arg32(0);
        if (operation is not (1 or 2 or 3 or 4 or 5) || !c.Memory.IsWritable(c.Arg(1), 16)) return 87;
        if ((operation is 2 or 4) && !c.Memory.IsReadable(c.Arg(1), 16)) return 87;
        var current = c.Thread.EtwActivityId;
        var requested = operation is 2 or 4 ? new Guid(c.ReadBytes(c.Arg(1), 16)) : Guid.Empty;
        if (operation is 1 or 4) c.WriteBytes(c.Arg(1), current.ToByteArray());
        if (operation is 2 or 4) c.Thread.EtwActivityId = requested;
        if (operation is 3 or 5)
        {
            current = Guid.NewGuid();
            c.WriteBytes(c.Arg(1), current.ToByteArray());
            if (operation == 5) c.Thread.EtwActivityId = current;
        }
        return 0;
    }

    [VirtualApi("advapi32.dll", "EventRegister", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventRegister", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventRegister", ApiCategory.System)]
    private static ulong EventRegister(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(0), 16) || !c.Memory.IsWritable(c.Arg(3), 8)) return 87;
        var provider = new Guid(c.ReadBytes(c.Arg(0), 16));
        var handle = c.Runtime.Etw.RegisterProvider(provider, c.Process.Id);
        c.Write(c.Arg(3), handle);
        c.Runtime.Trace.Emit(TraceKind.Api, $"ETW provider registered: {provider:B}, handle=0x{handle:X}", c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("advapi32.dll", "EventUnregister", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventUnregister", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventUnregister", ApiCategory.System)]
    private static ulong EventUnregister(ApiCallContext c) =>
        c.Runtime.Etw.UnregisterProvider(c.Arg(0), c.Process.Id) ? 0UL : 6UL;

    [VirtualApi("ntdll.dll", "EtwEventSetInformation", ApiCategory.System)]
    [VirtualApi("advapi32.dll", "EventSetInformation", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventSetInformation", ApiCategory.System)]
    private static ulong EventSetInformation(ApiCallContext c)
    {
        if (!c.Runtime.Etw.IsProviderRegistered(c.Arg(0), c.Process.Id)) return 6;
        if (c.Arg32(1) == 3)
        {
            if (c.Arg32(3) != 1 || !c.Memory.IsReadable(c.Arg(2), 1)) return 87;
            return c.Runtime.Etw.SetUseDescriptorType(c.Arg(0), c.Process.Id, c.Read<byte>(c.Arg(2)) != 0) ? 0UL : 6UL;
        }
        if (c.Arg32(1) != 2) return c.Arg32(1) == 1 ? 0UL : 87UL;
        var length = c.Arg32(3);
        if (length < 3 || length > ushort.MaxValue || !c.Memory.IsReadable(c.Arg(2), length)) return 87;
        return c.Runtime.Etw.SetProviderTraits(c.Arg(0), c.Process.Id, c.ReadBytes(c.Arg(2), (int)length)) ? 0UL : 6UL;
    }

    [VirtualApi("advapi32.dll", "EventWrite", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventWrite", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventWrite", ApiCategory.System)]
    private static ulong EventWrite(ApiCallContext c) => WriteEvent(c, c.Arg(0), c.Arg(1), 0, 0,
        c.Arg32(2), c.Arg(3));

    [VirtualApi("advapi32.dll", "EventEnabled", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventEnabled", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventEnabled", ApiCategory.System)]
    private static ulong EventEnabled(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(1), 16)) return 0;
        return c.Runtime.Etw.IsProviderEnabled(c.Arg(0), c.Process.Id, c.Read<byte>(c.Arg(1) + 4), c.Read<ulong>(c.Arg(1) + 8)) ? 1UL : 0UL;
    }

    [VirtualApi("advapi32.dll", "EventProviderEnabled", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventProviderEnabled", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwProviderEnabled", ApiCategory.System)]
    private static ulong EventProviderEnabled(ApiCallContext c) =>
        c.Runtime.Etw.IsProviderEnabled(c.Arg(0), c.Process.Id, (byte)c.Arg32(1), c.Arg(2)) ? 1UL : 0UL;

    [VirtualApi("advapi32.dll", "EventWriteTransfer", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventWriteTransfer", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventWriteTransfer", ApiCategory.System)]
    private static ulong EventWriteTransfer(ApiCallContext c) => WriteEvent(c, c.Arg(0), c.Arg(1), c.Arg(2), c.Arg(3),
        c.Arg32(4), c.Arg(5));

    [VirtualApi("advapi32.dll", "EventWriteEx", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventWriteEx", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventWriteEx", ApiCategory.System)]
    private static ulong EventWriteEx(ApiCallContext c) => WriteEvent(c, c.Arg(0), c.Arg(1), c.Arg(4), c.Arg(5),
        c.Arg32(6), c.Arg(7));

    [VirtualApi("ntdll.dll", "EtwEventWriteFull", ApiCategory.System)]
    private static ulong EventWriteFull(ApiCallContext c) => WriteEvent(c, c.Arg(0), c.Arg(1), c.Arg(3), c.Arg(4),
        c.Arg32(5), c.Arg(6), (ushort)c.Arg32(2));

    [VirtualApi("advapi32.dll", "EventWriteString", ApiCategory.System)]
    [VirtualApi("api-ms-win-eventing-provider-l1-1-0.dll", "EventWriteString", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "EtwEventWriteString", ApiCategory.System)]
    private static ulong EventWriteString(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(3), 2)) return 87;
        var text = c.ReadUnicodeString(c.Arg(3));
        var handle = c.Arg(0);
        if (!c.Runtime.Etw.IsProviderRegistered(handle, c.Process.Id)) return 6;
        var level = (byte)c.Arg32(1);
        var keyword = c.Arg(2);
        if (!c.Runtime.Etw.ShouldCollect(handle, c.Process.Id, level, keyword)) return 0;
        c.Runtime.Etw.Write(handle, c.Process.Id, c.Thread.Id, c.Thread.EtwActivityId, Guid.Empty, 0, 0, level, 0, 0,
            keyword, System.Text.Encoding.Unicode.GetBytes(text + "\0"), headerFlags: 0x44);
        return 0;
    }

    private static ulong WriteEvent(ApiCallContext c, ulong handle, ulong descriptor, ulong activityId,
        ulong relatedActivityId, uint count, ulong data, ushort eventProperty = 0)
    {
        if (!c.Memory.IsReadable(descriptor, 16) || count > 128 || (count != 0 && !c.Memory.IsReadable(data, count * 16UL))) return 87;
        if (!c.Runtime.Etw.IsProviderRegistered(handle, c.Process.Id)) return 6;
        var level = c.Read<byte>(descriptor + 4);
        var keyword = c.Read<ulong>(descriptor + 8);
        var payload = c.Runtime.Etw.ShouldCollect(handle, c.Process.Id, level, keyword) ? new List<byte>() : null;
        byte[]? eventMetadata = null, providerTraits = null;
        var useTypes = payload is not null && c.Runtime.Etw.UsesDescriptorType(handle, c.Process.Id);
        var totalLength = 0L;
        for (var i = 0; i < count; i++)
        {
            var item = data + (ulong)(i * 16);
            var address = c.Read<ulong>(item);
            var length = c.Read<uint>(item + 8);
            if (length > 0x10000 || (totalLength += length) > 0xFFFF || (length != 0 && !c.Memory.IsReadable(address, length))) return 13;
            if (payload is null) continue;
            byte[] bytes = length == 0 ? [] : c.ReadBytes(address, (int)length);
            var type = useTypes ? c.Read<byte>(item + 12) : (byte)0;
            if (type == 1) eventMetadata = bytes;
            else if (type == 2) providerTraits = bytes;
            else if (type == 0) payload.AddRange(bytes);
        }
        var eventId = c.Read<ushort>(descriptor);
        var version = c.Read<byte>(descriptor + 2);
        var opcode = c.Read<byte>(descriptor + 5);
        var task = c.Read<ushort>(descriptor + 6);
        if ((activityId != 0 && !c.Memory.IsReadable(activityId, 16)) ||
            (relatedActivityId != 0 && !c.Memory.IsReadable(relatedActivityId, 16))) return 87;
        if (payload is null) return 0;
        var activity = activityId == 0 ? c.Thread.EtwActivityId : new Guid(c.ReadBytes(activityId, 16));
        var related = relatedActivityId == 0 ? Guid.Empty : new Guid(c.ReadBytes(relatedActivityId, 16));
        var success = c.Runtime.Etw.Write(handle, c.Process.Id, c.Thread.Id, activity, related, eventId, version,
            level, opcode, task, keyword, payload.ToArray(), c.Read<byte>(descriptor + 3), eventMetadata, providerTraits, eventProperty: eventProperty);
        if (success && c.Runtime.Trace.VerboseMode) c.Runtime.Trace.Emit(TraceKind.Api,
            $"ETW event: id={eventId}, level={level}, opcode={opcode}, task={task}, bytes={payload.Count}, " +
            $"descriptor={c.Process.DescribeAddress(descriptor)}, caller={c.Process.DescribeAddress(c.ReturnAddress)}, " +
            $"payload={Convert.ToHexString(payload.ToArray(), 0, Math.Min(64, payload.Count))}",
            c.Process.Id, c.Thread.Id);
        return 0;
    }
}
