using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;

namespace ImaginedNT.Core.Runtime;

public static class TraceControlApis
{
    [VirtualApi("ntdll.dll", "NtTraceControl", ApiCategory.System, "ntdll!ZwTraceControl")]
    private static ulong TraceControl(ApiCallContext c)
    {
        if (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 4)) return NtStatus.AccessViolation;
        if (c.Arg32(0) == 12)
        {
            if (c.Arg32(2) != 0) return NtStatus.InvalidParameter;
            if (c.Arg(5) != 0) c.Write(c.Arg(5), 16u);
            if (c.Arg32(4) < 16) return NtStatus.BufferTooSmall;
            c.Write(c.Arg(3), Guid.NewGuid());
            return NtStatus.Success;
        }
        if (c.Arg32(0) == 15)
        {
            var providers = c.Runtime.Etw.SnapshotProviders();
            var required = checked((uint)(providers.Count * 16));
            if (c.Arg(5) != 0) c.Write(c.Arg(5), required);
            if (c.Arg32(4) < required) return NtStatus.BufferTooSmall;
            if (required != 0 && !c.Memory.IsWritable(c.Arg(3), required)) return NtStatus.AccessViolation;
            for (var i = 0; i < providers.Count; i++) c.WriteBytes(c.Arg(3) + (ulong)(i * 16), providers[i].ToByteArray());
            return NtStatus.Success;
        }
        if (c.Arg32(0) == 30)
        {
            var length = c.Arg32(2);
            if (length < 16 || !c.Memory.IsReadable(c.Arg(1), length)) return NtStatus.InvalidParameter;
            var traits = c.ReadBytes(c.Arg(1), checked((int)length));
            c.Runtime.Etw.SetProviderTraits(new Guid(traits.AsSpan(0, 16)), traits[16..]);
            if (c.Arg(5) != 0) c.Write(c.Arg(5), 0u);
            return NtStatus.Success;
        }
        if (c.Arg32(0) != 27)
        {
            c.Runtime.Trace.Warn($"NtTraceControl: unsupported function={c.Arg32(0)}, inputLength={c.Arg32(2)}, outputLength={c.Arg32(4)}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        // Windows 10 uses a 32-bit event handle for EtwAddNotificationEvent.
        if (c.Arg32(2) != 4 || c.Arg32(4) != 0) return NtStatus.InfoLengthMismatch;
        var handle = c.Read<uint>(c.Arg(1));
        ImaginedHandle? ev = null;
        if (handle != 0)
        {
            var status = c.Handles.TryGet(handle, 2, out var obj);
            if (status != NtStatus.Success) return status;
            if (obj is not EventObject) return NtStatus.ObjectTypeMismatch;
            status = c.Handles.AcquireNative(handle, true, out ev);
            if (status != NtStatus.Success) return status;
        }
        // Keep the notification event until it is replaced or the process exits.
        if (!c.Process.SetTraceNotificationEvent(ev))
        {
            ev?.Release();
            return NtStatus.ProcessIsTerminating;
        }
        if (c.Arg(5) != 0) c.Write(c.Arg(5), 0u);
        c.Runtime.Trace.Emit(TraceKind.Info, $"trace notification event registered: handle=0x{handle:X}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }
}
