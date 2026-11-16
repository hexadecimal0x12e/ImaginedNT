using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class TopologyApis
{
    [VirtualApi("ntdll.dll", "NtQuerySystemInformationEx", ApiCategory.System, "ntdll!ZwQuerySystemInformationEx")]
    private static ulong QuerySystemInformationEx(ApiCallContext c)
    {
        if (c.Arg32(0) == 181) return QuerySupportedProcessorArchitectures(c);
        if (c.Arg32(0) is not (55 or 60 or 107 or 108))
        {
            c.Runtime.Trace.Warn($"NtQuerySystemInformationEx: unsupported class={c.Arg32(0)}, inputLength={c.Arg32(2)}, outputLength={c.Arg32(4)}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.InvalidInfoClass;
        }
        if ((c.Arg32(2) != 0 && !c.Memory.IsReadable(c.Arg(1), c.Arg32(2))) ||
            (c.Arg32(4) != 0 && !c.Memory.IsWritable(c.Arg(3), c.Arg32(4))) ||
            (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 4))) return NtStatus.AccessViolation;
        return HostQuerySystemInformationEx(c.Arg32(0), (nint)c.Arg(1), c.Arg32(2), (nint)c.Arg(3), c.Arg32(4), (nint)c.Arg(5));
    }

    private static ulong QuerySupportedProcessorArchitectures(ApiCallContext c)
    {
        const uint required = 4;
        if (c.Arg32(2) != 8 || !c.Memory.IsReadable(c.Arg(1), 8) ||
            (c.Arg32(4) != 0 && !c.Memory.IsWritable(c.Arg(3), c.Arg32(4))) ||
            (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 4))) return NtStatus.AccessViolation;
        if (c.Arg(5) != 0) c.Write(c.Arg(5), required);
        if (c.Arg32(4) < required) return NtStatus.BufferTooSmall;
        var processHandle = c.Read<ulong>(c.Arg(1));
        var flags = 0x00010000u | 0x00020000u | 0x00040000u;
        if (processHandle != 0) flags |= 0x00080000;
        c.Write(c.Arg(3), 0x8664u | flags);
        return NtStatus.Success;
    }

    [DllImport("ntdll.dll", EntryPoint = "NtQuerySystemInformationEx", ExactSpelling = true)]
    private static extern uint HostQuerySystemInformationEx(uint infoClass, nint input, uint inputLength, nint output, uint outputLength, nint returnLength);
}
