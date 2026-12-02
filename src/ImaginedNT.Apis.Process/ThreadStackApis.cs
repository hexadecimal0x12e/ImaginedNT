using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ThreadStackApis
{
    [VirtualApi("kernel32.dll", "SetThreadStackGuarantee", ApiCategory.Thread, "kernelbase!SetThreadStackGuarantee")]
    private static ulong SetThreadStackGuarantee(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(0), 4) || !c.Memory.IsWritable(c.Arg(0), 4))
            return BoolResult(c, false, 998);
        var size = c.Read<uint>(c.Arg(0));
        // Guest code executes on this host thread's native stack.
        if (!HostSetThreadStackGuarantee(ref size))
        {
            var error = Marshal.GetLastPInvokeError();
            c.Runtime.Trace.Warn($"SetThreadStackGuarantee failed: requested={c.Read<uint>(c.Arg(0))}, error={error}", c.Process.Id, c.Thread.Id);
            return BoolResult(c, false, error);
        }
        c.Write(c.Arg(0), size);
        return 1;
    }

    [DllImport("kernel32.dll", EntryPoint = "SetThreadStackGuarantee", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostSetThreadStackGuarantee(ref uint size);
}
