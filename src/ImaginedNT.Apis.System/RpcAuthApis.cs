using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// RPC server authentication helpers.  LSM registers the LSMApi endpoint with Negotiate; the
/// guest SSPI path in turn asks the guest LSASS for a local policy handle, which this image
/// cannot provide yet, so LsmStartSession aborts before LogonUI can connect.  In the virtual
/// single-machine environment RPC authentication is not enforced: advertise a stable principal
/// and accept the registration so the session manager can publish its interface.
/// </summary>
public static class RpcAuthApis
{
    [PartiallyImaginedApi("rpcrt4.dll", "RpcServerInqDefaultPrincNameW", ApiCategory.System)]
    [PartiallyImaginedApi("rpcrt4.dll", "RpcServerInqDefaultPrincNameA", ApiCategory.System)]
    private static ulong InqDefaultPrincName(ApiCallContext c)
    {
        if (c.Arg(1) == 0) return 87; // RPC_S_INVALID_ARG
        var name = "SYSTEM\0";
        var bytes = (c.Name.EndsWith('A') ? Encoding.ASCII : Encoding.Unicode).GetBytes(name);
        var memory = LocalAlloc(0x40, (nuint)bytes.Length);
        if (memory == 0) return 14; // RPC_S_OUT_OF_MEMORY
        Marshal.Copy(bytes, 0, memory, bytes.Length);
        c.Write(c.Arg(1), (ulong)memory);
        c.Runtime.Trace.Info($"RpcServerInqDefaultPrincName -> SYSTEM (authnSvc=0x{c.Arg32(0):X})",
            c.Process.Id, c.Thread.Id);
        return 0; // RPC_S_OK
    }

    [PartiallyImaginedApi("rpcrt4.dll", "RpcServerRegisterAuthInfoW", ApiCategory.System)]
    [PartiallyImaginedApi("rpcrt4.dll", "RpcServerRegisterAuthInfoA", ApiCategory.System)]
    private static ulong RegisterAuthInfo(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"RpcServerRegisterAuthInfo accepted: authnSvc=0x{c.Arg32(1):X}, principal=0x{c.Arg(0):X}",
            c.Process.Id, c.Thread.Id);
        return 0; // RPC_S_OK
    }

    // Endpoint registration lives in RpcEndpointBrokerApis: it records the published endpoint so
    // that clients of the same interface can be handed it directly instead of going through the
    // guest endpoint mapper, which cannot answer lookups in this image.

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint LocalAlloc(uint flags, nuint size);
}
