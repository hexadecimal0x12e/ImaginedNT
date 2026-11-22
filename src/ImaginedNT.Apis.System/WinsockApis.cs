using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Winsock bootstrap for services that only need a valid WSADATA before doing session work.
/// The guest ws2_32 fails WSAStartup with WSASYSNOTREADY because the virtual image has no AFD
/// socket provider; TermService treats that as fatal and exits before creating its session
/// notification state.  Report a usable Winsock 2.2 environment so the service can continue.
/// </summary>
public static class WinsockApis
{
    [PartiallyImaginedApi("ws2_32.dll", "WSAStartup", ApiCategory.System)]
    private static ulong WsaStartup(ApiCallContext c)
    {
        var version = c.Arg32(0);
        var data = c.Arg(1);
        c.Runtime.Trace.Info($"WSAStartup(0x{version:X}) requested", c.Process.Id, c.Thread.Id);
        if (data != 0)
        {
            if (!c.Memory.IsWritable(data, 408)) return 10022; // WSAEINVAL
            var bytes = new byte[408];
            BitConverter.TryWriteBytes(bytes.AsSpan(0), (ushort)0x0202);
            BitConverter.TryWriteBytes(bytes.AsSpan(2), (ushort)0x0202);
            var desc = System.Text.Encoding.ASCII.GetBytes("ImaginedNT virtual Winsock");
            desc.CopyTo(bytes, 4);
            var status = System.Text.Encoding.ASCII.GetBytes("Running");
            status.CopyTo(bytes, 261);
            BitConverter.TryWriteBytes(bytes.AsSpan(390), (ushort)0x7FFF);
            BitConverter.TryWriteBytes(bytes.AsSpan(392), (ushort)0x8000);
            c.WriteBytes(data, bytes);
        }
        return 0;
    }

    [PartiallyImaginedApi("ws2_32.dll", "WSACleanup", ApiCategory.System)]
    private static ulong WsaCleanup(ApiCallContext c) => 0;
}
