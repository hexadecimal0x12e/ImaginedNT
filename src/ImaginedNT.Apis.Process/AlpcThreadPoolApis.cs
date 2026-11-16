using ImaginedNT.Core.Diagnostics;

namespace ImaginedNT.Core.Runtime;

public static class AlpcThreadPoolApis
{
    [VirtualApi("ntdll.dll", "TpCallbackSendAlpcMessageOnCompletion", ApiCategory.Synchronization)]
    private static ulong SendOnCompletion(ApiCallContext c)
    {
        var args = new ulong[16];
        args[0] = c.Arg(1); // PortHandle
        args[1] = c.Arg(2); // Flags
        args[2] = c.Arg(3); // SendMessage
        var send = new ApiCallContext(c.Process, c.Thread, "ntdll.dll", "NtAlpcSendWaitReceivePort", 0,
            c.ReturnAddress, args, c.ReturnAddressSlot);
        var status = AlpcApis.SendWaitReceive(send);
        c.Runtime.Trace.Emit(TraceKind.Api,
            $"threadpool ALPC reply sent: pid={c.Process.Id}, tid={c.Thread.Id}, status=0x{status:X8}",
            c.Process.Id, c.Thread.Id);
        return status;
    }
}
