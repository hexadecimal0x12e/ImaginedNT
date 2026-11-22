namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Client-side rpcrt4 helpers the image imports directly.
///
/// <c>I_RpcExceptionFilter</c> is the <c>__except</c> filter that wraps every <c>NdrClientCall</c>.
/// Windows maps the exception code to "keep searching" for a fixed set of fatal codes and to
/// "execute the handler" (which turns the exception into an RPC error) for everything else.  The
/// guest's call only succeeds or fails on that decision, so the filter is reproduced verbatim; the
/// trace line it emits is the only place where the exception the guest raised becomes visible.
/// </summary>
public static class RpcClientApis
{
    /// <summary>Codes rpcrt4 passes to the outer handlers (its switch table at rpcrt4+0xF6DD8).</summary>
    private static readonly uint[] PassThroughCodes =
    [
        0xC0000005, 0xC0000194, 0xC00000AA, 0x80000002, 0xC0000096, 0xC000001D, 0x80000003,
        0xC00000FD, 0xC0000235, 0xC0000006, 0xC0000420, 0xC0000409, 0x80000001, 0xC00002C9
    ];

    [VirtualApi("rpcrt4.dll", "I_RpcExceptionFilter", ApiCategory.System)]
    private static ulong ExceptionFilter(ApiCallContext c)
    {
        var code = c.Arg32(0);
        var passThrough = Array.IndexOf(PassThroughCodes, code) >= 0;
        if (code is not (0x80000003 or 0x80000004))
        {
            // The stack names the rpcrt4 routine whose try/except body faulted, which separates a
            // transport failure from an NDR unmarshalling failure.
            var frames = new System.Text.StringBuilder();
            for (var i = 0; i < 10 && c.ReturnAddressSlot != 0; i++)
            {
                ulong frame;
                try { frame = c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)i * 8); }
                catch { break; }
                frames.Append(' ').Append(c.Process.DescribeAddress(frame));
            }
            c.Runtime.Trace.Warn($"rpcrt4!I_RpcExceptionFilter: code=0x{code:X8}, passThrough={passThrough}, " +
                $"caller={c.Process.DescribeAddress(c.ReturnAddress)}, pid={c.Process.Id}, frames:{frames}",
                c.Process.Id, c.Thread.Id);
        }
        return passThrough ? 0UL : 1UL;
    }
}
