namespace ImaginedNT.Core.Runtime;

/// <summary>
/// The WinRT error-origination entry points.
///
/// WIL reports failures by resolving <c>RoOriginateError</c> out of combase and calling it with the
/// failing HRESULT, so redirecting these exports turns every tolerated-but-logged failure of the
/// guest into a trace line.  The message is the WinRT string built for the error (usually
/// <c>fileName(line)\function</c>), which is exactly the context needed to tell a harmless
/// diagnostic failure (<c>AsyncCausalityTracer</c>) from one that aborts a feature.
///
/// The shims answer TRUE (the error was originated) and do not create an error-info object: guests
/// only read that back through <c>GetRestrictedErrorInfo</c>, which this runtime leaves to the guest
/// combase, and none of the callers depend on the round trip to make progress.
/// </summary>
public static partial class WinRtErrorApis
{
    private const int FramesLogged = 10;
    private const int MaxLogsPerSite = 6;
    private static readonly Dictionary<string, int> Hits = [];
    private static readonly object Gate = new();

    [VirtualApi("combase.dll", "RoOriginateError", ApiCategory.Com)]
    [VirtualApi("api-ms-win-core-winrt-error-l1-1-0.dll", "RoOriginateError", ApiCategory.Com)]
    [VirtualApi("api-ms-win-core-winrt-error-l1-1-1.dll", "RoOriginateError", ApiCategory.Com)]
    private static ulong OriginateError(ApiCallContext c)
    {
        var hr = c.Arg32(0);
        var message = WinRtStrings.TryDecode(c, c.Arg(1), out var probe);
        Note(c, "RoOriginateError", hr, message, probe);
        return 1;
    }

    [VirtualApi("combase.dll", "RoOriginateErrorW", ApiCategory.Com)]
    [VirtualApi("api-ms-win-core-winrt-error-l1-1-0.dll", "RoOriginateErrorW", ApiCategory.Com)]
    private static ulong OriginateErrorW(ApiCallContext c)
    {
        var hr = c.Arg32(0);
        string? message = null;
        try
        {
            var count = c.Arg32(1);
            message = count == 0 ? string.Empty : c.ReadUnicodeString(c.Arg(2));
            if (message is { Length: > 400 }) message = message[..400];
        }
        catch
        {
            message = null;
        }
        Note(c, "RoOriginateErrorW", hr, message, "pcwstr");
        return 1;
    }

    [VirtualApi("combase.dll", "RoOriginateLanguageException", ApiCategory.Com)]
    [VirtualApi("api-ms-win-core-winrt-error-l1-1-0.dll", "RoOriginateLanguageException", ApiCategory.Com)]
    private static ulong OriginateLanguageException(ApiCallContext c)
    {
        var hr = c.Arg32(0);
        var message = WinRtStrings.TryDecode(c, c.Arg(1), out var probe);
        Note(c, "RoOriginateLanguageException", hr, message, probe);
        return 1;
    }

    /// <summary>Traces the first few failures per (process, caller, HRESULT), with the guest stack.</summary>
    private static void Note(ApiCallContext c, string api, uint hr, string? message, string probe)
    {
        var caller = c.Process.DescribeAddress(c.ReturnAddress);
        var key = $"{c.Process.Id}|{api}|{caller}|{hr:X8}";
        int count;
        lock (Gate)
        {
            Hits.TryGetValue(key, out count);
            Hits[key] = ++count;
        }
        if (count > MaxLogsPerSite && count % 256 != 0) return;

        var stack = new System.Text.StringBuilder();
        for (var i = 1; i <= FramesLogged; i++)
        {
            if (c.ReturnAddressSlot == 0) break;
            ulong frame;
            try { frame = c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)(i * 8)); }
            catch { break; }
            if (frame == 0) continue;
            stack.Append(' ').Append(c.Process.DescribeAddress(frame));
        }
        var text = message is null ? "?" : $"'{message}'";
        c.Runtime.Trace.Info($"{api} hit #{count}: hr=0x{hr:X8}, caller={caller}, message={text} ({probe})" +
            (stack.Length > 0 ? $", stack:{stack}" : string.Empty), c.Process.Id, c.Thread.Id);
    }
}
