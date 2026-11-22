using System.Runtime.InteropServices;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Diagnostic: records the error message termsrv formats when its ServiceMain gives up, then
/// forwards the ANSI vsnprintf call to the host CRT unchanged.
/// </summary>
public static class MsvcrtAnsiDiagnostics
{
    [PartiallyImaginedApi("msvcrt.dll", "_vsnprintf", ApiCategory.File)]
    private static ulong Vsnprintf(ApiCallContext c)
    {
        if (c.Process.CommandLine.Contains("TermService", StringComparison.OrdinalIgnoreCase))
        {
            var format = c.ReadAnsiString(c.Arg(2));
            var args = new System.Text.StringBuilder();
            var va = c.Arg(3);
            for (var i = 0; i < 8 && va != 0; i++)
            {
                ulong value;
                try { value = c.Memory.Read<ulong>(va + (ulong)i * 8); }
                catch { break; }
                args.Append($" 0x{value:X}");
                if (value is > 0x10000 and < 0x00007FFFFFFFFFFF && c.Memory.IsReadable(value, 2))
                {
                    try
                    {
                        var text = c.ReadAnsiString(value);
                        if (text.Length is > 0 and < 200)
                            args.Append($"('{text}')");
                    }
                    catch { }
                }
            }
            c.Runtime.Trace.Info($"_vsnprintf(TermService) format='{format}' args:{args}", c.Process.Id, c.Thread.Id);
        }
        return (ulong)(long)HostVsnprintf((nint)(long)c.Arg(0), (nuint)c.Arg(1), (nint)(long)c.Arg(2), (nint)(long)c.Arg(3));
    }

    [DllImport("msvcrt.dll", EntryPoint = "_vsnprintf", SetLastError = false)]
    private static extern int HostVsnprintf(nint buffer, nuint count, nint format, nint args);
}
