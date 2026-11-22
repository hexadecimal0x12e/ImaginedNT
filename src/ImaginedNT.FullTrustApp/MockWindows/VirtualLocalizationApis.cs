using System.Text;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

/// <summary>
/// Preferred UI language APIs for the image-mode session.
///
/// The text-mode logon UI queries the preferred UI languages while it builds its window and treats a
/// failure as fatal (it ends up in WIL error reporting and never paints).  The runtime has no MUI
/// database, so the image's language (zh-CN) is answered here in both the documented formats:
/// MUI_LANGUAGE_NAME returns BCP-47 names and the default returns the native display name.
/// </summary>
internal static class VirtualLocalizationApis
{
    private const uint MuiLanguageName = 0x0000_0008;
    private const int InsufficientBuffer = 122;

    private static readonly string[] LanguageNames = ["zh-CN"];
    private static readonly string[] NativeNames = ["中文(中国)"];

    [VirtualApi("kernel32.dll", "GetSystemPreferredUILanguages", ApiCategory.System, "kernelbase!GetSystemPreferredUILanguages")]
    [VirtualApi("kernel32.dll", "GetUserPreferredUILanguages", ApiCategory.System, "kernelbase!GetUserPreferredUILanguages")]
    [VirtualApi("kernel32.dll", "GetThreadPreferredUILanguages", ApiCategory.System, "kernelbase!GetThreadPreferredUILanguages")]
    private static ulong GetPreferredUILanguages(ApiCallContext c)
    {
        var languages = (c.Arg32(0) & MuiLanguageName) != 0 ? LanguageNames : NativeNames;
        var blob = string.Join('\0', languages) + "\0\0";
        var required = (uint)blob.Length;

        var count = c.Arg(1);
        var buffer = c.Arg(2);
        var sizePtr = c.Arg(3);
        var capacity = sizePtr != 0 ? c.Read<uint>(sizePtr) : 0;

        if (count != 0) c.Write(count, (uint)languages.Length);
        if (buffer != 0 && sizePtr != 0 && capacity >= required)
        {
            c.WriteBytes(buffer, Encoding.Unicode.GetBytes(blob));
            c.Write(sizePtr, required);
            return 1;
        }

        if (sizePtr != 0) c.Write(sizePtr, required);
        // A size-only query (null buffer or zero capacity) is success: the caller allocates and
        // calls again.  Only a genuinely too-small buffer is ERROR_INSUFFICIENT_BUFFER.
        if (buffer == 0 || capacity == 0) return 1;
        c.SetLastError(InsufficientBuffer);
        return 0;
    }

    /// <summary>LANGID for zh-CN, the language configured in this image.</summary>
    private const uint ChineseSimplified = 0x0804;

    [VirtualApi("kernel32.dll", "GetUserDefaultUILanguage", ApiCategory.System, "kernelbase!GetUserDefaultUILanguage")]
    [VirtualApi("kernel32.dll", "GetSystemDefaultUILanguage", ApiCategory.System, "kernelbase!GetSystemDefaultUILanguage")]
    [VirtualApi("kernel32.dll", "GetThreadUILanguage", ApiCategory.System, "kernelbase!GetThreadUILanguage")]
    private static ulong GetDefaultUILanguage(ApiCallContext c) => ChineseSimplified;

    /// <summary>
    /// Thread UI language setters.  The kernelbase/ntdll implementations walk the MUI database, which
    /// this runtime does not have; answering directly keeps the logon UI's localization setup from
    /// failing before it paints.
    /// </summary>
    [VirtualApi("kernel32.dll", "SetThreadUILanguage", ApiCategory.System, "kernelbase!SetThreadUILanguage")]
    private static ulong SetThreadUILanguage(ApiCallContext c) => ChineseSimplified;

    [VirtualApi("ntdll.dll", "RtlSetThreadPreferredUILanguages", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "RtlGetThreadPreferredUILanguages", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "RtlQueryDefaultUILanguage", ApiCategory.System)]
    private static ulong RtlPreferredUILanguages(ApiCallContext c)
    {
        if (c.Name.Contains("UILanguages", StringComparison.Ordinal)) return GetPreferredUILanguages(c);
        if (c.Arg(0) != 0) c.Write(c.Arg(0), ChineseSimplified);
        return 0;
    }
}
