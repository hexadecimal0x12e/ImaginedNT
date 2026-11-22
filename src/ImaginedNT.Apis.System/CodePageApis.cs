using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static partial class CodePageApis
{
    private static uint DefaultLocale(ApiCallContext c, bool user, bool install = false)
    {
        if (c.Runtime.Installation is not null)
        {
            var store = RegistryStore.Get(c.Runtime, c.Process.FileSystem.Root);
            lock (store.Gate)
            {
                var key = user ? RegistryStore.Find(store.Root(0x80000001, c.Thread.EffectiveToken.User.Sid), @"Control Panel\International") : null;
                if (key is not null && key.Values.TryGetValue("Locale", out var value) && value.Type == 1 &&
                    uint.TryParse(Encoding.Unicode.GetString(value.Data).TrimEnd('\0'), System.Globalization.NumberStyles.HexNumber,
                        null, out var locale)) return locale;
                key = RegistryStore.Find(store.Root(0x80000002), @"SYSTEM\CurrentControlSet\Control\Nls\Language");
                if (key is not null && key.Values.TryGetValue(install ? "InstallLanguage" : "Default", out value) && value.Type == 1 &&
                    uint.TryParse(Encoding.Unicode.GetString(value.Data).TrimEnd('\0'), System.Globalization.NumberStyles.HexNumber,
                        null, out locale)) return locale;
            }
        }
        return HostGetSystemDefaultLCID();
    }

    [VirtualApi("kernel32.dll", "GetUserDefaultLCID", ApiCategory.System, "kernelbase!GetUserDefaultLCID")]
    [VirtualApi("kernel32.dll", "GetSystemDefaultLCID", ApiCategory.System, "kernelbase!GetSystemDefaultLCID")]
    [VirtualApi("kernel32.dll", "GetUserDefaultLangID", ApiCategory.System, "kernelbase!GetUserDefaultLangID")]
    [VirtualApi("kernel32.dll", "GetSystemDefaultLangID", ApiCategory.System, "kernelbase!GetSystemDefaultLangID")]
    private static ulong GetDefaultLocale(ApiCallContext c)
    {
        var locale = DefaultLocale(c, c.Name.Contains("User"));
        return c.Name.EndsWith("LangID", StringComparison.Ordinal) ? locale & 0xFFFF : locale;
    }

    [VirtualApi("user32.dll", "GetKeyboardLayoutList", ApiCategory.Gui, "win32u!NtUserGetKeyboardLayoutList")]
    private static ulong GetKeyboardLayoutList(ApiCallContext c)
    {
        if (c.ArgInt32(0) < 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        if (c.Arg32(0) == 0 || c.Arg(1) == 0) return 1;
        if (!c.Memory.IsWritable(c.Arg(1), 8)) return BoolResult(c, false, 998);
        c.Write(c.Arg(1), (ulong)(DefaultLocale(c, true) & 0xFFFF) * 0x10001);
        return 1;
    }

    [VirtualApi("user32.dll", "GetKeyboardLayout", ApiCategory.Gui)]
    private static ulong GetKeyboardLayout(ApiCallContext c) => (ulong)(DefaultLocale(c, true) & 0xFFFF) * 0x10001;

    internal static uint SystemCodePage(ApiCallContext c, bool oem)
    {
        if (c.Runtime.Options.WindowsInstallationRoot is not null)
        {
            var store = RegistryStore.Get(c.Runtime, c.Process.FileSystem.Root);
            lock (store.Gate)
            {
                var key = RegistryStore.Find(store.Root(0x80000002), @"SYSTEM\CurrentControlSet\Control\Nls\CodePage");
                if (key is not null && key.Values.TryGetValue(oem ? "OEMCP" : "ACP", out var value) && value.Type == 1 &&
                    uint.TryParse(Encoding.Unicode.GetString(value.Data).TrimEnd('\0'), out var codePage) && codePage > 3)
                    return codePage;
            }
        }
        return oem ? HostGetOEMCP() : HostGetACP();
    }

    private static uint ResolveCodePage(ApiCallContext c) => c.Arg32(0) switch
    {
        0 or 3 => SystemCodePage(c, false),
        1 => SystemCodePage(c, true),
        _ => c.Arg32(0)
    };

    [VirtualApi("kernel32.dll", "GetACP", ApiCategory.System, "kernelbase!GetACP")]
    private static ulong GetACP(ApiCallContext c) => SystemCodePage(c, false);

    [VirtualApi("kernel32.dll", "GetOEMCP", ApiCategory.System, "kernelbase!GetOEMCP")]
    private static ulong GetOEMCP(ApiCallContext c) => SystemCodePage(c, true);

    [VirtualApi("kernel32.dll", "GetConsoleCP", ApiCategory.Console, "kernelbase!GetConsoleCP")]
    [VirtualApi("kernel32.dll", "GetConsoleOutputCP", ApiCategory.Console, "kernelbase!GetConsoleOutputCP")]
    private static ulong GetConsoleCodePage(ApiCallContext c) =>
        (c.Name == "GetConsoleCP" ? c.Process.ConsoleInputCodePage : c.Process.ConsoleOutputCodePage) ?? SystemCodePage(c, true);

    [VirtualApi("kernel32.dll", "SetConsoleCP", ApiCategory.Console, "kernelbase!SetConsoleCP")]
    [VirtualApi("kernel32.dll", "SetConsoleOutputCP", ApiCategory.Console, "kernelbase!SetConsoleOutputCP")]
    private static ulong SetConsoleCodePage(ApiCallContext c)
    {
        if (c.Arg32(0) == 0 || !HostIsValidCodePage(c.Arg32(0))) return BoolResult(c, false, Win32Error.InvalidParameter);
        if (c.Name == "SetConsoleCP") c.Process.ConsoleInputCodePage = c.Arg32(0);
        else c.Process.ConsoleOutputCodePage = c.Arg32(0);
        return 1;
    }

    [VirtualApi("kernel32.dll", "IsValidCodePage", ApiCategory.System, "kernelbase!IsValidCodePage")]
    private static ulong IsValidCodePage(ApiCallContext c) => HostIsValidCodePage(c.Arg32(0)) ? 1UL : 0UL;

    [VirtualApi("kernel32.dll", "CompareStringOrdinal", ApiCategory.System, "kernelbase!CompareStringOrdinal")]
    private static ulong CompareStringOrdinal(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || c.Arg(2) == 0 || c.ArgInt32(1) < -1 || c.ArgInt32(3) < -1)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var firstLength = InputLength(c, c.Arg(0), c.ArgInt32(1), true);
        var secondLength = InputLength(c, c.Arg(2), c.ArgInt32(3), true);
        if (c.ArgInt32(1) == -1 && firstLength == 0 || c.ArgInt32(3) == -1 && secondLength == 0 ||
            !c.Memory.IsReadable(c.Arg(0), firstLength * 2) || !c.Memory.IsReadable(c.Arg(2), secondLength * 2))
            return BoolResult(c, false, 998);
        var result = HostCompareStringOrdinal((nint)c.Arg(0), c.ArgInt32(1), (nint)c.Arg(2), c.ArgInt32(3), c.ArgBool(4));
        if (c.Process.ImagePath.EndsWith("svchost.exe", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var a = c.ArgInt32(1) == -1 ? c.ReadUnicodeString(c.Arg(0)) : System.Text.Encoding.Unicode.GetString(c.ReadBytes(c.Arg(0), c.ArgInt32(1) * 2));
                var b = c.ArgInt32(3) == -1 ? c.ReadUnicodeString(c.Arg(2)) : System.Text.Encoding.Unicode.GetString(c.ReadBytes(c.Arg(2), c.ArgInt32(3) * 2));
                if (a.Length is > 0 and < 80 && b.Length is > 0 and < 80)
                    c.Runtime.Trace.Info($"CompareStringOrdinal: '{a}' vs '{b}' -> {result}, ignoreCase={c.ArgBool(4)}, caller=0x{c.ReturnAddress:X16}",
                        c.Process.Id, c.Thread.Id);
            }
            catch { }
        }
        return result == 0 ? BoolResult(c, false, Marshal.GetLastPInvokeError()) : (uint)result;
    }

    [VirtualApi("kernel32.dll", "CompareStringW", ApiCategory.System, "kernelbase!CompareStringW")]
    private static ulong CompareString(ApiCallContext c)
    {
        var firstCount = c.ArgInt32(3);
        var secondCount = c.ArgInt32(5);
        if (c.Arg(2) == 0 || c.Arg(4) == 0 || firstCount < -1 || secondCount < -1)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var firstLength = InputLength(c, c.Arg(2), firstCount, true);
        var secondLength = InputLength(c, c.Arg(4), secondCount, true);
        if (firstLength == 0 || secondLength == 0 || !c.Memory.IsReadable(c.Arg(2), firstLength * 2) ||
            !c.Memory.IsReadable(c.Arg(4), secondLength * 2))
            return BoolResult(c, false, 998);
        var result = HostCompareStringW(c.Arg32(0), c.Arg32(1), (nint)c.Arg(2), firstCount,
            (nint)c.Arg(4), secondCount);
        return result == 0 ? BoolResult(c, false, Marshal.GetLastPInvokeError()) : (uint)result;
    }

    // 字符转换使用宿主已初始化的 NLS；默认代码页先按来宾安装解析。
    [VirtualApi("kernel32.dll", "WideCharToMultiByte", ApiCategory.System, "kernelbase!WideCharToMultiByte")]
    private static ulong WideCharToMultiByte(ApiCallContext c)
    {
        var count = c.ArgInt32(3);
        var capacity = c.ArgInt32(5);
        if (count == 0 || count < -1 || capacity < 0 || c.Arg(2) == 0)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var characters = InputLength(c, c.Arg(2), count, true);
        if (characters == 0 || !c.Memory.IsReadable(c.Arg(2), characters * 2) ||
            (capacity > 0 && !c.Memory.IsWritable(c.Arg(4), (ulong)capacity)) ||
            (c.Arg(6) != 0 && !c.Memory.IsReadable(c.Arg(6), 2)) ||
            (c.Arg(7) != 0 && !c.Memory.IsWritable(c.Arg(7), 4)))
            return BoolResult(c, false, 998);
        var codePage = ResolveCodePage(c);
        var result = HostWideCharToMultiByte(codePage, c.Arg32(1), (nint)c.Arg(2), count, (nint)c.Arg(4), capacity,
            (nint)c.Arg(6), (nint)c.Arg(7));
        return ConversionResult(c, codePage, result);
    }

    [VirtualApi("kernel32.dll", "MultiByteToWideChar", ApiCategory.System, "kernelbase!MultiByteToWideChar")]
    private static ulong MultiByteToWideChar(ApiCallContext c)
    {
        var count = c.ArgInt32(3);
        var capacity = c.ArgInt32(5);
        if (count == 0 || count < -1 || capacity < 0 || c.Arg(2) == 0)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var bytes = InputLength(c, c.Arg(2), count, false);
        if (bytes == 0 || !c.Memory.IsReadable(c.Arg(2), bytes) || (capacity > 0 && !c.Memory.IsWritable(c.Arg(4), (ulong)capacity * 2)))
            return BoolResult(c, false, 998);
        var codePage = ResolveCodePage(c);
        var result = HostMultiByteToWideChar(codePage, c.Arg32(1), (nint)c.Arg(2), count, (nint)c.Arg(4), capacity);
        return ConversionResult(c, codePage, result);
    }

    private static ulong InputLength(ApiCallContext c, ulong input, int count, bool unicode)
    {
        if (count != -1) return (ulong)count;
        try
        {
            return (ulong)(unicode ? c.Memory.ReadUnicodeString(input, int.MaxValue / 2) :
                c.Memory.ReadAnsiString(input, int.MaxValue)).Length + 1;
        }
        catch (NtMemoryException) { return 0; }
    }

    private static ulong ConversionResult(ApiCallContext c, uint codePage, int result)
    {
        if (result != 0) return (uint)result;
        var error = Marshal.GetLastPInvokeError();
        c.Runtime.Trace.Warn($"{c.Name} failed: codePage={codePage}, flags=0x{c.Arg32(1):X}, inputLength={c.ArgInt32(3)}, " +
            $"outputCapacity={c.ArgInt32(5)}, error={error}, caller=0x{c.ReturnAddress:X16}", c.Process.Id, c.Thread.Id);
        c.SetLastError(error);
        return 0;
    }

    [VirtualApi("kernel32.dll", "GetStringTypeW", ApiCategory.System, "kernelbase!GetStringTypeW")]
    [VirtualApi("kernel32.dll", "GetStringTypeExW", ApiCategory.System, "kernelbase!GetStringTypeExW")]
    private static ulong GetStringType(ApiCallContext c)
    {
        var i = c.Name == "GetStringTypeExW" ? 1 : 0;
        var count = c.ArgInt32(i + 2);
        if (count == 0 || c.Arg(i + 1) == 0 || c.Arg(i + 1) == c.Arg(i + 3))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var length = InputLength(c, c.Arg(i + 1), count < 0 ? -1 : count, true);
        if (length == 0 || !c.Memory.IsReadable(c.Arg(i + 1), length * 2) || !c.Memory.IsWritable(c.Arg(i + 3), length * 2))
            return BoolResult(c, false, 998);
        return BoolResult(c, HostGetStringTypeW(c.Arg32(i), (nint)c.Arg(i + 1), count, (nint)c.Arg(i + 3)), Marshal.GetLastPInvokeError());
    }

    [VirtualApi("kernel32.dll", "LCMapStringEx", ApiCategory.System, "kernelbase!LCMapStringEx")]
    [VirtualApi("kernel32.dll", "LCMapStringW", ApiCategory.System, "kernelbase!LCMapStringW")]
    private static ulong LCMapString(ApiCallContext c)
    {
        var count = c.ArgInt32(3);
        var capacity = c.ArgInt32(5);
        if (count == 0 || capacity < 0 || c.Arg(2) == 0 ||
            (c.Name == "LCMapStringEx" && (c.Arg(6) != 0 || c.Arg(7) != 0 || c.Arg(8) != 0)))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var length = InputLength(c, c.Arg(2), count < 0 ? -1 : count, true);
        if (length == 0 || !c.Memory.IsReadable(c.Arg(2), length * 2) ||
            (capacity > 0 && !c.Memory.IsWritable(c.Arg(4), (ulong)capacity * ((c.Arg32(1) & 0x400) != 0 ? 1UL : 2UL))))
            return BoolResult(c, false, 998);
        try
        {
            var result = c.Name == "LCMapStringEx"
                ? HostLCMapStringEx(c.Arg(0) == 0 ? null : c.ReadUnicodeString(c.Arg(0)), c.Arg32(1), (nint)c.Arg(2), count,
                    (nint)c.Arg(4), capacity, 0, 0, 0)
                : HostLCMapStringW(c.Arg32(0), c.Arg32(1), (nint)c.Arg(2), count, (nint)c.Arg(4), capacity);
            return result == 0 ? BoolResult(c, false, Marshal.GetLastPInvokeError()) : (uint)result;
        }
        catch (NtMemoryException) { return BoolResult(c, false, 998); }
    }

    [VirtualApi("kernel32.dll", "GetCPInfo", ApiCategory.System, "kernelbase!GetCPInfo")]
    private static ulong GetCPInfo(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(1), 20)) return BoolResult(c, false, Win32Error.InvalidParameter);
        return BoolResult(c, HostGetCPInfo(ResolveCodePage(c), (nint)c.Arg(1)), Marshal.GetLastPInvokeError());
    }

    [VirtualApi("kernel32.dll", "GetCPInfoExW", ApiCategory.System, "kernelbase!GetCPInfoExW")]
    [VirtualApi("kernel32.dll", "GetCPInfoExA", ApiCategory.System, "kernelbase!GetCPInfoExA")]
    private static ulong GetCPInfoEx(ApiCallContext c)
    {
        var unicode = c.Name.EndsWith('W');
        if (c.Arg32(1) != 0 || !c.Memory.IsWritable(c.Arg(2), unicode ? 544UL : 284UL))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var result = unicode ? HostGetCPInfoExW(ResolveCodePage(c), 0, (nint)c.Arg(2)) :
            HostGetCPInfoExA(ResolveCodePage(c), 0, (nint)c.Arg(2));
        return BoolResult(c, result, Marshal.GetLastPInvokeError());
    }

    [DllImport("kernel32.dll", EntryPoint = "GetACP")]
    private static extern uint HostGetACP();
    [DllImport("kernel32.dll", EntryPoint = "GetSystemDefaultLCID")]
    private static extern uint HostGetSystemDefaultLCID();
    [DllImport("kernel32.dll", EntryPoint = "CompareStringOrdinal", ExactSpelling = true, SetLastError = true)]
    private static extern int HostCompareStringOrdinal(nint first, int firstLength, nint second, int secondLength,
        [MarshalAs(UnmanagedType.Bool)] bool ignoreCase);
    [DllImport("kernel32.dll", EntryPoint = "CompareStringW", ExactSpelling = true, SetLastError = true)]
    private static extern int HostCompareStringW(uint locale, uint flags, nint first, int firstLength,
        nint second, int secondLength);
    [DllImport("kernel32.dll", EntryPoint = "GetOEMCP")]
    private static extern uint HostGetOEMCP();
    [DllImport("kernel32.dll", EntryPoint = "IsValidCodePage")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostIsValidCodePage(uint codePage);
    [DllImport("kernel32.dll", EntryPoint = "GetStringTypeW", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetStringTypeW(uint type, nint input, int count, nint output);
    [DllImport("kernel32.dll", EntryPoint = "LCMapStringEx", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int HostLCMapStringEx(string? locale, uint flags, nint input, int count, nint output, int capacity,
        nint version, nint reserved, nint sortHandle);
    [DllImport("kernel32.dll", EntryPoint = "LCMapStringW", ExactSpelling = true, SetLastError = true)]
    private static extern int HostLCMapStringW(uint locale, uint flags, nint input, int count, nint output, int capacity);
    [DllImport("kernel32.dll", EntryPoint = "WideCharToMultiByte", SetLastError = true)]
    private static extern int HostWideCharToMultiByte(uint codePage, uint flags, nint input, int count, nint output, int capacity, nint defaultChar, nint usedDefaultChar);
    [DllImport("kernel32.dll", EntryPoint = "MultiByteToWideChar", SetLastError = true)]
    private static extern int HostMultiByteToWideChar(uint codePage, uint flags, nint input, int count, nint output, int capacity);
    [DllImport("kernel32.dll", EntryPoint = "GetCPInfo", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetCPInfo(uint codePage, nint info);
    [DllImport("kernel32.dll", EntryPoint = "GetCPInfoExW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetCPInfoExW(uint codePage, uint flags, nint info);
    [DllImport("kernel32.dll", EntryPoint = "GetCPInfoExA", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetCPInfoExA(uint codePage, uint flags, nint info);
}
