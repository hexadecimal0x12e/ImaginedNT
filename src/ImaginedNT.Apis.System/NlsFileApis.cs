using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static partial class CodePageApis
{
    [VirtualApi("ntdll.dll", "NtInitializeNlsFiles", ApiCategory.System, "ntdll!ZwInitializeNlsFiles")]
    private static ulong InitializeNlsFiles(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8) || !c.Memory.IsWritable(c.Arg(1), 4) ||
            c.Arg(2) != 0 && !c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var status = MapNlsFile(c, "locale.nls", out var address, out var size);
        if (status != NtStatus.Success) return status;
        c.Write(c.Arg(0), address);
        c.Write(c.Arg(1), DefaultLocale(c, false));
        if (c.Arg(2) != 0) c.Write(c.Arg(2), (ulong)size);
        return NtStatus.Success;
    }

    private static uint MapNlsFile(ApiCallContext c, string name, out ulong address, out uint size)
    {
        address = 0;
        size = 0;
        if (c.Runtime.Installation is null) return NtStatus.NotSupported;
        var path = Path.Combine(c.Runtime.Installation.SystemDirectory, name);
        if (!File.Exists(path)) return NtStatus.ObjectNameNotFound;
        var data = File.ReadAllBytes(path);
        if (data.Length == 0 || data.Length > 0x1000000) return NtStatus.InvalidParameter;
        var status = c.Memory.TryAllocate(0, (ulong)data.Length, MemoryProtection.ReadWrite,
            AllocationType.Reserve | AllocationType.Commit, out address, out _, $"NLS {name}");
        if (status != NtStatus.Success) return status;
        c.WriteBytes(address, data);
        status = c.Memory.TryProtect(address, (ulong)data.Length, MemoryProtection.ReadOnly, out _);
        if (status != NtStatus.Success)
        {
            c.Memory.TryFree(address, 0, FreeType.Release);
            address = 0;
            return status;
        }
        size = (uint)data.Length;
        c.Runtime.Trace.Info($"NLS file mapped: name={name}, size={size}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQueryInstallUILanguage", ApiCategory.System, "ntdll!ZwQueryInstallUILanguage")]
    [VirtualApi("ntdll.dll", "NtQueryDefaultUILanguage", ApiCategory.System, "ntdll!ZwQueryDefaultUILanguage")]
    private static ulong QueryUiLanguage(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 2)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), (ushort)DefaultLocale(c, c.Name.Contains("Default"), c.Name.Contains("Install")));
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQueryDefaultLocale", ApiCategory.System, "ntdll!ZwQueryDefaultLocale")]
    private static ulong QueryDefaultLocale(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(1), 4)) return NtStatus.AccessViolation;
        c.Write(c.Arg(1), DefaultLocale(c, c.ArgBool(0)));
        return NtStatus.Success;
    }
}
