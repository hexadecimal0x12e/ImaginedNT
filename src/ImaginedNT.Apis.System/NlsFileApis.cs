using ImaginedNT.Core.Io;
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
        if (!HostFileSystem.FileExists(path)) return NtStatus.ObjectNameNotFound;
        var data = HostFileSystem.ReadAllBytes(path);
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

    /// <summary>
    /// Winlogon calls RtlpVerifyAndCommitUILanguageSettings right after the console session
    /// connects.  That routine flushes the pending install UI language through this syscall and
    /// treats any failure as fatal (it returns STATUS_INVALID_PARAMETER, and WinMain then tears
    /// the session down and shuts the system down).  The virtual image has no install-language
    /// state to flush, so the operation trivially succeeds.
    /// </summary>
    [VirtualApi("ntdll.dll", "NtFlushInstallUILanguage", ApiCategory.System, "ntdll!ZwFlushInstallUILanguage")]
    private static ulong FlushInstallUiLanguage(ApiCallContext c) => NtStatus.Success;

    /// <summary>MUI registry settings are not present in the virtual image; report an empty block.</summary>
    [VirtualApi("ntdll.dll", "NtGetMUIRegistryInfo", ApiCategory.System, "ntdll!ZwGetMUIRegistryInfo")]
    private static ulong GetMuiRegistryInfo(ApiCallContext c)
    {
        if (c.Arg(1) != 0 && c.Memory.IsWritable(c.Arg(1), 4)) c.Write(c.Arg(1), 0u);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtIsUILanguageComitted", ApiCategory.System, "ntdll!ZwIsUILanguageComitted")]
    private static ulong IsUiLanguageCommitted(ApiCallContext c) => NtStatus.Success;

    [VirtualApi("ntdll.dll", "NtSetDefaultUILanguage", ApiCategory.System, "ntdll!ZwSetDefaultUILanguage")]
    [VirtualApi("ntdll.dll", "NtSetInstallUILanguage", ApiCategory.System, "ntdll!ZwSetInstallUILanguage")]
    private static ulong SetUiLanguage(ApiCallContext c) => NtStatus.Success;

    /// <summary>
    /// Winlogon calls this right after the console session connects.  The real routine validates
    /// the pending install UI language against the SKU/language registry state and returns
    /// STATUS_INVALID_PARAMETER on any mismatch, which winlogon treats as a fatal boot error
    /// (it tears the session down and shuts the system down).  The virtual image has a fixed,
    /// already-committed language configuration, so there is nothing to verify or commit.
    /// </summary>
    [VirtualApi("ntdll.dll", "RtlpVerifyAndCommitUILanguageSettings", ApiCategory.System)]
    private static ulong VerifyAndCommitUiLanguageSettings(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"RtlpVerifyAndCommitUILanguageSettings(force={c.Arg32(0)}) -> STATUS_SUCCESS (virtual NLS)",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }
}
