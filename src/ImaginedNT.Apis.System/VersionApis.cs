using System.Runtime.InteropServices;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Pe;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class VersionApis
{
    [VirtualApi("version.dll", "GetFileVersionInfoSizeExW", ApiCategory.Library,
        "kernelbase!GetFileVersionInfoSizeExW", "api-ms-win-core-version-l1-1-0!GetFileVersionInfoSizeExW")]
    [VirtualApi("version.dll", "GetFileVersionInfoSizeW", ApiCategory.Library,
        "kernelbase!GetFileVersionInfoSizeW", "api-ms-win-core-version-l1-1-0!GetFileVersionInfoSizeW")]
    private static ulong GetFileVersionInfoSize(ApiCallContext c)
    {
        var extended = c.Name == "GetFileVersionInfoSizeExW";
        var handle = c.Arg(extended ? 2 : 1);
        if (handle != 0 && !c.Memory.IsWritable(handle, 4)) return BoolResult(c, false, 998);
        c.WriteUInt32IfNotNull(handle, 0);
        if (ResolvePath(c, c.Arg(extended ? 1 : 0)) is not { } path) return 0;
        if (HostFileSystem.GrantedAccess?.CanAccess(path) == true)
            return (ulong)(ReadGuestVersion(c, path)?.Length ?? 0);
        var result = extended ? HostGetSizeEx(c.Arg32(0), path, 0) : HostGetSize(path, 0);
        if (result == 0) c.SetLastError(Marshal.GetLastWin32Error());
        return result;
    }

    [VirtualApi("version.dll", "GetFileVersionInfoExW", ApiCategory.Library,
        "kernelbase!GetFileVersionInfoExW", "api-ms-win-core-version-l1-1-0!GetFileVersionInfoExW")]
    [VirtualApi("version.dll", "GetFileVersionInfoW", ApiCategory.Library,
        "kernelbase!GetFileVersionInfoW", "api-ms-win-core-version-l1-1-0!GetFileVersionInfoW")]
    private static ulong GetFileVersionInfo(ApiCallContext c)
    {
        var extended = c.Name == "GetFileVersionInfoExW";
        var index = extended ? 1 : 0;
        var length = c.Arg32(index + 2);
        var buffer = c.Arg(index + 3);
        if (buffer == 0 || !c.Memory.IsWritable(buffer, length)) return BoolResult(c, false, 998);
        if (ResolvePath(c, c.Arg(index)) is not { } path) return 0;
        if (HostFileSystem.GrantedAccess?.CanAccess(path) == true)
        {
            if (ReadGuestVersion(c, path) is not { } data) return 0;
            c.WriteBytes(buffer, data.AsSpan(0, (int)Math.Min(length, (uint)data.Length)));
            return 1;
        }
        var result = extended
            ? HostGetInfoEx(c.Arg32(0), path, c.Arg32(index + 1), length, (nint)buffer)
            : HostGetInfo(path, c.Arg32(index + 1), length, (nint)buffer);
        if (!result) c.SetLastError(Marshal.GetLastWin32Error());
        return result ? 1UL : 0;
    }

    private static byte[]? ReadGuestVersion(ApiCallContext c, string path)
    {
        const int resourceDataNotFound = 1812;
        try
        {
            var data = PeVersionResource.Read(PeImage.Load(path));
            if (data is null) c.SetLastError(resourceDataNotFound);
            return data;
        }
        catch (FileNotFoundException) { c.SetLastError(Win32Error.FileNotFound); }
        catch (DirectoryNotFoundException) { c.SetLastError(Win32Error.PathNotFound); }
        catch (UnauthorizedAccessException) { c.SetLastError(Win32Error.AccessDenied); }
        catch (BadImageFormatException) { c.SetLastError(Win32Error.BadExeFormat); }
        return null;
    }

    private static string? ResolvePath(ApiCallContext c, ulong address)
    {
        if (address == 0)
        {
            c.SetLastError(Win32Error.InvalidParameter);
            return null;
        }
        var name = c.ReadUnicodeString(address);
        try
        {
            var files = c.Process.FileSystem;
            var path = files.MapPath(name, c.Process.CurrentDirectory, FileOperation.Read);
            if (name == Path.GetFileName(name) && !HostFileSystem.FileExists(path))
                return c.Process.FindLibraryPath(name) ?? path;
            return path;
        }
        catch (NtFileException ex)
        {
            c.SetLastError(Win32FromStatus(ex.Status));
            return null;
        }
    }

    [DllImport("version.dll", EntryPoint = "GetFileVersionInfoSizeExW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint HostGetSizeEx(uint flags, string path, nint handle);

    [DllImport("version.dll", EntryPoint = "GetFileVersionInfoSizeW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint HostGetSize(string path, nint handle);

    [DllImport("version.dll", EntryPoint = "GetFileVersionInfoExW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetInfoEx(uint flags, string path, uint handle, uint length, nint buffer);

    [DllImport("version.dll", EntryPoint = "GetFileVersionInfoW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetInfo(string path, uint handle, uint length, nint buffer);

}
