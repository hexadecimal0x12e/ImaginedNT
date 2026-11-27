using System.ComponentModel;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;

namespace ImaginedNT.Core.Runtime;

public sealed class ResourceModuleCache(TraceLog trace) : IDisposable
{
    private readonly object _gate = new();
    private readonly Dictionary<string, (nint Handle, int Error)> _modules = new(StringComparer.OrdinalIgnoreCase);
    private string? _directory;
    private bool _disposed;

    public nint Load(string path, out int error)
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_modules.TryGetValue(path, out var result))
            {
                try
                {
                    var handle = LoadLibraryExW(PrepareFile(path), 0, 0x2); // LOAD_LIBRARY_AS_DATAFILE
                    result = (handle, handle == 0 ? Marshal.GetLastPInvokeError() : 0);
                    if (handle == 0) trace.Warn($"resource module '{path}' could not be loaded: {new Win32Exception(result.Error).Message}");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or Win32Exception)
                {
                    result = (0, ex is Win32Exception native ? native.NativeErrorCode : ex.HResult & 0xFFFF);
                    trace.Error($"resource module '{path}' could not be read: {ex}");
                }
                _modules.Add(path, result);
            }
            error = result.Error;
            return result.Handle;
        }
    }

    private string PrepareFile(string path)
    {
        if (HostFileSystem.GrantedAccess?.CanAccess(path) != true) return path;
        _directory ??= Path.Combine(HostFileSystem.NativeCacheDirectory, Guid.NewGuid().ToString("N"));
        var directory = Path.Combine(_directory, _modules.Count.ToString());
        Directory.CreateDirectory(directory);
        var fileName = Path.GetFileName(path);
        var target = Path.Combine(directory, fileName);
        File.WriteAllBytes(target, HostFileSystem.ReadAllBytes(path));

        // The host resource loader also needs the module's adjacent language files.
        foreach (var item in HostFileSystem.EnumerateInfos(Path.GetDirectoryName(path)!))
        {
            if (!item.IsDirectory) continue;
            var mui = Path.Combine(item.FullName, fileName + ".mui");
            if (!HostFileSystem.FileExists(mui)) continue;
            Directory.CreateDirectory(Path.Combine(directory, item.Name));
            File.WriteAllBytes(Path.Combine(directory, item.Name, fileName + ".mui"), HostFileSystem.ReadAllBytes(mui));
        }
        return target;
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            foreach (var module in _modules.Values)
                if (module.Handle != 0) FreeLibrary(module.Handle);
            _modules.Clear();
            if (_directory is null) return;
            try { Directory.Delete(_directory, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                trace.Warn($"resource cache cleanup failed: {ex}");
            }
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern nint LoadLibraryExW(string path, nint file, uint flags);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FreeLibrary(nint module);
}
