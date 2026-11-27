using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;
using Microsoft.Win32.SafeHandles;

namespace ImaginedNT.Apis.Crt;

internal sealed class StagedNativeFile : IDisposable
{
    private static readonly object Gate = new();
    private static readonly Dictionary<(IHostFileSystemAccess Access, string Path), BackingFile> Files = new();
    private sealed class BackingFile(string path)
    {
        public string Path { get; } = path;
        public int Users;
        public bool Keep;
    }

    private readonly (IHostFileSystemAccess Access, string Path) _key;
    private readonly BackingFile _backing;
    private readonly Stream _source;
    private readonly bool _writable;
    private readonly TraceLog _trace;
    private readonly int _pid;
    private int _references = 1;

    private StagedNativeFile((IHostFileSystemAccess, string) key, BackingFile backing, Stream source, TraceLog trace, int pid)
    {
        _key = key;
        _backing = backing;
        _source = source;
        _writable = source.CanWrite;
        _trace = trace;
        _pid = pid;
    }

    public static StagedNativeFile Open(IHostFileSystemAccess backend, string path, FileMode mode,
        FileAccess access, FileShare share, FileOptions options, TraceLog trace, int pid, out SafeFileHandle handle)
    {
        lock (Gate)
        {
            var key = (backend, Path.GetFullPath(path).ToUpperInvariant());
            var created = !Files.TryGetValue(key, out var backing);
            Stream? source = null;
            handle = null!;
            try
            {
                if (created)
                {
                    Directory.CreateDirectory(HostFileSystem.NativeCacheDirectory);
                    backing = new BackingFile(Path.Combine(HostFileSystem.NativeCacheDirectory, $"crt-{Guid.NewGuid():N}.tmp"));
                    using var output = File.Create(backing.Path);
                    if (mode is not (FileMode.Create or FileMode.CreateNew or FileMode.Truncate) && backend.Exists(path, false))
                    {
                        using var input = backend.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, FileOptions.None);
                        input.CopyTo(output);
                    }
                }

                // Keep the virtual file open so its access, sharing and delete-on-close rules still apply.
                source = backend.Open(path, mode, access, share, options);
                if (!created && (mode is FileMode.Create or FileMode.Truncate))
                {
                    using var output = new FileStream(backing!.Path, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                    output.SetLength(0);
                }
                handle = File.OpenHandle(backing!.Path, FileMode.Open, access, FileShare.ReadWrite | FileShare.Delete);
                var file = new StagedNativeFile(key, backing, source, trace, pid);
                if (created) Files.Add(key, backing);
                backing.Users++;
                return file;
            }
            catch
            {
                handle?.Dispose();
                source?.Dispose();
                if (created && backing is not null)
                {
                    try { File.Delete(backing.Path); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    {
                        trace.Warn($"CRT temporary file cleanup failed: {ex}", pid);
                    }
                }
                throw;
            }
        }
    }

    public StagedNativeFile Retain()
    {
        lock (Gate)
        {
            ObjectDisposedException.ThrowIf(_references == 0, this);
            _references++;
            return this;
        }
    }

    public bool Flush()
    {
        lock (Gate)
        {
            if (_references == 0 || !_writable) return true;
            try
            {
                using var input = new FileStream(_backing.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                _source.Position = 0;
                input.CopyTo(_source);
                _source.SetLength(input.Length);
                _source.Flush();
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
            {
                _backing.Keep = true;
                _trace.Error($"CRT write-back failed for '{_key.Path}'; temporary copy retained at '{_backing.Path}': {ex}", _pid);
                return false;
            }
        }
    }

    public bool Release()
    {
        lock (Gate)
        {
            if (_references == 0) return true;
            var result = Flush();
            if (--_references != 0) return result;
            try { _source.Dispose(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _backing.Keep = true;
                _trace.Error($"CRT virtual file close failed for '{_key.Path}'; temporary copy retained at '{_backing.Path}': {ex}", _pid);
                result = false;
            }
            if (--_backing.Users != 0) return result;
            Files.Remove(_key);
            if (!_backing.Keep)
            {
                try { File.Delete(_backing.Path); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _trace.Warn($"CRT temporary file cleanup failed: {ex}", _pid);
                }
            }
            return result;
        }
    }

    public void Dispose() => Release();
}
