using DiscUtils;
using DiscUtils.Ntfs;
using DiscUtils.Streams;
using ImaginedNT.Core.Io;

namespace ImaginedNT.AppShared;

public sealed class VirtualDiskFileAccess(string root) : IHostFileSystemAccess, IDisposable
{
    private readonly Dictionary<char, Image> _images = new();
    public string Root => root;

    public string DriveRoot(char letter) => Path.Combine(root, letter.ToString());

    public bool CanAccess(string path)
    {
        var full = Path.GetFullPath(path);
        return full.Equals(root, StringComparison.OrdinalIgnoreCase) ||
            full.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    public Image OpenImage(Stream stream, string name, string identity, bool systemDrive)
    {
        lock (_images)
            if (_images.Values.Any(image => string.Equals(image.Identity, identity, StringComparison.OrdinalIgnoreCase)))
                throw new IOException("此镜像已挂载。", unchecked((int)0x80070020));
        return OpenImageCore(stream, name, identity, systemDrive);
    }

    private static Image OpenImageCore(Stream stream, string name, string identity, bool systemDrive)
    {
        VirtualDisk? disk = null;
        try
        {
            disk = Path.GetExtension(name).ToLowerInvariant() switch
            {
                ".vhdx" => new DiscUtils.Vhdx.Disk(stream, Ownership.None),
                _ => throw new InvalidDataException("请选择 VHDX 镜像。")
            };
            var volumes = new VolumeManager(disk).GetLogicalVolumes();
            Image? first = null;
            try
            {
                foreach (var volume in volumes)
                {
                    var partition = volume.Open();
                    NtfsFileSystem? fs = null;
                    try
                    {
                        if (!NtfsFileSystem.Detect(partition)) continue;
                        partition.Position = 0;
                        fs = new NtfsFileSystem(partition);
                        bool windows = fs.FileExists(@"Windows\System32\winlogon.exe");
                        if (first is not null && !windows) continue;
                        var previous = first;
                        first = null;
                        previous?.DisposeVolume();
                        first = new Image(name, identity, stream, disk, partition, fs, windows);
                        fs = null;
                        partition = null!;
                        if (!systemDrive || windows) break;
                    }
                    finally
                    {
                        try { fs?.Dispose(); }
                        finally { partition?.Dispose(); }
                    }
                }
                return first ?? throw new InvalidDataException("镜像中找不到 NTFS 卷。");
            }
            catch
            {
                first?.DisposeVolume();
                throw;
            }
        }
        catch
        {
            try { disk?.Dispose(); }
            finally { stream.Dispose(); }
            throw;
        }
    }

    public Image? GetImage(char letter)
    {
        lock (_images) return _images.GetValueOrDefault(letter);
    }

    public Image? Mount(char letter, Image image)
    {
        lock (_images)
        {
            _images.Remove(letter, out var previous);
            _images[letter] = image;
            return previous;
        }
    }

    public void Unmount(char letter)
    {
        lock (_images)
            if (_images.Remove(letter, out var image)) image.Dispose();
    }

    public void Dispose()
    {
        Image[] images;
        lock (_images)
        {
            images = _images.Values.ToArray();
            _images.Clear();
        }
        List<Exception>? errors = null;
        foreach (var image in images)
        {
            try { image.Dispose(); }
            catch (Exception ex) { (errors ??= []).Add(ex); }
        }
        if (errors is not null) throw new AggregateException(errors);
    }

    private (Image Image, string Relative) Resolve(string path)
    {
        if (!CanAccess(path)) throw new UnauthorizedAccessException(path);
        var relative = Path.TrimEndingDirectorySeparator(Path.GetRelativePath(root, path));
        if (relative == "." || (relative.Length > 1 && relative[1] != '\\'))
            throw new DirectoryNotFoundException(path);
        var image = GetImage(char.ToUpperInvariant(relative[0])) ?? throw new DirectoryNotFoundException(path);
        return (image, relative.Length == 1 ? @"\" : relative[2..]);
    }

    public Stream Open(string path, FileMode mode, FileAccess access, FileShare share, FileOptions options)
    {
        var (image, relative) = Resolve(path);
        return image.Open(relative, mode, access, share, options);
    }

    public HostFileInfo GetInfo(string path)
    {
        var (image, relative) = Resolve(path);
        return image.Use(fs => ReadInfo(fs, relative, path));
    }

    public bool Exists(string path, bool directory)
    {
        var (image, relative) = Resolve(path);
        return image.Use(fs => directory ? fs.DirectoryExists(relative) : fs.FileExists(relative));
    }

    private static HostFileInfo ReadInfo(NtfsFileSystem fs, string relative, string path)
    {
        var attrs = fs.GetAttributes(relative);
        return new(path, attrs, (attrs & FileAttributes.Directory) != 0 ? 0 : fs.GetFileLength(relative),
            fs.GetCreationTimeUtc(relative), fs.GetLastAccessTimeUtc(relative), fs.GetLastWriteTimeUtc(relative));
    }

    public IEnumerable<HostFileInfo> EnumerateInfos(string path)
    {
        var (image, relative) = Resolve(path);
        return image.Use(fs =>
        {
            if (!fs.DirectoryExists(relative)) throw new DirectoryNotFoundException(path);
            return fs.GetFileSystemEntries(relative)
                .Select(p => ReadInfo(fs, p, Path.Combine(path, Path.GetFileName(p)))).ToArray();
        });
    }

    public void CreateDirectory(string path)
    {
        var (image, relative) = Resolve(path);
        if (relative != @"\") image.Use(fs => fs.CreateDirectory(relative));
    }

    public void DeleteFile(string path)
    {
        var (image, relative) = Resolve(path);
        image.Use(fs =>
        {
            if (!fs.FileExists(relative)) return;
            image.CheckClosed(relative);
            fs.DeleteFile(relative);
        });
    }

    public void DeleteDirectory(string path)
    {
        var (image, relative) = Resolve(path);
        if (relative == @"\") throw new UnauthorizedAccessException(path);
        image.Use(fs =>
        {
            if (fs.GetFileSystemEntries(relative).Count() != 0)
                throw new IOException($"目录不为空：{path}", unchecked((int)0x80070091));
            fs.DeleteDirectory(relative);
        });
    }

    public void Move(string source, string target, bool overwrite)
    {
        var (image, from) = Resolve(source);
        var (destination, to) = Resolve(target);
        if (image != destination) throw new IOException("源和目标必须在同一个虚拟磁盘卷。", unchecked((int)0x80070011));
        if (from == @"\" || to == @"\") throw new UnauthorizedAccessException(source);
        image.Use(fs =>
        {
            image.CheckClosed(from);
            image.CheckClosed(to);
            if (fs.DirectoryExists(from)) fs.MoveDirectory(from, to);
            else fs.MoveFile(from, to, overwrite);
        });
    }

    public sealed class Image(string name, string identity, Stream container, VirtualDisk disk,
        Stream partition, NtfsFileSystem fs, bool windows) : IDisposable
    {
        private readonly object _gate = new();
        private readonly List<ImageFile> _open = [];
        private bool _disposed;
        public string Name => name;
        public string Identity => identity;
        public bool HasWindows => windows;

        public T Use<T>(Func<NtfsFileSystem, T> action)
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return action(fs);
            }
        }

        public void Use(Action<NtfsFileSystem> action) => Use(f => { action(f); return true; });

        public void CheckClosed(string path)
        {
            var id = GetFileId(path);
            if (_open.Any(f => f.Id == id || f.Path.StartsWith(path + "\\", StringComparison.OrdinalIgnoreCase)))
                throw SharingViolation(path);
        }

        private long? GetFileId(string path)
        {
            try { return fs.GetFileId(path); }
            catch (FileNotFoundException) { return null; }
        }

        private static IOException SharingViolation(string path) =>
            new($"文件正在使用：{path}", unchecked((int)0x80070020));

        public Stream Open(string path, FileMode mode, FileAccess access, FileShare share, FileOptions options) => Use(f =>
        {
            var delete = (options & FileOptions.DeleteOnClose) != 0;
            var requested = (FileShare)access | (delete ? FileShare.Delete : 0);
            var id = GetFileId(path);
            foreach (var file in _open)
                if (file.Id == id &&
                    (file.DeleteOnClose || delete || (requested & ~file.Share) != 0 || (file.Requested & ~share) != 0))
                    throw SharingViolation(path);

            if (mode == FileMode.Truncate && id is null) throw new FileNotFoundException(path);
            if (mode == FileMode.CreateNew && id is not null)
                throw new IOException($"文件已存在：{path}", unchecked((int)0x80070050));
            var inner = f.OpenFile(path, mode == FileMode.Append ? FileMode.OpenOrCreate : mode, access);
            try
            {
                if (mode == FileMode.Append) inner.Position = inner.Length;
                var file = new ImageFile(this, inner, path, id ?? f.GetFileId(path), requested, share, delete);
                _open.Add(file);
                return file;
            }
            catch { inner.Dispose(); throw; }
        });

        public void DisposeVolume()
        {
            try { fs.Dispose(); }
            finally { partition.Dispose(); }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed) return;
                _disposed = true;
                try
                {
                    try { foreach (var file in _open.ToArray()) file.Dispose(); }
                    finally { DisposeVolume(); }
                }
                finally
                {
                    try { disk.Dispose(); }
                    finally { container.Dispose(); }
                }
            }
        }

        private sealed class ImageFile(Image image, Stream inner, string path, long id, FileShare requested, FileShare share,
            bool delete) : Stream
        {
            private bool _closed;
            public string Path => path;
            public long Id => id;
            public FileShare Requested => requested;
            public FileShare Share => share;
            public bool DeleteOnClose => delete;
            public override bool CanRead => !_closed && inner.CanRead;
            public override bool CanWrite => !_closed && inner.CanWrite;
            public override bool CanSeek => !_closed && inner.CanSeek;
            public override long Length { get { lock (image._gate) return inner.Length; } }
            public override long Position
            {
                get { lock (image._gate) return inner.Position; }
                set { lock (image._gate) inner.Position = value; }
            }

            public override void Flush() { lock (image._gate) inner.Flush(); }
            public override long Seek(long offset, SeekOrigin origin) { lock (image._gate) return inner.Seek(offset, origin); }
            public override void SetLength(long value) { lock (image._gate) inner.SetLength(value); }
            public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
            public override int Read(Span<byte> buffer) { lock (image._gate) return inner.Read(buffer); }
            public override void Write(byte[] buffer, int offset, int count) => Write(buffer.AsSpan(offset, count));
            public override void Write(ReadOnlySpan<byte> buffer) { lock (image._gate) inner.Write(buffer); }

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    lock (image._gate)
                    {
                        if (_closed) return;
                        _closed = true;
                        try
                        {
                            inner.Dispose();
                            if (delete) image.DeletePendingFile(path);
                        }
                        finally { image._open.Remove(this); }
                    }
                }
                base.Dispose(disposing);
            }
        }

        private void DeletePendingFile(string path) => fs.DeleteFile(path);
    }
}
