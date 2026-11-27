using ImaginedNT.Core.Io;
using Registry;
using System.Text;

namespace ImaginedNT.Core.Runtime;

internal sealed class RegistryHiveFile
{
    internal string FilePath { get; }
    internal string RootName { get; }
    internal RegistryKeyData Root { get; private set; }
    internal bool ReadOnly { get; set; }
    internal bool IsSystemHive { get; set; }
    internal bool IsSamHive { get; set; }
    internal bool Application { get; set; }
    internal bool ProcessPrivate { get; set; }
    internal int OpenKeys { get; set; }
    private uint _sequence;

    internal RegistryHiveFile(string filePath, string rootName)
    {
        FilePath = filePath;
        RootName = rootName;
        Root = new(this);
    }

    private FileRegistry? _reader;
    private string? _source;
    internal string? SourcePath => _source;

    private sealed class HiveHeader(byte[] bytes) : Registry.Other.RegistryHeader(bytes);

    private sealed class KeyRecord(int size, long offset, IRegistry reader)
        : Registry.Cells.NkCellRecord(size, offset, reader);

    // RegistryBase also reads the whole file in its on-demand implementation. Feed its
    // cell decoders through IRegistry instead so only requested records are read.
    private sealed class FileRegistry(string path) : IRegistry
    {
        private byte[] _buffer = [];
        private long _bufferOffset;
        internal void Invalidate() => _buffer = [];
        public byte[] FileBytes => [];
        public HiveTypeEnum HiveType => HiveTypeEnum.Other;
        public string HivePath { get; set; } = path;
        public Registry.Other.RegistryHeader Header { get; set; } = null!;
        public byte[] ReadBytesFromHive(long offset, int length)
        {
            length = checked(Math.Abs(length));
            if (offset >= _bufferOffset && offset - _bufferOffset <= _buffer.Length &&
                length <= _buffer.Length - (offset - _bufferOffset))
                return _buffer.AsSpan((int)(offset - _bufferOffset), length).ToArray();
            using var stream = HostFileSystem.OpenRead(HivePath);
            if (offset < 0 || offset > stream.Length || length > stream.Length - offset)
                throw new InvalidDataException("Registry record is outside the hive");
            stream.Position = offset;
            var bytes = new byte[length];
            stream.ReadExactly(bytes);
            if (length <= 65536)
            {
                _buffer = bytes;
                _bufferOffset = offset;
            }
            return bytes;
        }
        internal byte[] Cell(uint offset)
        {
            var position = 4096L + offset;
            var size = BitConverter.ToInt32(ReadBytesFromHive(position, 4));
            if (size >= -4 || size == int.MinValue)
                throw new InvalidDataException("Invalid registry cell size");
            return ReadBytesFromHive(position, -size);
        }
    }

    internal static RegistryHiveFile Open(string path, string? writablePath = null)
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var reader = new FileRegistry(path);
        var bytes = reader.ReadBytesFromHive(0, 4096);
        if (!bytes.AsSpan(0, 4).SequenceEqual("regf"u8))
            throw new InvalidDataException("Invalid registry hive header");
        reader.Header = new HiveHeader(bytes);
        var header = reader.Header;
        if (header.PrimarySequenceNumber != header.SecondarySequenceNumber)
            throw new InvalidDataException("The hive is dirty; recover its transaction logs before loading it");
        var checksum = header.CalculatedChecksum switch { 0 => 1, -1 => -2, var n => n };
        using (var stream = HostFileSystem.OpenRead(path))
            if (header.CheckSum != checksum || header.Type != 0 || header.Format != 1 ||
                header.Length > stream.Length - 4096)
                throw new InvalidDataException("Invalid registry hive header");
        var rootOffset = BitConverter.ToUInt32(bytes, 36);
        var root = reader.Cell(rootOffset);
        var nk = new KeyRecord(root.Length, rootOffset, reader);
        var file = new RegistryHiveFile(writablePath ?? path, nk.Name)
        {
            _sequence = header.PrimarySequenceNumber,
            _source = path, _reader = reader
        };
        file.Root = file.ReadKey(reader, rootOffset, 0);
        return file;
    }

    private RegistryKeyData ReadKey(FileRegistry reader, uint offset, int depth)
    {
        if (depth > 512) throw new InvalidDataException("Registry key nesting exceeds the supported depth");
        var raw = reader.Cell(offset);
        if (!raw.AsSpan(4, 2).SequenceEqual("nk"u8)) throw new InvalidDataException("Invalid registry key");
        var nk = new KeyRecord(raw.Length, offset, reader);
        var key = new RegistryKeyData(this)
        {
            CellOffset = checked((int)offset), Name = nk.Name,
            ParentOffset = unchecked((int)nk.ParentCellIndex),
            ClassName = nk.ClassLength == 0 ? "" : Encoding.Unicode.GetString(
                reader.ReadBytesFromHive(4100L + nk.ClassCellIndex, nk.ClassLength)),
            LastWriteTime = nk.LastWriteTimestamp.ToFileTime(), Flags = (ushort)nk.Flags
        };
        if (nk.SecurityCellIndex != uint.MaxValue)
        {
            var security = reader.Cell(nk.SecurityCellIndex);
            if (!security.AsSpan(4, 2).SequenceEqual("sk"u8)) throw new InvalidDataException("Invalid registry security cell");
            var length = BitConverter.ToInt32(security, 20);
            if (length < 20 || length > security.Length - 24) throw new InvalidDataException("Invalid registry security descriptor");
            key.SecurityDescriptor = key.OriginalSecurityDescriptor = security.AsSpan(24, length).ToArray();
            key.SecurityCellOffset = checked((int)nk.SecurityCellIndex);
        }
        key.LoadSubKeys = () =>
        {
            var children = new Dictionary<string, RegistryKeyData>(StringComparer.OrdinalIgnoreCase);
            if (nk.SubkeyCountsStable != 0)
                foreach (var childOffset in ReadSubkeyOffsets(reader, nk.SubkeyListsStableCellIndex, new HashSet<uint>(), 0))
                {
                    var child = ReadKey(reader, childOffset, depth + 1);
                    children.Add(child.Name, child);
                }
            if (children.Count != nk.SubkeyCountsStable) throw new InvalidDataException("Invalid registry subkey count");
            return children;
        };
        key.LoadValues = () =>
        {
            var values = new Dictionary<string, RegistryValueData>(StringComparer.OrdinalIgnoreCase);
            if (nk.ValueListCount == 0) return values;
            var offsets = reader.Cell(nk.ValueListCellIndex);
            if (nk.ValueListCount > (offsets.Length - 4) / 4) throw new InvalidDataException("Invalid registry value list");
            for (var i = 0; i < nk.ValueListCount; i++)
            {
                var valueOffset = BitConverter.ToUInt32(offsets, 4 + i * 4);
                var cell = reader.Cell(valueOffset);
                if (!cell.AsSpan(4, 2).SequenceEqual("vk"u8)) throw new InvalidDataException("Invalid registry value");
                var vk = new Registry.Cells.VkCellRecord(cell.Length, valueOffset, (int)reader.Header.MinorVersion, reader);
                values.Add(vk.NameLength == 0 ? "" : vk.ValueName, new()
                {
                    Type = BitConverter.ToUInt32(cell, 16),
                    LoadData = () =>
                    {
                        var data = vk.ValueDataRaw;
                        if (data.Length != (vk.DataLength & 0x7FFFFFFF)) throw new InvalidDataException("Truncated registry value");
                        return data;
                    }
                });
            }
            return values;
        };
        return key;
    }

    private static IEnumerable<uint> ReadSubkeyOffsets(FileRegistry reader, uint offset, HashSet<uint> seen, int depth)
    {
        if (depth > 512 || !seen.Add(offset)) throw new InvalidDataException("Invalid registry subkey list");
        var cell = reader.Cell(offset);
        var signature = Encoding.ASCII.GetString(cell, 4, 2);
        var count = BitConverter.ToUInt16(cell, 6);
        var stride = signature is "lf" or "lh" ? 8 : 4;
        if (signature is not ("ri" or "li" or "lf" or "lh") || count > (cell.Length - 8) / stride)
            throw new InvalidDataException("Invalid registry subkey list");
        for (var i = 0; i < count; i++)
        {
            var child = BitConverter.ToUInt32(cell, 8 + i * stride);
            if (signature == "ri")
            {
                foreach (var item in ReadSubkeyOffsets(reader, child, seen, depth + 1)) yield return item;
            }
            else yield return child;
        }
    }

    internal void Save(bool overwrite = true) => Save(null, overwrite);

    internal void SaveChanges(IEnumerable<RegistryKeyData> keys) => Save(null, true, keys);

    internal void Save(RegistryKeyData? changed, bool overwrite = true, IEnumerable<RegistryKeyData>? changes = null)
    {
        if (ReadOnly) throw new UnauthorizedAccessException("The hive was loaded read-only");
        var temp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            HostFileSystem.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            RegistryHiveWriter writer;
            using (var stream = HostFileSystem.Open(temp, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None))
            {
                writer = new RegistryHiveWriter(stream);
                writer.Write(this, unchecked(_sequence + 1), changes ?? (changed is null ? [] : [changed]));
                stream.Flush();
            }
            HostFileSystem.Move(temp, FilePath, overwrite);
            foreach (var (key, location) in writer.WrittenKeys)
            {
                key.CellOffset = location.Offset;
                key.ParentOffset = location.Parent;
                key.Name = location.Name;
            }
            foreach (var (key, offset) in writer.WrittenSecurity)
            {
                key.SecurityCellOffset = offset;
                key.OriginalSecurityDescriptor = key.SecurityDescriptor;
            }
            _sequence = unchecked(_sequence + 1);
            _source = FilePath;
            if (_reader is not null)
            {
                _reader.HivePath = FilePath;
                _reader.Invalidate();
            }
        }
        finally
        {
            if (HostFileSystem.FileExists(temp)) HostFileSystem.DeleteFile(temp);
        }
    }
}
