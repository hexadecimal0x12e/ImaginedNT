using System.Text;
using ImaginedNT.Core.Io;

namespace ImaginedNT.Core.Runtime;

// Existing cells stay at their offsets; changed records are committed through a temporary file.
internal sealed class RegistryHiveWriter
{
    private readonly Stream _stream;
    internal Dictionary<RegistryKeyData, (int Offset, int Parent, string Name)> WrittenKeys { get; } = new();
    private readonly BinaryWriter _writer;
    internal Dictionary<RegistryKeyData, int> WrittenSecurity { get; } = new();
    private readonly Dictionary<string, (int Offset, int References)> _security = new();
    private long _binEnd = 4096;
    private int _minorVersion = 5;
    // SYSTEM owns new keys; the default DACL grants Everyone KEY_ALL_ACCESS.
    private static readonly byte[] DefaultSecurity = Convert.FromHexString(
        "010004801400000020000000000000002C000000" +
        "010100000000000512000000010100000000000512000000" +
        "02001C0001000000000014003F000F00010100000000000100000000");

    internal RegistryHiveWriter(Stream stream)
    {
        _stream = stream;
        _writer = new(_stream, Encoding.Unicode, leaveOpen: true);
        _stream.SetLength(4096);
    }

    internal void Write(RegistryHiveFile hive, uint sequence, IEnumerable<RegistryKeyData> changes)
    {
        try
        {
            if (hive.SourcePath is { } source)
            {
                using var input = HostFileSystem.OpenRead(source);
                input.Position = 24;
                Span<byte> version = stackalloc byte[4];
                input.ReadExactly(version);
                _minorVersion = BitConverter.ToInt32(version);
                input.Position = 0;
                _stream.Position = 0;
                input.CopyTo(_stream);
                if ((_stream.Length & 4095) != 0) throw new InvalidDataException("Invalid hive length");
                _binEnd = _stream.Length;
            }
            var root = hive.Root.CellOffset;
            if (root < 0) root = WriteKey(hive.Root, hive.RootName, -1, 0);
            else
                foreach (var key in changes)
                    if (key.CellOffset >= 0 && !WrittenKeys.ContainsKey(key))
                        WriteKey(key, key.Name, key.ParentOffset, 0);
            FinishBin();
            var security = _security.Values.ToArray();
            for (var i = 0; i < security.Length; i++)
            {
                At(security[i].Offset, 8);
                _writer.Write(security[(i + 1) % security.Length].Offset);
                _writer.Write(security[(i + security.Length - 1) % security.Length].Offset);
                _writer.Write(security[i].References);
            }
            if (security.Length > 0 && hive.Root.SecurityCellOffset >= 0)
            {
                var anchor = hive.Root.SecurityCellOffset;
                At(anchor, 8);
                Span<byte> nextBytes = stackalloc byte[4];
                _stream.ReadExactly(nextBytes);
                var next = BitConverter.ToInt32(nextBytes);
                At(anchor, 8);
                _writer.Write(security[0].Offset);
                At(security[0].Offset, 12);
                _writer.Write(anchor);
                At(security[^1].Offset, 8);
                _writer.Write(next);
                At(next, 12);
                _writer.Write(security[^1].Offset);
            }

            _stream.Position = 0;
            _writer.Write("regf"u8);
            _writer.Write(sequence);
            _writer.Write(sequence);
            _writer.Write(DateTime.UtcNow.ToFileTimeUtc());
            _writer.Write(1); // major version
            _writer.Write(_minorVersion);
            _writer.Write(0); // primary hive
            _writer.Write(1); // direct memory load format
            _writer.Write(root);
            _writer.Write(checked((int)_stream.Length - 4096));
            _writer.Write(1); // clustering factor
            var name = Path.GetFileName(hive.FilePath);
            _writer.Write(Encoding.Unicode.GetBytes(name[..Math.Min(31, name.Length)]));
            _writer.Flush();
            var bytes = new byte[4096];
            _stream.Position = 0;
            _stream.ReadExactly(bytes);
            var checksum = 0;
            for (var i = 0; i < 0x1FC; i += 4) checksum ^= BitConverter.ToInt32(bytes, i);
            _stream.Position = 0x1FC;
            _writer.Write(checksum switch { 0 => 1, -1 => -2, _ => checksum });
        }
        finally
        {
            _writer.Dispose();
        }
    }

    private void At(int cell, int offset = 4) => _stream.Position = 4096L + cell + offset;

    private void FinishBin()
    {
        if (_stream.Length == _binEnd) return;
        _stream.Position = _stream.Length;
        _writer.Write(checked((int)(_binEnd - _stream.Position)));
        _stream.SetLength(_binEnd);
    }

    private int Allocate(int length)
    {
        var size = checked((length + 11) & ~7);
        if (_stream.Length + size > _binEnd)
        {
            FinishBin();
            var start = _stream.Length;
            var binSize = checked((size + 32 + 4095) & ~4095);
            _binEnd = start + binSize;
            _stream.Position = start;
            _writer.Write("hbin"u8);
            _writer.Write(checked((int)start - 4096));
            _writer.Write(binSize);
            _stream.SetLength(start + 32);
        }
        var cell = checked((int)_stream.Length - 4096);
        _stream.Position = _stream.Length;
        _writer.Write(-size);
        _stream.SetLength(_stream.Position + size - 4);
        return cell;
    }

    private int WriteCell(ReadOnlySpan<byte> bytes)
    {
        var cell = Allocate(bytes.Length);
        At(cell);
        _writer.Write(bytes);
        return cell;
    }

    private int WriteSecurity(byte[]? descriptor)
    {
        descriptor ??= DefaultSecurity;
        var id = Convert.ToBase64String(descriptor);
        if (_security.TryGetValue(id, out var entry))
        {
            _security[id] = (entry.Offset, entry.References + 1);
            return entry.Offset;
        }
        var cell = Allocate(20 + descriptor.Length);
        At(cell);
        _writer.Write("sk"u8);
        _writer.Write((ushort)0);
        At(cell, 20);
        _writer.Write(descriptor.Length);
        _writer.Write(descriptor);
        _security.Add(id, (cell, 1));
        return cell;
    }

    private int WriteKey(RegistryKeyData key, string name, int parent, int depth)
    {
        if (depth > 512) throw new InvalidDataException("Registry key nesting exceeds the supported depth");
        var nameBytes = (key.CellOffset >= 0 && (key.Flags & 0x20) != 0 ? Encoding.GetEncoding(1252) : Encoding.Unicode).GetBytes(name);
        var classBytes = Encoding.Unicode.GetBytes(key.ClassName);
        var cell = key.CellOffset >= 0 ? key.CellOffset : Allocate(76 + nameBytes.Length);
        WrittenKeys[key] = (cell, parent, name);
        var security = key.SecurityCellOffset >= 0 && ReferenceEquals(key.SecurityDescriptor, key.OriginalSecurityDescriptor)
            ? key.SecurityCellOffset : WriteSecurity(key.SecurityDescriptor);
        WrittenSecurity[key] = security;
        var classCell = classBytes.Length == 0 ? -1 : WriteCell(classBytes);
        var values = key.Values.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .Select(p => WriteValue(p.Key, p.Value)).ToArray();
        var valueList = WriteOffsets(values);
        // Mounted hives are written to their own files and never copied into the parent hive.
        var children = key.SubKeys.Where(p => p.Value.Hive == key.Hive && !p.Value.Volatile)
            .OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase).ToArray();
        var subkeys = children.Select(p => (Offset: p.Value.CellOffset >= 0 ? p.Value.CellOffset : WriteKey(p.Value, p.Key, cell, depth + 1), Name: p.Key)).ToArray();
        var subkeyList = WriteSubkeys(subkeys);

        At(cell);
        _writer.Write("nk"u8);
        _writer.Write((ushort)((key.Flags & 0xFFF0) | (parent == -1 ? 0xC : 0)));
        _writer.Write(key.LastWriteTime);
        _writer.Write(0);
        _writer.Write(parent);
        _writer.Write(children.Length);
        _writer.Write(0);
        _writer.Write(subkeyList);
        _writer.Write(-1);
        _writer.Write(values.Length);
        _writer.Write(valueList);
        _writer.Write(security);
        _writer.Write(classCell);
        _writer.Write(children.Select(p => p.Key.Length * 2).DefaultIfEmpty().Max());
        _writer.Write(children.Select(p => p.Value.ClassName.Length * 2).DefaultIfEmpty().Max());
        _writer.Write(key.Values.Keys.Select(n => n.Length * 2).DefaultIfEmpty().Max());
        _writer.Write(key.Values.Values.Select(v => v.Data.Length).DefaultIfEmpty().Max());
        _writer.Write(0);
        _writer.Write(checked((ushort)nameBytes.Length));
        _writer.Write(checked((ushort)classBytes.Length));
        _writer.Write(nameBytes);
        return cell;
    }

    private int WriteValue(string name, RegistryValueData value)
    {
        var nameBytes = Encoding.Unicode.GetBytes(name);
        var dataCell = 0;
        if (value.Data.Length > 16344 && _minorVersion > 3)
        {
            var chunks = new List<int>();
            for (var i = 0; i < value.Data.Length; i += 16344)
                chunks.Add(WriteCell(value.Data.AsSpan(i, Math.Min(16344, value.Data.Length - i))));
            var list = WriteOffsets(chunks.ToArray());
            dataCell = Allocate(8);
            At(dataCell);
            _writer.Write("db"u8);
            _writer.Write(checked((ushort)chunks.Count));
            _writer.Write(list);
        }
        else if (value.Data.Length > 4) dataCell = WriteCell(value.Data);

        var cell = Allocate(20 + nameBytes.Length);
        At(cell);
        _writer.Write("vk"u8);
        _writer.Write(checked((ushort)nameBytes.Length));
        _writer.Write((uint)value.Data.Length | (value.Data.Length <= 4 ? 0x80000000u : 0));
        _writer.Write(dataCell);
        if (value.Data.Length <= 4)
        {
            At(cell, 12);
            _writer.Write(value.Data);
        }
        At(cell, 16);
        _writer.Write(value.Type);
        _writer.Write(0);
        _writer.Write(nameBytes);
        return cell;
    }

    private int WriteOffsets(int[] offsets)
    {
        if (offsets.Length == 0) return -1;
        var cell = Allocate(checked(offsets.Length * 4));
        At(cell);
        foreach (var offset in offsets) _writer.Write(offset);
        return cell;
    }

    private int WriteSubkeys((int Offset, string Name)[] keys)
    {
        if (keys.Length == 0) return -1;
        var lists = new List<int>();
        foreach (var chunk in keys.Chunk(512))
        {
            var cell = Allocate(4 + chunk.Length * 8);
            At(cell);
            _writer.Write("lh"u8);
            _writer.Write((ushort)chunk.Length);
            foreach (var key in chunk)
            {
                _writer.Write(key.Offset);
                var hash = 0u;
                foreach (var c in key.Name) hash = unchecked(hash * 37 + char.ToUpperInvariant(c));
                _writer.Write(hash);
            }
            lists.Add(cell);
        }
        if (lists.Count == 1) return lists[0];
        var root = Allocate(4 + lists.Count * 4);
        At(root);
        _writer.Write("ri"u8);
        _writer.Write(checked((ushort)lists.Count));
        foreach (var cell in lists) _writer.Write(cell);
        return root;
    }
}
