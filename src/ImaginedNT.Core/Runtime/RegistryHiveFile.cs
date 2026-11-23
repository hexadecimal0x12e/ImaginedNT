using ImaginedNT.Core.Io;
using Registry;
using Registry.Abstractions;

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

    internal static RegistryHiveFile Open(string path, string? writablePath = null)
    {
        var bytes = HostFileSystem.ReadAllBytes(path);
        try
        {
            if (bytes.Length < 8192 || !bytes.AsSpan(0, 4).SequenceEqual("regf"u8))
                throw new InvalidDataException("Invalid registry hive header");
            var hive = new RegistryHive(bytes, path) { RecoverDeleted = false };
            if (hive.Header.PrimarySequenceNumber != hive.Header.SecondarySequenceNumber)
                throw new InvalidDataException("The hive is dirty; recover its transaction logs before loading it");
            var checksum = hive.Header.CalculatedChecksum switch { 0 => 1, -1 => -2, var n => n };
            if (hive.Header.CheckSum != checksum || hive.Header.Type != 0 || hive.Header.Format != 1 ||
                hive.Header.Length > bytes.Length - 4096)
                throw new InvalidDataException("Invalid registry hive header");
            if (!hive.ParseHive() || hive.Root is null || hive.HardParsingErrors != 0)
                throw new InvalidDataException("The registry hive contains invalid records");
            var file = new RegistryHiveFile(writablePath ?? path, hive.Root.KeyName) { _sequence = hive.Header.PrimarySequenceNumber };
            file.Root = ReadKey(hive.Root, hive, file, 0);
            return file;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not InvalidDataException)
        {
            throw new InvalidDataException($"Invalid registry hive: {path}", ex);
        }
    }

    private static RegistryKeyData ReadKey(RegistryKey source, RegistryHive hive, RegistryHiveFile file, int depth)
    {
        if (depth > 512 || source.NkRecord.SubkeyCountsStable != source.SubKeys.Count ||
            source.NkRecord.ValueListCount != source.Values.Count)
            throw new InvalidDataException("Invalid registry key tree");
        var key = new RegistryKeyData(file)
        {
            ClassName = source.ClassName,
            LastWriteTime = source.LastWriteTime?.ToFileTime() ?? 0,
            Flags = (ushort)source.NkRecord.Flags
        };
        var offset = checked((int)source.NkRecord.SecurityCellIndex + 4096);
        if (offset >= 4096 && offset <= hive.FileBytes.Length - 24 &&
            hive.FileBytes.AsSpan(offset + 4, 2).SequenceEqual("sk"u8))
        {
            var length = BitConverter.ToInt32(hive.FileBytes, offset + 20);
            if (length < 20 || length > hive.FileBytes.Length - offset - 24)
                throw new InvalidDataException("Invalid registry security descriptor");
            key.SecurityDescriptor = hive.FileBytes.AsSpan(offset + 24, length).ToArray();
        }
        foreach (var value in source.Values)
        {
            var data = value.ValueDataRaw;
            if (data.Length != (value.VkRecord.DataLength & 0x7FFFFFFF))
                throw new InvalidDataException("Truncated registry value");
            key.Values.Add(value.VkRecord.NameLength == 0 ? "" : value.ValueName,
                new() { Type = BitConverter.ToUInt32(value.VkRecord.RawBytes, 16), Data = data });
        }
        foreach (var child in source.SubKeys)
            key.SubKeys.Add(child.KeyName, ReadKey(child, hive, file, depth + 1));
        return key;
    }

    internal void Save(bool overwrite = true)
    {
        if (ReadOnly) throw new UnauthorizedAccessException("The hive was loaded read-only");
        var temp = FilePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            HostFileSystem.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            using (var stream = HostFileSystem.Open(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(new RegistryHiveWriter().Write(this, unchecked(_sequence + 1)));
                stream.Flush(flushToDisk: true);
            }
            HostFileSystem.Move(temp, FilePath, overwrite);
            _sequence = unchecked(_sequence + 1);
        }
        finally
        {
            if (HostFileSystem.FileExists(temp)) HostFileSystem.DeleteFile(temp);
        }
    }
}
