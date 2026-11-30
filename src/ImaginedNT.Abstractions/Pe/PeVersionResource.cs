using System.Buffers.Binary;
using System.Text;

namespace ImaginedNT.Core.Pe;

public static class PeVersionResource
{
    public static byte[]? Read(PeImage image) => ReadResource(image, 16, 1, true);

    public static byte[]? ReadResource(PeImage image, uint typeId, uint resourceId, bool fallback = false)
    {
        const int resourceDirectory = 2;
        const uint directoryBit = 0x80000000;
        if (image.DataDirectories.Count <= resourceDirectory ||
            image.DataDirectories[resourceDirectory] is not { IsPresent: true } directory ||
            directory.Size < 16 || image.SectionForRva(directory.VirtualAddress) is not { } section)
            return null;

        var delta = directory.VirtualAddress - section.VirtualAddress;
        if (delta >= section.SizeOfRawData) return null;
        var offset = (ulong)section.PointerToRawData + delta;
        var data = image.Data.Span;
        if (offset >= (ulong)data.Length) return null;
        var table = data.Slice((int)offset,
            (int)Math.Min(Math.Min(directory.Size, section.SizeOfRawData - delta), (uint)(data.Length - (int)offset)));
        var type = FindEntry(table, 0, typeId, directory: true);
        if (type is null) return null;
        var name = FindEntry(table, type.Value & ~directoryBit, resourceId, directory: true);
        if (name is null && fallback) name = FindEntry(table, type.Value & ~directoryBit, null, directory: true);
        if (name is null) return null;
        var language = FindEntry(table, name.Value & ~directoryBit, 0, directory: false)
            ?? FindEntry(table, name.Value & ~directoryBit, null, directory: false);
        if (language is not uint entry || entry > table.Length - 16) return null;
        var rva = U32(table, (int)entry);
        var size = U32(table, (int)entry + 4);
        if (size < 6 || image.SectionForRva(rva) is not { } payload) return null;
        delta = rva - payload.VirtualAddress;
        offset = (ulong)payload.PointerToRawData + delta;
        if ((ulong)delta + size > payload.SizeOfRawData || offset + size > (ulong)data.Length)
            return null;
        return data.Slice((int)offset, (int)size).ToArray();
    }

    public static Version? ReadFileVersion(PeImage image)
    {
        var bytes = Read(image);
        const int fixedInfo = 40;
        const int fixedSize = 52;
        if (bytes is not { Length: >= fixedInfo + fixedSize } ||
            U16(bytes, 0) < fixedInfo + fixedSize || U16(bytes, 0) > bytes.Length ||
            U16(bytes, 2) < fixedSize || U16(bytes, 4) != 0 ||
            Encoding.Unicode.GetString(bytes.AsSpan(6, 32)) != "VS_VERSION_INFO\0" ||
            U32(bytes, fixedInfo) != 0xFEEF04BD)
            return null;

        var ms = U32(bytes, fixedInfo + 8);
        var ls = U32(bytes, fixedInfo + 12);
        return new((int)(ms >> 16), (int)(ms & 0xffff), (int)(ls >> 16), (int)(ls & 0xffff));
    }

    private static uint? FindEntry(ReadOnlySpan<byte> table, uint offset, uint? id, bool directory)
    {
        if ((ulong)offset + 16 > (ulong)table.Length) return null;
        int header = (int)offset;
        int count = U16(table, header + 12) + U16(table, header + 14);
        int start = header + 16;
        if (count > (table.Length - start) / 8) return null;
        for (var i = 0; i < count; i++)
        {
            int entry = start + i * 8;
            uint target = U32(table, entry + 4);
            if ((target >> 31 != 0) == directory && (id is null || U32(table, entry) == id.Value))
                return target;
        }
        return null;
    }

    private static ushort U16(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt16LittleEndian(data[offset..]);

    private static uint U32(ReadOnlySpan<byte> data, int offset) =>
        BinaryPrimitives.ReadUInt32LittleEndian(data[offset..]);
}
