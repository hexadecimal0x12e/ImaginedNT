using System.Runtime.InteropServices;
using System.Text;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Reads WinRT HSTRINGs out of guest memory.  The runtime does not implement
/// <c>WindowsCreateString</c>, so the strings the guest passes to the shims are the real combase
/// structures built by the guest's own combase code: a header with the character count followed by a
/// pointer to the UTF-16 buffer.  The exact field offsets differ between the strings combase keeps
/// inline and the ones it allocates, so the header is probed at the offsets seen in practice and a
/// candidate is only accepted when it looks like text.
/// </summary>
internal static class WinRtStrings
{
    private static readonly ulong[] BufferOffsets = [0x10, 0x18, 0x8, 0x20];
    private static readonly ulong[] InlineOffsets = [0x8, 0x10, 0x18];

    /// <summary>Decodes <paramref name="handle"/>; <paramref name="probe"/> always describes the header.</summary>
    internal static string? TryDecode(ApiCallContext c, ulong handle, out string probe)
    {
        probe = "none";
        if (handle < 0x10000) return null;
        uint length;
        try
        {
            var flags = c.Memory.Read<uint>(handle);
            length = c.Memory.Read<uint>(handle + 4);
            probe = $"flags=0x{flags:X}, length={length}";
        }
        catch
        {
            return null;
        }

        if (length is > 0 and <= 1024)
        {
            foreach (var offset in BufferOffsets)
            {
                if (TryReadAt(c, handle, offset, (int)length) is not { } text) continue;
                probe += $", buffer=+0x{offset:X}";
                return text;
            }
        }

        // Inline strings can carry a 16-bit length in front of the buffer pointer instead.
        ushort shortLength;
        try { shortLength = c.Memory.Read<ushort>(handle); }
        catch { return null; }
        if (shortLength is 0 or > 1024) return null;
        foreach (var offset in InlineOffsets)
        {
            if (TryReadAt(c, handle, offset, shortLength) is not { } text) continue;
            probe += $", shortLength={shortLength}, buffer=+0x{offset:X}";
            return text;
        }
        return null;
    }

    private static string? TryReadAt(ApiCallContext c, ulong handle, ulong offset, int length)
    {
        ulong buffer;
        try { buffer = c.Memory.Read<ulong>(handle + offset); }
        catch { return null; }
        if (buffer < 0x10000) return null;
        try
        {
            var bytes = c.ReadBytes(buffer, length * 2);
            var text = Encoding.Unicode.GetString(bytes);
            foreach (var ch in text)
                if (ch < 0x20 || ch > 0x7E) return null;
            return text;
        }
        catch
        {
            return null;
        }
    }
}
