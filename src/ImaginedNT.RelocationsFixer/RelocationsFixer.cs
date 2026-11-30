using System.Buffers.Binary;
using Iced.Intel;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Pe;

namespace ImaginedNT.RelocationsFixer;

public static class RelocationsFixer
{
    public static RelocationScan Scan(byte[] data, RelocationScanOptions? options = null, TraceLog? trace = null)
    {
        options ??= new();
        var image = PeImage.Parse(data);
        ValidateMachine(image);
        var candidates = new SortedDictionary<uint, RelocationCandidate>();
        var warnings = new List<string>
        {
            "Static recovery is heuristic: address-shaped constants can be false positives; packed, computed, split and runtime-generated addresses can be missed.",
            "Executable sections use linear decoding; embedded data and overlapping instruction streams require manual review."
        };
        var width = image.Is64Bit ? 8 : 4;
        bool IsAddress(ulong value) => value >= image.ImageBase && value - image.ImageBase < image.SizeOfImage;

        void Add(uint rva, int size, string source, string evidence, bool force = false)
        {
            if (size is not (4 or 8) || options.ExcludeRvas.Contains(rva)) return;
            var section = image.SectionForRva(rva);
            if (section is null || (ulong)(rva - section.VirtualAddress) + (uint)size > section.SizeOfRawData)
            {
                if (force) throw new ArgumentException($"RVA 0x{rva:X} is not a file-backed {size}-byte field.");
                return;
            }
            var offset = image.RvaToFileOffset(rva);
            var value = Read(data, offset, size);
            if (!force && !IsAddress(value)) return;
            var candidate = new RelocationCandidate(rva, offset, size == 8 ? 10 : 3, value, section.Name, source, evidence);
            if (force) candidates[rva] = candidate;
            else candidates.TryAdd(rva, candidate);
        }

        foreach (var section in image.Sections)
        {
            if (section.IsExecutable)
            {
                var bytes = image.ReadRva(section.VirtualAddress, checked((int)section.SizeOfRawData));
                var reader = new ByteArrayCodeReader(bytes);
                var decoder = Decoder.Create(image.Is64Bit ? 64 : 32, reader);
                decoder.IP = image.ImageBase + section.VirtualAddress;
                var invalid = 0;
                while (reader.CanReadByte)
                {
                    decoder.Decode(out var instruction);
                    if (instruction.IsInvalid) { invalid++; continue; }
                    var rva = checked((uint)(instruction.IP - image.ImageBase));
                    var offsets = decoder.GetConstantOffsets(in instruction);
                    if (!instruction.IsIPRelativeMemoryOperand &&
                        instruction.MemorySegment is not (Register.FS or Register.GS))
                        Add(rva + offsets.DisplacementOffset, offsets.DisplacementSize,
                            instruction.MemoryBase == Register.None ? "AbsoluteMemory" : "MemoryDisplacement", instruction.ToString());
                    for (var i = 0; i < instruction.OpCount; i++)
                    {
                        if (instruction.GetOpKind(i) is OpKind.Immediate32 or OpKind.Immediate64 or OpKind.Immediate32to64)
                            Add(rva + offsets.ImmediateOffset, offsets.ImmediateSize, "Immediate", instruction.ToString());
                    }
                }
                if (invalid != 0) warnings.Add($"{section.Name}: {invalid} invalid instructions encountered.");
            }
            else if (options.ScanData && section.Name is not (".reloc" or ".rsrc"))
            {
                var step = options.UnalignedData ? 1u : (uint)width;
                var start = options.UnalignedData ? 0u : ((uint)width - section.VirtualAddress % (uint)width) % (uint)width;
                for (var i = start; (ulong)i + (uint)width <= section.SizeOfRawData; i += step)
                    Add(section.VirtualAddress + i, width, "DataPointer", "Address-shaped data; review before use.");
            }
        }

        // TLS contains defined VA fields, including an end pointer which may equal the image end.
        var tls = image.DataDirectories[PeImage.TlsDirectoryIndex];
        if (tls.IsPresent)
        {
            for (var i = 0; i < 4; i++)
            {
                var rva = checked(tls.VirtualAddress + (uint)(i * width));
                if (Read(data, image.RvaToFileOffset(rva), width) != 0)
                    Add(rva, width, "Tls", "TLS directory VA field", true);
            }
            if (image.Tls is { AddressOfCallbacks: > 0 } info)
                for (var i = 0; i < info.CallbackVas.Count; i++)
                    Add(checked((uint)(info.AddressOfCallbacks - image.ImageBase) + (uint)(i * width)),
                        width, "Tls", "TLS callback VA", true);
        }
        foreach (var rva in options.IncludeRvas) Add(rva, width, "Manual", "Explicit RVA", true);
        var end = 0ul;
        foreach (var c in candidates.Values)
        {
            if (c.Rva < end) throw new InvalidOperationException($"Overlapping candidates at RVA 0x{c.Rva:X}; exclude one explicitly.");
            end = (ulong)c.Rva + (c.Type == 10 ? 8u : 4u);
        }
        if (image.HasRelocations) warnings.Add("An existing relocation table is present; repair refuses to replace it.");
        if (image.Is64Bit && candidates.Values.Any(c => c.Type == 3))
            warnings.Add("AMD64 contains 32-bit address fields: usable bases may be limited by operand truncation or sign extension. A relocation table cannot widen instructions.");
        if (!image.Is64Bit) warnings.Add("PE32 can be repaired, but the current ImaginedNT runtime executes AMD64 only.");
        foreach (var warning in warnings) trace?.Warn(warning);
        trace?.Emit(TraceKind.Image, $"Relocation scan: {image.Machine}, {candidates.Count} candidates");
        return new(image.ImageBase, image.SizeOfImage, image.Is64Bit, candidates.Values.ToArray(), warnings);
    }

    public static byte[] Repair(byte[] data, RelocationScanOptions? options = null, TraceLog? trace = null)
    {
        var image = PeImage.Parse(data);
        if (image.HasRelocations || image.DataDirectories[5].IsPresent)
            throw new InvalidOperationException("A relocation directory already exists; refusing to replace it.");
        var scan = Scan(data, options, trace);
        if (scan.Candidates.Count == 0)
            throw new InvalidOperationException("No relocation candidates found; cannot certify a position-independent image.");
        using var table = new MemoryStream();
        using (var writer = new BinaryWriter(table, System.Text.Encoding.UTF8, true))
        {
            foreach (var page in scan.Candidates.GroupBy(c => c.Rva & ~0xFFFu))
            {
                var entries = page.ToArray();
                writer.Write(page.Key);
                writer.Write(checked((uint)(8 + (entries.Length + (entries.Length & 1)) * 2)));
                foreach (var c in entries) writer.Write((ushort)((c.Type << 12) | (c.Rva & 0xFFF)));
                if ((entries.Length & 1) != 0) writer.Write((ushort)0);
            }
        }
        var result = AppendSection(data, image, table.ToArray());
        var parsed = PeImage.Parse(result);
        if (parsed.RequiresPreferredBase || parsed.Relocations.Count != scan.Candidates.Count)
            throw new InvalidOperationException("Repaired PE failed relocation parser validation.");
        trace?.Emit(TraceKind.Image, $"Rebuilt .reloc: {parsed.Relocations.Count} entries, {result.Length} bytes");
        return result;
    }

    public static RebaseCheck VerifyRebase(byte[] data, ulong newBase)
    {
        var image = PeImage.Parse(data);
        ValidateMachine(image);
        if (image.RequiresPreferredBase) throw new InvalidOperationException("Image has no usable relocation table.");
        if (newBase == image.ImageBase || (newBase & 0xFFFF) != 0 ||
            newBase > ulong.MaxValue - image.SizeOfImage || (!image.Is64Bit && newBase + image.SizeOfImage > 0x1_0000_0000ul))
            throw new ArgumentException("Choose a different, 64 KiB aligned base within the architecture address range.");
        var rebased = (byte[])data.Clone();
        var delta = unchecked(newBase - image.ImageBase);
        var changed = 0;
        var fields = new HashSet<uint>();
        foreach (var r in image.Relocations.OrderBy(r => r.Rva))
        {
            var size = r.Type switch { 10 => 8, 3 => 4, _ => throw new NotSupportedException($"Relocation type {r.Type}") };
            for (var i = 0; i < size; i++)
                if (!fields.Add(checked(r.Rva + (uint)i))) throw new BadImageFormatException("Overlapping relocation fields.");
            var section = image.SectionForRva(r.Rva);
            if (section is null || (ulong)(r.Rva - section.VirtualAddress) + (uint)size > section.SizeOfRawData)
                throw new BadImageFormatException("Relocation field is not file-backed.");
            var offset = image.RvaToFileOffset(r.Rva);
            var before = Read(data, offset, size);
            if (before >= image.ImageBase && before - image.ImageBase < image.SizeOfImage &&
                size == 4 && newBase + (before - image.ImageBase) > uint.MaxValue)
                throw new InvalidOperationException($"RVA 0x{r.Rva:X}: rebased address cannot fit in a 32-bit field.");
            Write(rebased, offset, size, unchecked(before + delta));
            var expected = size == 8 ? unchecked(before + delta) : unchecked((uint)(before + delta));
            if (Read(rebased, offset, size) != expected) throw new InvalidOperationException("Rebase arithmetic failed.");
            if (Read(rebased, offset, size) != before) changed++;
        }
        return new(newBase, image.Relocations.Count, changed);
    }

    private static byte[] AppendSection(byte[] data, PeImage image, byte[] table)
    {
        var pe = checked((int)Read(data, 0x3C, 4));
        var optional = pe + 24;
        var optionalSize = BinaryPrimitives.ReadUInt16LittleEndian(data.AsSpan(pe + 20));
        var directories = optional + (image.Is64Bit ? 112 : 96);
        if (optionalSize < directories - optional + 16 * 8)
            throw new NotSupportedException("Optional header has no room for the standard data directories.");
        if (image.Sections.Count >= 96) throw new NotSupportedException("PE section limit reached.");
        var header = optional + optionalSize + image.Sections.Count * 40;
        var firstRaw = image.Sections.Where(s => s.SizeOfRawData != 0).Select(s => s.PointerToRawData).DefaultIfEmpty(image.SizeOfHeaders).Min();
        // Refuse occupied header space rather than move file offsets hidden in overlays or custom metadata.
        if (header + 40 > Math.Min(firstRaw, image.SizeOfHeaders) || header + 40 > data.Length ||
            data.AsSpan(header, 40).IndexOfAnyExcept((byte)0) >= 0)
            throw new NotSupportedException("No free section-header slot; relink with header padding before repair.");
        uint Align(uint value, uint alignment) => checked((uint)(((ulong)value + alignment - 1) / alignment * alignment));
        var rva = Align(Math.Max(image.SizeOfImage, checked((uint)image.Sections.Max(s => s.EndVirtualAddress))), image.SectionAlignment);
        var raw = Align(checked((uint)data.Length), image.FileAlignment);
        var rawSize = Align(checked((uint)table.Length), image.FileAlignment);
        var result = new byte[checked((int)(raw + rawSize))];
        data.CopyTo(result, 0);
        table.CopyTo(result, checked((int)raw));
        System.Text.Encoding.ASCII.GetBytes(".reloc").CopyTo(result, header);
        Write(result, header + 8, 4, (uint)table.Length);
        Write(result, header + 12, 4, rva);
        Write(result, header + 16, 4, rawSize);
        Write(result, header + 20, 4, raw);
        Write(result, header + 36, 4, 0x42000040); // Initialized, readable, discardable.
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(pe + 6), checked((ushort)(image.Sections.Count + 1)));
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(pe + 22), (ushort)(image.Characteristics & ~1));
        BinaryPrimitives.WriteUInt16LittleEndian(result.AsSpan(optional + 70), (ushort)(image.DllCharacteristics | 0x40));
        Write(result, optional + 8, 4, checked(Read(data, optional + 8, 4) + rawSize));
        Write(result, optional + 56, 4, Align(checked(rva + (uint)table.Length), image.SectionAlignment));
        Write(result, optional + (image.Is64Bit ? 108 : 92), 4, Math.Max(Read(data, optional + (image.Is64Bit ? 108 : 92), 4), 16ul));
        Write(result, directories + 5 * 8, 4, rva);
        Write(result, directories + 5 * 8 + 4, 4, (uint)table.Length);
        // Editing invalidates Authenticode. Preserve overlay bytes, remove the stale certificate directory.
        Write(result, directories + 4 * 8, 8, 0);
        Write(result, optional + 64, 4, 0);
        ulong sum = 0;
        for (var i = 0; i < result.Length; i += 2)
        {
            sum += (uint)(result[i] | (i + 1 < result.Length ? result[i + 1] << 8 : 0));
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum = (sum & 0xFFFF) + (sum >> 16);
        Write(result, optional + 64, 4, checked(sum + (uint)result.Length));
        return result;
    }

    private static void ValidateMachine(PeImage image)
    {
        if (!((image.Machine == PeMachine.Amd64 && image.Is64Bit) || (image.Machine == PeMachine.I386 && !image.Is64Bit)))
            throw new NotSupportedException("Only AMD64 PE32+ and I386 PE32 are supported.");
        if (image.Sections.Count == 0) throw new BadImageFormatException("Image has no sections.");
    }

    private static ulong Read(byte[] data, int offset, int size) => size == 8
        ? BinaryPrimitives.ReadUInt64LittleEndian(data.AsSpan(offset, 8))
        : BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4));

    private static void Write(byte[] data, int offset, int size, ulong value)
    {
        if (size == 8) BinaryPrimitives.WriteUInt64LittleEndian(data.AsSpan(offset, 8), value);
        else BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(offset, 4), unchecked((uint)value));
    }
}
