using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Pe;

namespace ImaginedNT.Core.Runtime;

internal sealed class GuestStaticTls(ImaginedProcess process)
{
    private sealed record ImageStorage(PeMappedImage Image, byte[] Template, ulong Size);

    private sealed class ThreadStorage
    {
        internal ulong Vector;
        internal ulong VectorSize;
        internal int InitializedSlots;
        internal readonly List<ulong> Allocations = [];
    }

    private readonly object _gate = new();
    private readonly List<ImageStorage?> _images = [];
    private readonly Dictionary<ImaginedThread, ThreadStorage> _threads = [];

    internal void RegisterImage(PeMappedImage image)
    {
        if (image.Image.Tls is not { AddressOfIndex: > 0 } tls) return;
        var template = Array.Empty<byte>();
        if (tls.StartAddressOfRawData != tls.EndAddressOfRawData)
        {
            if (tls.EndAddressOfRawData < tls.StartAddressOfRawData)
                throw new BadImageFormatException($"{image.Image.FileName}: invalid static TLS template");
            var length = tls.EndAddressOfRawData - tls.StartAddressOfRawData;
            var address = GetMappedAddress(image, tls.StartAddressOfRawData, length);
            template = process.Memory.ReadBytes(address, checked((int)length));
        }
        var index = GetMappedAddress(image, tls.AddressOfIndex, sizeof(uint));
        lock (_gate)
        {
            process.Memory.Write(index, (uint)_images.Count);
            _images.Add(new ImageStorage(image, template, (ulong)template.Length + tls.SizeOfZeroFill));
        }
    }

    internal void UnregisterImage(PeMappedImage image)
    {
        lock (_gate)
        {
            var slot = _images.FindIndex(s => s?.Image == image);
            if (slot >= 0) _images[slot] = null;
        }
    }

    internal ulong GetVector(ImaginedThread thread)
    {
        lock (_gate)
        {
            if (!_threads.TryGetValue(thread, out var storage))
                _threads.Add(thread, storage = new ThreadStorage());

            var size = (ulong)_images.Count * sizeof(ulong);
            if (size > storage.VectorSize)
            {
                var vector = Allocate(size, "static TLS vector", out var capacity);
                try
                {
                    if (storage.InitializedSlots > 0)
                        process.Memory.WriteBytes(vector, process.Memory.ReadBytes(storage.Vector,
                            checked(storage.InitializedSlots * sizeof(ulong))));
                }
                catch
                {
                    process.Memory.TryFree(vector, 0, FreeType.Release);
                    throw;
                }
                // A guest frame can still hold the previous vector while it loads a DLL.
                storage.Allocations.Add(vector);
                storage.Vector = vector;
                storage.VectorSize = capacity;
            }

            for (; storage.InitializedSlots < _images.Count; storage.InitializedSlots++)
            {
                if (_images[storage.InitializedSlots] is not { } image) continue;
                var block = Allocate(Math.Max(1UL, image.Size), "static TLS data", out _);
                try
                {
                    if (image.Template.Length != 0) process.Memory.WriteBytes(block, image.Template);
                    process.Memory.Write(storage.Vector + (ulong)storage.InitializedSlots * sizeof(ulong), block);
                }
                catch
                {
                    process.Memory.TryFree(block, 0, FreeType.Release);
                    throw;
                }
                storage.Allocations.Add(block);
            }
            return storage.Vector;
        }
    }

    internal void ReleaseThread(ImaginedThread thread)
    {
        lock (_gate)
        {
            if (!_threads.Remove(thread, out var storage)) return;
            foreach (var address in storage.Allocations) process.Memory.TryFree(address, 0, FreeType.Release);
        }
    }

    private ulong Allocate(ulong size, string label, out ulong capacity)
    {
        var status = process.Memory.TryAllocate(0, size, MemoryProtection.ReadWrite,
            AllocationType.Reserve | AllocationType.Commit, out var address, out capacity, label);
        if (status != NtStatus.Success)
            throw new OutOfMemoryException($"Cannot allocate {label} for guest process {process.Id} (0x{status:X8}).");
        return address;
    }

    private static ulong GetMappedAddress(PeMappedImage image, ulong preferredAddress, ulong size)
    {
        if (preferredAddress < image.Image.ImageBase || size > image.SizeOfImage ||
            preferredAddress - image.Image.ImageBase > image.SizeOfImage - size)
            throw new BadImageFormatException($"{image.Image.FileName}: static TLS directory points outside the image");
        return image.BaseAddress + (preferredAddress - image.Image.ImageBase);
    }
}
