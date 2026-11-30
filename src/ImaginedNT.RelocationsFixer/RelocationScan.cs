namespace ImaginedNT.RelocationsFixer;

public sealed class RelocationScanOptions
{
    public bool ScanData { get; init; } = true;
    public bool UnalignedData { get; init; }
    public IReadOnlyCollection<uint> IncludeRvas { get; init; } = Array.Empty<uint>();
    public IReadOnlyCollection<uint> ExcludeRvas { get; init; } = Array.Empty<uint>();
}

public sealed record RelocationCandidate(uint Rva, int FileOffset, int Type, ulong Value,
    string Section, string Source, string Evidence);

public sealed record RelocationScan(ulong ImageBase, uint SizeOfImage, bool Is64Bit,
    IReadOnlyList<RelocationCandidate> Candidates, IReadOnlyList<string> Warnings);

public sealed record RebaseCheck(ulong NewBase, int RelocationCount, int ChangedFields);
