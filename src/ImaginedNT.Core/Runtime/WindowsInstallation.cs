using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Pe;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

internal sealed class WindowsInstallation
{
    private readonly Dictionary<string, string> _contracts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<uint, string> _syscalls = [];
    private readonly Lazy<string?> _commonControlsV6;
    internal string Root { get; }
    internal string SystemDirectory => Path.Combine(Root, "Windows", "System32");

    internal WindowsInstallation(string root)
    {
        Root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
        _commonControlsV6 = new(FindCommonControlsV6);
        ReadApiSets(PeImage.Load(Path.Combine(SystemDirectory, "apisetschema.dll")));
        ReadSyscalls(PeImage.Load(Path.Combine(SystemDirectory, "ntdll.dll")));
        ReadSyscalls(PeImage.Load(Path.Combine(SystemDirectory, "win32u.dll")));
    }

    internal string Resolve(string module, string? importer = null)
    {
        var key = ApiRegistry.NormalizeModule(module);
        if (key == "comctl32" && !Path.IsPathRooted(module) &&
            string.Equals(Path.GetFileName(importer), "Taskmgr.exe", StringComparison.OrdinalIgnoreCase))
            return _commonControlsV6.Value ?? module;
        if (!key.StartsWith("api-", StringComparison.Ordinal) && !key.StartsWith("ext-", StringComparison.Ordinal)) return module;
        var revision = key.LastIndexOf('-');
        if (revision < 0) return module;
        key = key[..revision];
        return _contracts.GetValueOrDefault(key + "!" + ApiRegistry.NormalizeModule(importer ?? "")) ??
            _contracts.GetValueOrDefault(key) ?? module;
    }

    private string? FindCommonControlsV6()
    {
        var store = Path.Combine(Root, "Windows", "WinSxS");
        if (!HostFileSystem.DirectoryExists(store)) return null;

        return HostFileSystem.GetFileSystemEntries(store, "amd64_microsoft.windows.common-controls_6595b64144ccf1df_6.0.*_none_*")
            .Where(HostFileSystem.DirectoryExists)
            .Select(directory => (Path: Path.Combine(directory, "comctl32.dll"),
                Version: Version.TryParse(Path.GetFileName(directory).Split('_')[3], out var version) ? version : null))
            .Where(candidate => candidate.Version is not null && HostFileSystem.FileExists(candidate.Path))
            .OrderByDescending(candidate => candidate.Version)
            .Select(candidate => candidate.Path)
            .FirstOrDefault();
    }

    internal bool TryGetSyscall(uint number, out string name) => _syscalls.TryGetValue(number, out name!);

    internal bool IsCommonControlsV6Path(string path) =>
        _commonControlsV6.IsValueCreated && string.Equals(path, _commonControlsV6.Value, StringComparison.OrdinalIgnoreCase);

    internal void InitializeNativeState(ImaginedProcess process, PeMappedImage module)
    {
        if (module.Image.FileName.Equals("userinit.exe", StringComparison.OrdinalIgnoreCase))
        {
            InitializePebReferences(process, module);
            return;
        }
        if (ApiRegistry.NormalizeModule(module.Image.FileName) == "user32")
        {
            InitializeUserState(process, module);
            return;
        }
        if (ApiRegistry.NormalizeModule(module.Image.FileName) != "ntdll") return;
        // Ldr normally initializes the private thread-pool topology cache. Its layout is build-specific.
        if (Convert.ToHexString(SHA256.HashData(module.Image.Data.Span)) !=
            "12D1BAC765448DB638ADC8327DE1101E5E2EB5829B8DA7EDD5B216A45C717EEC")
            throw new PlatformNotSupportedException("The Windows ntdll build has no native initialization layout.");
        InitializeGuestPeb(process);
        // TppWorkerThread keeps stack nodes in PEB.TppWorkerpList. Never link them into the host PEB.
        process.Memory.WriteBytes(module.BaseAddress + 0x52B4B,
            [0xB8, .. BitConverter.GetBytes(checked((uint)process.UserPebAddress)), 0x90, 0x90, 0x90, 0x90]);
        if (!Native.NativeMethods.FlushInstructionCache(Native.NativeMethods.GetCurrentProcess(), (nint)(module.BaseAddress + 0x52B4B), 9))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        if (!GetNumaHighestNodeNumber(out var highestNode)) throw new Win32Exception(Marshal.GetLastWin32Error());
        process.Memory.Write(module.BaseAddress + 0x16B210, checked(highestNode + 1));
        // Ldr also initializes RtlpEnvironmentLock before process-parameter APIs can use it.
        if (!WindowsSynchronization.InitializeCriticalSectionEx((nint)(module.BaseAddress + 0x16A0E0), 0, 0x01000000))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        process.Trace.Emit(TraceKind.Image, $"ntdll topology initialized: nodes={highestNode + 1}, countRva=0x16B210", process.Id);
    }

    private static void InitializeUserState(ImaginedProcess process, PeMappedImage module)
    {
        if (Convert.ToHexString(SHA256.HashData(module.Image.Data.Span)) !=
            "A1331A9B4C8CCA6CCDDA97EFA7B57FE249CB1753B0EE9C212A41856866C21B23")
            throw new PlatformNotSupportedException("The Windows USER32 build has no CSR connection layout.");
        InitializePebReferences(process, module);
    }

    private static void InitializePebReferences(ImaginedProcess process, PeMappedImage module)
    {
        InitializeGuestPeb(process);
        var count = 0;
        // Native session checks and USER32 state must use the guest PEB.
        foreach (var section in module.Image.Sections.Where(s => s.IsExecutable))
        {
            var bytes = module.Image.ReadRva(section.VirtualAddress, checked((int)section.SizeOfRawData));
            for (var i = 0; i + 9 <= bytes.Length; i++)
            {
                if (bytes[i] != 0x65 || bytes[i + 1] != 0x48 || bytes[i + 2] != 0x8B ||
                    (bytes[i + 3] & 0xC7) != 4 || bytes[i + 4] != 0x25 ||
                    BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(i + 5, 4)) != 0x60) continue;
                byte[] patch = [(byte)(0xB8 + ((bytes[i + 3] >> 3) & 7)), 0, 0, 0, 0, 0x90, 0x90, 0x90, 0x90];
                BinaryPrimitives.WriteUInt32LittleEndian(patch.AsSpan(1, 4), checked((uint)process.UserPebAddress));
                process.Memory.WriteBytes(module.BaseAddress + section.VirtualAddress + (uint)i, patch);
                count++;
            }
        }
        if (!Native.NativeMethods.FlushInstructionCache(Native.NativeMethods.GetCurrentProcess(), (nint)module.BaseAddress,
            (nuint)module.Image.SizeOfImage)) throw new Win32Exception(Marshal.GetLastWin32Error());
        process.Trace.Emit(TraceKind.Image, $"{module.Image.FileName} guest PEB initialized: address=0x{process.UserPebAddress:X}, references={count}", process.Id);
    }

    private static void InitializeGuestPeb(ImaginedProcess process)
    {
        if (process.UserPebAddress != 0) return;
        for (ulong address = 0x10000000; address < 0x70000000; address += 0x10000)
        {
            if (process.Memory.TryAllocate(address, 0x10000, MemoryProtection.ReadWrite,
                AllocationType.Reserve | AllocationType.Commit, out var peb, out _, "guest PEB") != NtStatus.Success) continue;
            process.UserPebAddress = peb;
            break;
        }
        if (process.UserPebAddress == 0) throw new OutOfMemoryException("Cannot allocate guest PEB.");
        var p = process.UserPebAddress;
        process.Memory.Write(p + 0x20, p + 0x1000);
        process.Memory.Write(p + 0x30, process.Heap.GetHandle());
        process.Memory.Write(p + 0x118, (uint)Environment.ProcessorCount);
        process.Memory.Write(p + 0x2C0, process.SessionId);
        process.Memory.Write(p + 0x390, p + 0x390);
        process.Memory.Write(p + 0x398, p + 0x390);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNumaHighestNodeNumber(out uint highestNode);

    private void ReadApiSets(PeImage image)
    {
        var section = image.Sections.FirstOrDefault(s => s.Name == ".apiset")
            ?? throw new BadImageFormatException("API Set namespace is missing.");
        var data = image.ReadRva(section.VirtualAddress, checked((int)section.SizeOfRawData));
        uint U32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(offset, 4));
        string Text(uint offset, uint size)
        {
            if ((size & 1) != 0) throw new BadImageFormatException("Invalid API Set string.");
            return Encoding.Unicode.GetString(data.AsSpan(checked((int)offset), checked((int)size)));
        }
        if (U32(0) != 6 || U32(4) > data.Length)
            throw new BadImageFormatException("Only API Set namespace v6 is supported.");
        var count = U32(12);
        var entries = U32(16);
        for (uint i = 0; i < count; i++)
        {
            var entry = checked((int)(entries + i * 24));
            if (U32(entry + 12) > U32(entry + 8)) throw new BadImageFormatException("Invalid API Set name length.");
            var name = Text(U32(entry + 4), U32(entry + 12));
            var values = U32(entry + 16);
            var valueCount = U32(entry + 20);
            for (uint j = 0; j < valueCount; j++)
            {
                var value = checked((int)(values + j * 20));
                var host = Text(U32(value + 12), U32(value + 16));
                if (host.Length == 0) continue;
                var importer = Text(U32(value + 4), U32(value + 8));
                _contracts[name + (importer.Length == 0 ? "" : "!" + ApiRegistry.NormalizeModule(importer))] = host;
            }
        }
    }

    private void ReadSyscalls(PeImage image)
    {
        if (image.Machine != PeMachine.Amd64) throw new BadImageFormatException($"Expected AMD64: {image.Path}");
        foreach (var e in image.Exports)
        {
            if (e.Name is null || !e.Name.StartsWith("Nt", StringComparison.Ordinal) || e.Forwarder is not null) continue;
            var section = image.Sections.FirstOrDefault(s => s.IsExecutable && s.ContainsRva(e.Rva));
            if (section is null) continue;
            var stub = image.ReadRva(e.Rva, 32);
            // AMD64 system-call stubs start with mov r10,rcx; mov eax,number.
            if (!stub.AsSpan(0, 4).SequenceEqual(new byte[] { 0x4c, 0x8b, 0xd1, 0xb8 })) continue;
            var number = BinaryPrimitives.ReadUInt32LittleEndian(stub.AsSpan(4, 4));
            if (!_syscalls.TryAdd(number, e.Name) && _syscalls[number] != e.Name)
                throw new BadImageFormatException($"Duplicate system call 0x{number:X}: {e.Name}");
        }
    }
}
