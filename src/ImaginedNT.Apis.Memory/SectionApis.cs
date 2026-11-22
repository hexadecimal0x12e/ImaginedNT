using System.Runtime.InteropServices;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// A pagefile-backed section (shared memory) object.  Guest addresses are host addresses in this
/// runtime, so a section simply owns one host allocation and every mapped view aliases it; that
/// gives real cross-process sharing for the named state RPCSS/RPCRT4 keep in
/// <c>\RPC Control\DSEC*</c> sections.
/// </summary>
public sealed class SectionObject : NtObject
{
    internal ulong Size;
    internal ulong Backing;
    internal string? Path;
    internal uint Attributes;
    internal MemoryProtection InitialProtection;
    internal readonly List<SectionView> Views = new();
    internal readonly object Gate = new();

    internal sealed record SectionView(ImaginedProcess Process, ulong Base, ulong Size);

    public override ObjectType ObjectType => ObjectType.Section;
    public override string? Info => $"path='{Path ?? "<unnamed>"}', base=0x{Backing:X}, size=0x{Size:X}, views={Views.Count}";

    protected override void OnDispose()
    {
        if (Backing != 0)
        {
            VirtualFree((nint)Backing, 0, 0x8000 /* MEM_RELEASE */);
            Backing = 0;
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint VirtualAlloc(nint address, nuint size, uint type, uint protection);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFree(nint address, nuint size, uint type);

    internal static nint Allocate(ulong size, MemoryProtection protection) =>
        VirtualAlloc(0, (nuint)size, 0x3000 /* MEM_COMMIT | MEM_RESERVE */, TranslateProtection(protection));

    internal static uint TranslateProtection(MemoryProtection protection) => protection switch
    {
        MemoryProtection.ReadOnly or MemoryProtection.ExecuteRead or MemoryProtection.Execute => 0x02,
        MemoryProtection.WriteCopy or MemoryProtection.ExecuteWriteCopy => 0x04,
        _ => 0x04
    };
}

public static class SectionApis
{
    private const uint StatusConflictingAddresses = 0xC0000018;
    private const uint SectionAllAccess = 0x000F001F;

    private sealed class Store
    {
        internal readonly Dictionary<string, SectionObject> Named = new(StringComparer.OrdinalIgnoreCase);
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ImaginedRuntime, Store> Stores = new();

    private static Store GetStore(ImaginedRuntime runtime) => Stores.GetValue(runtime, _ => new());

    private static MemoryProtection Translate(uint win32)
    {
        var baseProtection = win32 & 0xFF;
        return baseProtection switch
        {
            0x01 => MemoryProtection.NoAccess,
            0x02 => MemoryProtection.ReadOnly,
            0x04 => MemoryProtection.ReadWrite,
            0x08 => MemoryProtection.WriteCopy,
            0x10 => MemoryProtection.Execute,
            0x20 => MemoryProtection.ExecuteRead,
            0x40 => MemoryProtection.ExecuteReadWrite,
            0x80 => MemoryProtection.ExecuteWriteCopy,
            _ => MemoryProtection.ReadWrite
        };
    }

    [VirtualApi("ntdll.dll", "NtCreateSection", ApiCategory.Memory, "ntdll!ZwCreateSection")]
    private static ulong CreateSection(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || !c.Memory.IsWritable(c.Arg(0), 8) || !c.Memory.IsWritable(c.Arg(1), 4))
            return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var access = c.Read<uint>(c.Arg(1));
        if (c.Arg(2) != 0 && !c.Memory.IsReadable(c.Arg(2), 0x10)) return NtStatus.AccessViolation;
        var attributes = c.ReadObjectAttributes(c.Arg(2));
        if (c.Arg(2) != 0 && attributes.Length is < 0x18 or > 0x30) return NtStatus.InvalidParameter;
        ulong maximumSize = 0;
        if (c.Arg(3) != 0)
        {
            if (!c.Memory.IsReadable(c.Arg(3), 8)) return NtStatus.AccessViolation;
            maximumSize = c.Read<ulong>(c.Arg(3));
        }
        var pageProtection = (uint)c.Arg32(4);
        var allocationAttributes = c.Arg32(5);
        var fileHandle = c.Arg(6);
        if (fileHandle != 0)
        {
            c.Runtime.Trace.Warn($"NtCreateSection: file-backed sections are not implemented (handle=0x{fileHandle:X}, name='{attributes.FullPath ?? attributes.Name}')",
                c.Process.Id, c.Thread.Id);
            return NtStatus.NotSupported;
        }
        if (maximumSize == 0) return NtStatus.InvalidParameter;
        if ((maximumSize & 0xFFF) != 0) return NtStatus.InvalidParameter;
        var protection = Translate(pageProtection);
        var name = attributes.FullPath ?? attributes.Name;
        var store = GetStore(c.Runtime);
        lock (store)
        {
            if (!string.IsNullOrEmpty(name) && store.Named.TryGetValue(name, out var existing))
            {
                if ((attributes.Attributes & (uint)ObjectAttributesFlags.OpenIf) == 0)
                {
                    c.Runtime.Trace.Warn($"NtCreateSection: name collision '{name}'", c.Process.Id, c.Thread.Id);
                    return NtStatus.ObjectNameCollision;
                }
                existing.AddRef();
                var openHandle = c.Handles.Create(existing, access == 0 ? SectionAllAccess : access, name: name,
                    inheritable: (attributes.Attributes & (uint)ObjectAttributesFlags.Inherit) != 0);
                if (openHandle == 0)
                {
                    existing.Release();
                    return NtStatus.AccessDenied;
                }
                c.Write(c.Arg(0), openHandle);
                c.Runtime.Trace.Info($"NtCreateSection(open): name='{name}', size=0x{existing.Size:X} -> handle=0x{openHandle:X}",
                    c.Process.Id, c.Thread.Id);
                return NtStatus.Success;
            }
            var backing = SectionObject.Allocate(maximumSize, protection);
            if (backing == 0) return NtStatus.NoMemory;
            var section = new SectionObject
            {
                Size = maximumSize,
                Backing = (ulong)backing,
                Attributes = allocationAttributes,
                InitialProtection = protection,
                Path = name
            };
            if (!string.IsNullOrEmpty(name))
            {
                section.AddRef(); // the named registry keeps the section alive
                store.Named[name] = section;
            }
            var handle = c.Handles.Create(section, access == 0 ? SectionAllAccess : access, name: name,
                inheritable: (attributes.Attributes & (uint)ObjectAttributesFlags.Inherit) != 0);
            if (handle == 0)
            {
                section.Release();
                if (!string.IsNullOrEmpty(name)) store.Named.Remove(name);
                return NtStatus.AccessDenied;
            }
            c.Write(c.Arg(0), handle);
            c.Runtime.Trace.Info($"NtCreateSection: name='{name}', size=0x{section.Size:X}, pageProtection=0x{pageProtection:X}, " +
                $"allocation=0x{allocationAttributes:X}, backing=0x{section.Backing:X} -> handle=0x{handle:X}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtOpenSection", ApiCategory.Memory, "ntdll!ZwOpenSection")]
    private static ulong OpenSection(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || !c.Memory.IsWritable(c.Arg(0), 8) || !c.Memory.IsWritable(c.Arg(1), 4))
            return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var access = c.Read<uint>(c.Arg(1));
        var attributes = c.ReadObjectAttributes(c.Arg(2));
        var name = attributes.FullPath ?? attributes.Name;
        if (string.IsNullOrEmpty(name)) return NtStatus.InvalidParameter;
        var store = GetStore(c.Runtime);
        lock (store)
        {
            if (!store.Named.TryGetValue(name, out var section)) return NtStatus.ObjectNameNotFound;
            section.AddRef();
            var handle = c.Handles.Create(section, access == 0 ? SectionAllAccess : access, name: name,
                inheritable: (attributes.Attributes & (uint)ObjectAttributesFlags.Inherit) != 0);
            if (handle == 0)
            {
                section.Release();
                return NtStatus.AccessDenied;
            }
            c.Write(c.Arg(0), handle);
            c.Runtime.Trace.Info($"NtOpenSection: name='{name}', size=0x{section.Size:X} -> handle=0x{handle:X}",
                c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtMapViewOfSection", ApiCategory.Memory, "ntdll!ZwMapViewOfSection")]
    private static ulong MapView(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 0, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not SectionObject section) return NtStatus.ObjectTypeMismatch;
        status = MemoryApis.TargetMemory(c, c.Arg(1), 8, out var memory);
        if (status != NtStatus.Success) return status;
        if (c.Arg(2) == 0 || !c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        if (c.Arg(6) == 0 || !c.Memory.IsWritable(c.Arg(6), 8)) return NtStatus.AccessViolation;
        ulong offset = 0;
        if (c.Arg(5) != 0)
        {
            if (!c.Memory.IsReadable(c.Arg(5), 8)) return NtStatus.AccessViolation;
            offset = c.Read<ulong>(c.Arg(5));
        }
        if ((offset & 0xFFF) != 0) return NtStatus.InvalidParameter;
        var requestedBase = c.Read<ulong>(c.Arg(2));
        var requestedSize = c.Read<ulong>(c.Arg(6));
        if (offset >= section.Size) return NtStatus.InvalidParameter;
        var viewSize = requestedSize == 0 ? section.Size - offset : requestedSize;
        viewSize &= ~0xFFFUL;
        if (viewSize == 0) viewSize = 0x1000;
        if (offset + viewSize > section.Size) viewSize = (section.Size - offset) & ~0xFFFUL;
        if (viewSize == 0) return NtStatus.InvalidParameter;
        var protection = Translate((uint)c.Arg32(9));
        var viewBase = section.Backing + offset;
        if (requestedBase != 0 && requestedBase != viewBase)
        {
            c.Runtime.Trace.Warn($"NtMapViewOfSection: requested base 0x{requestedBase:X} conflicts with shared backing 0x{viewBase:X} " +
                $"(section '{section.Path}')", c.Process.Id, c.Thread.Id);
            return StatusConflictingAddresses;
        }
        memory.AddRegion(new MemoryRegion
        {
            BaseAddress = viewBase,
            RegionSize = viewSize,
            AllocationBase = viewBase,
            AllocationSize = viewSize,
            Protection = protection,
            State = MemoryState.Commit,
            Type = MemoryType.Mapped,
            Label = $"Section {section.Path ?? "<unnamed>"}"
        });
        section.AddRef();
        lock (section.Gate)
            section.Views.Add(new SectionObject.SectionView(c.Process, viewBase, viewSize));
        c.Write(c.Arg(2), viewBase);
        c.Write(c.Arg(6), viewSize);
        c.Runtime.Trace.Info($"NtMapViewOfSection: section='{section.Path ?? "<unnamed>"}', " +
            $"pid={c.Process.Id}, base=0x{viewBase:X}, size=0x{viewSize:X}, protection={protection}",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtUnmapViewOfSection", ApiCategory.Memory, "ntdll!ZwUnmapViewOfSection")]
    private static ulong UnmapView(ApiCallContext c)
    {
        var status = MemoryApis.TargetMemory(c, c.Arg(0), 8, out var memory);
        if (status != NtStatus.Success) return status;
        var address = c.Arg(1) & ~0xFFFUL;
        var region = memory.FindRegion(address);
        if (region is null || region.Type != MemoryType.Mapped || region.BaseAddress != address)
            return NtStatus.InvalidParameter;
        if (!memory.RemoveRegion(address, out _)) return NtStatus.InvalidParameter;
        lock (GetStore(c.Runtime))
        {
            // find the owning section through the named registry; sections keep named entries alive
            foreach (var section in GetStore(c.Runtime).Named.Values)
            {
                lock (section.Gate)
                {
                    var index = section.Views.FindIndex(v => v.Process == c.Process && v.Base == address);
                    if (index >= 0)
                    {
                        section.Views.RemoveAt(index);
                        section.Release();
                        break;
                    }
                }
            }
        }
        c.Runtime.Trace.Info($"NtUnmapViewOfSection: pid={c.Process.Id}, base=0x{address:X}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQuerySection", ApiCategory.Memory, "ntdll!ZwQuerySection")]
    private static ulong QuerySection(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), 0, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not SectionObject section) return NtStatus.ObjectTypeMismatch;
        var infoClass = c.Arg32(1);
        if (c.Arg(4) != 0 && c.Memory.IsWritable(c.Arg(4), 4)) c.Write(c.Arg(4), 0u);
        if (infoClass == 0)
        {
            const uint size = 0x18;
            if (c.Arg(4) != 0) c.Write(c.Arg(4), size);
            if (c.Arg(3) < size) return NtStatus.InfoLengthMismatch;
            if (c.Arg(2) == 0) return NtStatus.AccessViolation;
            c.Write(c.Arg(2), section.Backing);
            c.Write(c.Arg(2) + 8, section.Attributes);
            c.Write(c.Arg(2) + 16, section.Size);
            return NtStatus.Success;
        }
        c.Runtime.Trace.Warn($"NtQuerySection: unsupported information class {infoClass}", c.Process.Id, c.Thread.Id);
        return NtStatus.NotSupported;
    }
}
