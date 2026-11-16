using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class LsaLookupApis
{
    private sealed class State
    {
        public ulong NextHandle = 0x70000;
        public Dictionary<ulong, int> Handles { get; } = new();
        public HashSet<(int ProcessId, ulong Address)> Allocations { get; } = new();
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, State> States = new();

    [VirtualApi("sechost.dll", "LsaLookupOpenLocalPolicy", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupOpenLocalPolicy", ApiCategory.Security)]
    private static ulong OpenLocalPolicy(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(0), 48) || !c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
        {
            var handle = ++state.NextHandle;
            state.Handles.Add(handle, c.Process.Id);
            c.Write(c.Arg(2), handle);
            return NtStatus.Success;
        }
    }

    [VirtualApi("sechost.dll", "LsaLookupGetDomainInfo", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupGetDomainInfo", ApiCategory.Security)]
    private static ulong GetDomainInfo(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(2), 8)) return NtStatus.AccessViolation;
        if (c.Arg32(1) != 5) return NtStatus.InvalidInfoClass;
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
            if (!state.Handles.TryGetValue(c.Arg(0), out var pid) || pid != c.Process.Id) return NtStatus.InvalidHandle;

        var name = c.Process.TryGetEnvironmentVariable("USERDOMAIN", out var domain) && domain.Length != 0 ? domain : "WORKGROUP";
        var nameBytes = System.Text.Encoding.Unicode.GetBytes(name);
        var sid = new byte[24];
        sid[0] = 1;
        sid[1] = 4;
        sid[7] = 5;
        BitConverter.GetBytes(21u).CopyTo(sid, 8);
        BitConverter.GetBytes(0x10203040u).CopyTo(sid, 12);
        BitConverter.GetBytes(0x50607080u).CopyTo(sid, 16);
        BitConverter.GetBytes(0x90A0B0C0u).CopyTo(sid, 20);
        var size = (ulong)(24 + nameBytes.Length + sid.Length);
        if (!c.Runtime.Memory.PrepareHostAllocation(size)) return NtStatus.NoMemory;
        ulong address;
        lock (c.Runtime.Memory.Gate)
        {
            var memory = HostLocalAlloc(0x40, (nuint)size);
            if (memory == 0) return NtStatus.NoMemory;
            address = (ulong)memory;
            c.Runtime.Memory.TrackHostAllocation(c.Process.Id, 0, 0, address, RuntimeMemory.ChargeSize(size), HostMemoryKind.Local);
        }

        var nameAddress = address + 24;
        var sidAddress = nameAddress + (ulong)nameBytes.Length;
        c.Write(address, checked((ushort)nameBytes.Length));
        c.Write(address + 2, checked((ushort)(nameBytes.Length + 2)));
        c.Write(address + 8, nameAddress);
        c.Write(address + 16, sidAddress);
        c.WriteBytes(nameAddress, nameBytes);
        c.WriteBytes(sidAddress, sid);
        c.Write(c.Arg(2), address);
        lock (state) state.Allocations.Add((c.Process.Id, address));
        return NtStatus.Success;
    }

    [VirtualApi("sechost.dll", "LsaLookupClose", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupClose", ApiCategory.Security)]
    private static ulong Close(ApiCallContext c)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
            return state.Handles.TryGetValue(c.Arg(0), out var pid) && pid == c.Process.Id && state.Handles.Remove(c.Arg(0))
                ? NtStatus.Success : NtStatus.InvalidHandle;
    }

    [VirtualApi("sechost.dll", "LsaLookupFreeMemory", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsalookup-l1-1-0.dll", "LsaLookupFreeMemory", ApiCategory.Security)]
    private static ulong FreeMemory(ApiCallContext c)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
            if (!state.Allocations.Remove((c.Process.Id, c.Arg(0)))) return NtStatus.InvalidParameter;
        lock (c.Runtime.Memory.Gate)
        {
            var result = HostLocalFree((nint)(long)c.Arg(0));
            if (result != 0) return NtStatus.InvalidParameter;
            c.Runtime.Memory.ForgetHostAllocation(0, c.Arg(0));
        }
        return NtStatus.Success;
    }

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    [DllImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    private static extern nint HostLocalFree(nint memory);
}
