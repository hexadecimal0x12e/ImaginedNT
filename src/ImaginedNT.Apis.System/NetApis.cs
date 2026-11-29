using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Workstation join information (netapi32!NetGetJoinInformation, forwarded to wkscli.dll) and the
/// netutils buffer helpers.
///
/// The guest wkscli queries the Workstation service over RPC.  There is no such service in this
/// image, so the call raises <c>RPC_S_INVALID_BINDING</c> (0x6AA) inside the calling thread; that
/// happens while the credential provider host enumerates providers during logon, which aborts the
/// enumeration before any credential tile is reported to the credential data model.  Answering the
/// join state locally (a standalone workgroup machine) removes the exception; the returned name
/// buffer is a host LocalAlloc block released by <c>NetApiBufferFree</c> below.
/// </summary>
public static class NetApis
{
    private const uint NerrSuccess = 0;
    private const uint ErrorInvalidParameter = 87;
    private const uint ErrorNotEnoughMemory = 8;

    /// <summary>NETSETUP_JOIN_STATUS: 2 = NetSetupWorkgroupName.</summary>
    private const uint NetSetupWorkgroupName = 2;

    [VirtualApi("wkscli.dll", "NetGetJoinInformation", ApiCategory.Network)]
    [VirtualApi("netapi32.dll", "NetGetJoinInformation", ApiCategory.Network)]
    private static ulong NetGetJoinInformation(ApiCallContext c)
    {
        // NET_API_STATUS NetGetJoinInformation(LPCWSTR lpServer, LPWSTR *lpNameBuffer,
        //                                      NETSETUP_JOIN_STATUS *BufferType)
        var nameOut = c.Arg(1);
        var typeOut = c.Arg(2);
        if (nameOut == 0 || typeOut == 0) return ErrorInvalidParameter;

        var name = LsaLookupApis.DomainName(c);
        var bytes = Encoding.Unicode.GetBytes(name + "\0");
        var block = AllocateBlock(c, bytes.Length);
        if (block == 0) return ErrorNotEnoughMemory;
        c.WriteBytes(block, bytes);
        c.Write(nameOut, block);
        c.Write(typeOut, NetSetupWorkgroupName);
        c.Runtime.Trace.Info($"net join information: '{name}' (workgroup) -> 0x{block:X}", c.Process.Id, c.Thread.Id);
        return NerrSuccess;
    }

    [VirtualApi("dsrole.dll", "DsRoleGetPrimaryDomainInformation", ApiCategory.Network)]
    [VirtualApi("netapi32.dll", "DsRoleGetPrimaryDomainInformation", ApiCategory.Network)]
    private static ulong DsRoleGetPrimaryDomainInformation(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(2), 8)) return ErrorInvalidParameter;
        c.Write(c.Arg(2), 0UL);
        if (c.Arg(0) != 0 && !string.IsNullOrEmpty(c.ReadUnicodeString(c.Arg(0)))) return 50;
        if (c.Arg32(1) != 1) return 124; // ERROR_INVALID_LEVEL

        var name = Encoding.Unicode.GetBytes(LsaLookupApis.DomainName(c) + '\0');
        var block = AllocateBlock(c, 48 + name.Length);
        if (block == 0) return ErrorNotEnoughMemory;
        // DSROLE_PRIMARY_DOMAIN_INFO_BASIC: standalone workstation, no DNS domain or domain GUID.
        c.Write(block + 8, block + 48);
        c.WriteBytes(block + 48, name);
        c.Write(c.Arg(2), block);
        c.Runtime.Trace.Info("domain role query: standalone workstation", c.Process.Id, c.Thread.Id);
        return NerrSuccess;
    }

    /// <summary>Releases a buffer returned by one of the netapi32/wkscli enumerations above.</summary>
    [VirtualApi("netutils.dll", "NetApiBufferFree", ApiCategory.Network)]
    [VirtualApi("netapi32.dll", "NetApiBufferFree", ApiCategory.Network)]
    [VirtualApi("dsrole.dll", "DsRoleFreeMemory", ApiCategory.Network)]
    [VirtualApi("netapi32.dll", "DsRoleFreeMemory", ApiCategory.Network)]
    private static ulong NetApiBufferFree(ApiCallContext c)
    {
        var address = c.Arg(0);
        if (address == 0) return NerrSuccess;
        if (!c.Runtime.Memory.OwnsHostAllocation(address)) return ErrorInvalidParameter;
        c.Runtime.Memory.ForgetHostAllocation(0, address);
        HostLocalFree((nint)(long)address);
        return NerrSuccess;
    }

    internal static ulong AllocateBlock(ApiCallContext c, int size)
    {
        var rounded = (size + 15) & ~15;
        if (!c.Runtime.Memory.PrepareHostAllocation((ulong)rounded)) return 0;
        ulong address;
        lock (c.Runtime.Memory.Gate)
        {
            var memory = HostLocalAlloc(0x40 /* LPTR */, (nuint)rounded);
            if (memory == 0) return 0;
            address = (ulong)memory;
            c.Runtime.Memory.TrackHostAllocation(c.Process.Id, 0, 0, address,
                RuntimeMemory.ChargeSize((ulong)rounded), HostMemoryKind.Local);
        }
        return address;
    }

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    [DllImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    private static extern nint HostLocalFree(nint memory);
}
