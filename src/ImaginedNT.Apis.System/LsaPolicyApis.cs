using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Local Security Authority policy service (sechost!Lsa*).  The real guest LSASS cannot serve
/// these calls usefully in the simulator: its policy database depends on services that are not
/// running, and it answers LsmApi's startup queries with STATUS_NOT_SUPPORTED, which makes the
/// session manager abort the session before Winlogon can start LogonUI.  The runtime therefore
/// answers the policy queries from its own account database, using the documented
/// POLICY_*_INFO layouts.
/// </summary>
public static class LsaPolicyApis
{
    private sealed class State
    {
        public ulong NextHandle = 0x90000;
        public Dictionary<ulong, int> Handles { get; } = new();
        public HashSet<(int ProcessId, ulong Address)> Allocations { get; } = new();
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, State> States = new();

    [PartiallyImaginedApi("sechost.dll", "LsaOpenPolicy", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsapolicy-l1-1-0.dll", "LsaOpenPolicy", ApiCategory.Security)]
    private static ulong OpenPolicy(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"LsaOpenPolicy called: systemName=0x{c.Arg(0):X}, attrs=0x{c.Arg(1):X}, access=0x{c.Arg32(2):X8}, out=0x{c.Arg(3):X}", c.Process.Id, c.Thread.Id);
        // LsaOpenPolicy(SystemName, ObjectAttributes, DesiredAccess, PolicyHandle)
        if (c.Arg(1) != 0 && !c.Memory.IsReadable(c.Arg(1), 48)) return NtStatus.AccessViolation;
        if (!c.Memory.IsWritable(c.Arg(3), 8)) return NtStatus.AccessViolation;
        return CreatePolicyHandle(c, c.Arg(3), c.Arg32(2));
    }

    private static ulong CreatePolicyHandle(ApiCallContext c, ulong outPointer, uint access)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
        {
            var handle = ++state.NextHandle;
            state.Handles.Add(handle, c.Process.Id);
            c.Write(outPointer, handle);
            c.Runtime.Trace.Info($"LsaOpenPolicy: access=0x{access:X8}, handle=0x{handle:X}", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }

    /// <summary>
    /// Netlogon runs inside LSASS on Windows and therefore calls the server-side Lsar*/LsaI*
    /// internals of LSASRV.dll directly.  In the simulator LSASRV is mapped as a plain guest
    /// image, so those entry points would reach the LSA database (which is not initialized in a
    /// non-lsass host) and fault on its empty object lists.  Bind them to the same account-backed
    /// policy implementation that sechost clients use.
    /// </summary>
    [VirtualApi("LSASRV.dll", "LsaIOpenPolicyTrusted", ApiCategory.Security)]
    private static ulong OpenPolicyTrusted(ApiCallContext c)
    {
        // LsaIOpenPolicyTrusted(PLSA_HANDLE PolicyHandle)
        c.Runtime.Trace.Info($"LsaIOpenPolicyTrusted called: out=0x{c.Arg(0):X}", c.Process.Id, c.Thread.Id);
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        return CreatePolicyHandle(c, c.Arg(0), 0);
    }

    [VirtualApi("LSASRV.dll", "LsarOpenPolicy", ApiCategory.Security)]
    private static ulong LsarOpenPolicy(ApiCallContext c)
    {
        // LsarOpenPolicy(SystemName, ObjectAttributes, DesiredAccess, PolicyHandle)
        c.Runtime.Trace.Info($"LsarOpenPolicy called: access=0x{c.Arg32(2):X8}, out=0x{c.Arg(3):X}", c.Process.Id, c.Thread.Id);
        if (c.Arg(1) != 0 && !c.Memory.IsReadable(c.Arg(1), 48)) return NtStatus.AccessViolation;
        if (!c.Memory.IsWritable(c.Arg(3), 8)) return NtStatus.AccessViolation;
        return CreatePolicyHandle(c, c.Arg(3), c.Arg32(2));
    }

    [VirtualApi("LSASRV.dll", "LsarClose", ApiCategory.Security)]
    private static ulong LsarClose(ApiCallContext c)
    {
        // LsarClose(PLSA_HANDLE ObjectHandle): the handle is passed by reference and cleared.
        if (!c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        var handle = c.Read<ulong>(c.Arg(0));
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
        {
            if (!state.Handles.TryGetValue(handle, out var pid) || pid != c.Process.Id) return NtStatus.InvalidHandle;
            state.Handles.Remove(handle);
            c.Write(c.Arg(0), 0UL);
        }
        return NtStatus.Success;
    }

    [VirtualApi("LSASRV.dll", "LsaIQueryInformationPolicyTrusted", ApiCategory.Security)]
    private static ulong QueryInformationPolicyTrusted(ApiCallContext c)
    {
        // LsaIQueryInformationPolicyTrusted(POLICY_INFORMATION_CLASS Class, PVOID *Buffer)
        if (!c.Memory.IsWritable(c.Arg(1), 8)) return NtStatus.AccessViolation;
        return QueryPolicy(c, (int)c.Arg32(0), c.Arg(1));
    }

    [PartiallyImaginedApi("sechost.dll", "LsaQueryInformationPolicy", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsapolicy-l1-1-0.dll", "LsaQueryInformationPolicy", ApiCategory.Security)]
    [VirtualApi("LSASRV.dll", "LsarQueryInformationPolicy", ApiCategory.Security)]
    private static ulong QueryInformationPolicy(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"LsaQueryInformationPolicy called: handle=0x{c.Arg(0):X}, class={c.Arg32(1)}, out=0x{c.Arg(2):X}", c.Process.Id, c.Thread.Id);
        if (!c.Memory.IsWritable(c.Arg(2), 8) || !Validate(c, c.Arg(0))) return NtStatus.InvalidHandle;
        return QueryPolicy(c, (int)c.Arg32(1), c.Arg(2));
    }

    private static ulong QueryPolicy(ApiCallContext c, int infoClass, ulong outPointer)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        var domain = LsaLookupApis.DomainName(c);
        var domainSid = LsaLookupApis.MachineDomainSid(c.Runtime);
        c.Runtime.Trace.Info($"LsaQueryInformationPolicy: class={infoClass}", c.Process.Id, c.Thread.Id);
        ulong buffer;
        try
        {
            buffer = infoClass switch
            {
                1 => Allocate(c, state, new byte[40]),                                      // PolicyAuditLogInformation
                2 => Allocate(c, state, new byte[16]),                                      // PolicyAuditEventsInformation
                3 => AllocateDomainInfo(c, state, domain, domainSid),                       // PolicyPrimaryDomainInformation
                4 => AllocateString16(c, state, domain),                                    // PolicyPdAccountInformation
                5 => AllocateDomainInfo(c, state, domain, domainSid),                       // PolicyAccountDomainInformation
                6 => Allocate(c, state, BitConverter.GetBytes(3)),                          // PolicyLsaServerRoleInformation (primary)
                7 => AllocateReplicaInfo(c, state, domain),                                 // PolicyReplicaSourceInformation
                8 => Allocate(c, state, new byte[48]),                                      // PolicyDefaultQuotaInformation
                9 => AllocateModificationInfo(c, state),                                    // PolicyModificationInformation
                10 => Allocate(c, state, new byte[48]),                                     // PolicyAuditFullSetInformation
                11 => Allocate(c, state, new byte[48]),                                     // PolicyAuditFullQueryInformation
                12 => AllocateDnsDomainInfo(c, state, domain, domainSid),                   // PolicyDnsDomainInformation
                13 => AllocateDnsDomainInfo(c, state, domain, domainSid),                   // PolicyDnsDomainInformationInt
                14 => AllocateDomainInfo(c, state, domain, domainSid),                      // PolicyLocalAccountDomainInformation
                15 => AllocateDomainInfo(c, state, domain, domainSid),                      // PolicyMachineAccountInformation
                16 => AllocateDomainInfo(c, state, domain, domainSid),                      // PolicyMachineAccountInformation2
                _ => 0
            };        }
        catch (OutOfMemoryException) { return NtStatus.NoMemory; }
        if (buffer == 0)
        {
            c.Runtime.Trace.Warn($"LsaQueryInformationPolicy: unsupported class {infoClass}", c.Process.Id, c.Thread.Id);
            return NtStatus.InvalidInfoClass;
        }
        c.Write(outPointer, buffer);
        return NtStatus.Success;
    }

    [PartiallyImaginedApi("sechost.dll", "LsaSetInformationPolicy", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsapolicy-l1-1-0.dll", "LsaSetInformationPolicy", ApiCategory.Security)]
    private static ulong SetInformationPolicy(ApiCallContext c)
    {
        if (!Validate(c, c.Arg(0))) return NtStatus.InvalidHandle;
        c.Runtime.Trace.Info($"LsaSetInformationPolicy: class={c.Arg32(1)}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [PartiallyImaginedApi("sechost.dll", "LsaClose", ApiCategory.Security)]
    [VirtualApi("api-ms-win-security-lsapolicy-l1-1-0.dll", "LsaClose", ApiCategory.Security)]
    private static ulong Close(ApiCallContext c)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
            return state.Handles.TryGetValue(c.Arg(0), out var pid) && pid == c.Process.Id && state.Handles.Remove(c.Arg(0))
                ? NtStatus.Success : NtStatus.InvalidHandle;
    }

    /// <summary>Called by the shared sechost LsaFreeMemory entry point for policy allocations.</summary>
    internal static bool FreeMemory(ApiCallContext c, ulong address)
    {
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state)
            if (!state.Allocations.Remove((c.Process.Id, address))) return false;
        lock (c.Runtime.Memory.Gate)
        {
            if (HostLocalFree((nint)(long)address) != 0) return false;
            c.Runtime.Memory.ForgetHostAllocation(0, address);
        }
        return true;
    }

    private static bool Validate(ApiCallContext c, ulong handle)
    {
        if (handle == 0) return false;
        var state = States.GetValue(c.Runtime, _ => new State());
        lock (state) return state.Handles.TryGetValue(handle, out var pid) && pid == c.Process.Id;
    }

    private static ulong Allocate(ApiCallContext c, State state, byte[] data)
    {
        if (!c.Runtime.Memory.PrepareHostAllocation((ulong)data.Length)) throw new OutOfMemoryException();
        ulong address;
        lock (c.Runtime.Memory.Gate)
        {
            var memory = HostLocalAlloc(0x40, (nuint)data.Length);
            if (memory == 0) throw new OutOfMemoryException();
            address = (ulong)memory;
            c.Runtime.Memory.TrackHostAllocation(c.Process.Id, 0, 0, address, RuntimeMemory.ChargeSize((ulong)data.Length), HostMemoryKind.Local);
        }
        c.WriteBytes(address, data);
        lock (state) state.Allocations.Add((c.Process.Id, address));
        return address;
    }

    /// <summary>POLICY_ACCOUNT_DOMAIN_INFO / POLICY_PRIMARY_DOMAIN_INFO (LSA_UNICODE_STRING + SID).</summary>
    private static ulong AllocateDomainInfo(ApiCallContext c, State state, string domain, string domainSid)
    {
        var name = Encoding.Unicode.GetBytes(domain);
        var sid = LsaLookupApis.ParseSid(domainSid);
        var data = new byte[24 + name.Length + sid.Length];
        var address = Allocate(c, state, data);
        // The pointers inside the structure must be absolute guest addresses; writing the relative
        // offsets made callers (logoncli/LSM) dereference low addresses and fault in RtlLengthSid.
        c.Write(address, (ushort)name.Length);
        c.Write(address + 2, (ushort)(name.Length + 2));
        c.Write(address + 8, address + 24);
        c.Write(address + 16, address + 24 + (ulong)name.Length);
        if (name.Length > 0) c.WriteBytes(address + 24, name);
        if (sid.Length > 0) c.WriteBytes(address + 24 + (ulong)name.Length, sid);
        return address;
    }

    private static ulong AllocateString16(ApiCallContext c, State state, string value)
    {
        var bytes = Encoding.Unicode.GetBytes(value);
        var data = new byte[16 + bytes.Length];
        var address = Allocate(c, state, data);
        c.Write(address, (ushort)bytes.Length);
        c.Write(address + 2, (ushort)(bytes.Length + 2));
        c.Write(address + 8, address + 16);
        if (bytes.Length > 0) c.WriteBytes(address + 16, bytes);
        return address;
    }

    private static ulong AllocateReplicaInfo(ApiCallContext c, State state, string domain)
    {
        var source = Encoding.Unicode.GetBytes(domain);
        var data = new byte[32 + source.Length];
        var address = Allocate(c, state, data);
        c.Write(address, (ushort)source.Length);
        c.Write(address + 2, (ushort)(source.Length + 2));
        c.Write(address + 8, address + 32);
        if (source.Length > 0) c.WriteBytes(address + 32, source);
        return address;
    }

    private static ulong AllocateModificationInfo(ApiCallContext c, State state)
    {
        var data = new byte[16];
        var now = DateTime.UtcNow.ToFileTimeUtc();
        BitConverter.TryWriteBytes(data.AsSpan(0), now);
        BitConverter.TryWriteBytes(data.AsSpan(8), now);
        return Allocate(c, state, data);
    }

    private static ulong AllocateDnsDomainInfo(ApiCallContext c, State state, string domain, string domainSid)
    {
        var name = Encoding.Unicode.GetBytes(domain);
        var sid = LsaLookupApis.ParseSid(domainSid);
        var data = new byte[72 + name.Length + sid.Length];
        var address = Allocate(c, state, data);
        c.Write(address, (ushort)name.Length);
        c.Write(address + 2, (ushort)(name.Length + 2));
        c.Write(address + 8, address + 72);
        c.Write(address + 64, address + 72 + (ulong)name.Length);
        if (name.Length > 0) c.WriteBytes(address + 72, name);
        if (sid.Length > 0) c.WriteBytes(address + 72 + (ulong)name.Length, sid);
        return address;
    }

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    [DllImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    private static extern nint HostLocalFree(nint memory);
}
