using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Memory;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// SAMLIB client stubs for the local account database.
///
/// The in-box SAMLIB would open an RPC binding to the "samss lpc" endpoint and marshal the SAMR
/// requests.  This image has no SAM service, so every <c>Sam*</c> call fails with
/// <c>STATUS_RPC_S_SERVER_UNAVAILABLE</c> (0x6BA); the logon UI then cannot resolve the local users
/// and shows an empty user-selection page (the built-in password provider and the credential data
/// model both use these APIs).  The runtime already owns the account database
/// (<see cref="Security.SecurityAccounts"/>), so the calls are answered directly here: handles are
/// opaque tags, users are resolved by RID and the queried information structures are built in a
/// single host allocation owned by this module (freed by <c>SamFreeMemory</c>).
/// </summary>
public static class SamLibApis
{
    private const uint StatusNoSuchUser = 0xC0000064;
    private const uint StatusInvalidInfoClass = 0xC0000003;

    private enum Kind
    {
        Server,
        Domain,
        User
    }

    private sealed class State
    {
        public long NextHandle = 0x5A4D0000;
        public Dictionary<ulong, (Kind Kind, int ProcessId, string User)> Handles { get; } = new();
        public HashSet<(int ProcessId, ulong Address)> Allocations { get; } = new();
    }

    private static readonly ConditionalWeakTable<ImaginedRuntime, State> States = new();

    /// <summary>Names of the built-in local accounts a stock install still resolves by RID.</summary>
    private static readonly Dictionary<uint, string> BuiltInRids = new()
    {
        [500] = "Administrator",
        [501] = "Guest",
        [503] = "DefaultAccount",
        [504] = "WDAGUtilityAccount",
    };

    private static State StateFor(ApiCallContext c) => States.GetValue(c.Runtime, _ => new State());

    private static ulong NewHandle(ApiCallContext c, Kind kind, string user = "")
    {
        var state = StateFor(c);
        lock (state)
        {
            var handle = unchecked((ulong)state.NextHandle++);
            state.Handles[handle] = (kind, c.Process.Id, user);
            return handle;
        }
    }

    private static bool TryGetHandle(ApiCallContext c, ulong handle, Kind kind, out string user)
    {
        user = "";
        var state = StateFor(c);
        lock (state)
        {
            if (!state.Handles.TryGetValue(handle, out var entry)) return false;
            if (entry.ProcessId != c.Process.Id || entry.Kind != kind) return false;
            user = entry.User;
            return true;
        }
    }

    private static Security.SecurityPrincipal? FindByRid(ImaginedRuntime runtime, uint rid)
    {
        foreach (var user in runtime.Security.Users)
        {
            var sid = user.Sid;
            var index = sid.LastIndexOf('-');
            if (index <= 0) continue;
            if (uint.TryParse(sid[(index + 1)..], out var value) && value == rid) return user;
        }
        return null;
    }

    // ---------------------------------------------------------------------------
    // Handles
    // ---------------------------------------------------------------------------

    [VirtualApi("samlib.dll", "SamConnect", ApiCategory.Security)]
    private static ulong SamConnect(ApiCallContext c)
    {
        // NTSTATUS SamConnect(PUNICODE_STRING ServerName, SAMPR_HANDLE *ServerHandle,
        //                     ACCESS_MASK DesiredAccess, BOOLEAN ObjectAttributes)
        var output = c.Arg(1);
        if (output == 0) return NtStatus.InvalidParameter;
        var handle = NewHandle(c, Kind.Server);
        c.Write(output, handle);
        Trace(c, $"SamConnect(server=0x{c.Arg(0):X}, access=0x{c.Arg32(2):X}) -> handle=0x{handle:X}");
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamOpenDomain", ApiCategory.Security)]
    private static ulong SamOpenDomain(ApiCallContext c)
    {
        // NTSTATUS SamOpenDomain(SAMPR_HANDLE ServerHandle, ACCESS_MASK DesiredAccess,
        //                        PSID DomainId, SAMPR_HANDLE *DomainHandle)
        if (!TryGetHandle(c, c.Arg(0), Kind.Server, out _)) return NtStatus.InvalidHandle;
        var output = c.Arg(3);
        if (output == 0) return NtStatus.InvalidParameter;
        var domain = LsaLookupApis.TryFormatSid(c, c.Arg(2));
        if (domain is null) return NtStatus.InvalidParameter;
        var handle = NewHandle(c, Kind.Domain, domain);
        c.Write(output, handle);
        Trace(c, $"SamOpenDomain(server=0x{c.Arg(0):X}, access=0x{c.Arg32(1):X}) -> handle=0x{handle:X}");
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamOpenUser", ApiCategory.Security)]
    private static ulong SamOpenUser(ApiCallContext c)
    {
        // NTSTATUS SamOpenUser(SAMPR_HANDLE DomainHandle, ACCESS_MASK DesiredAccess,
        //                      ULONG UserId, SAMPR_HANDLE *UserHandle)
        if (!TryGetHandle(c, c.Arg(0), Kind.Domain, out _)) return NtStatus.InvalidHandle;
        var output = c.Arg(3);
        if (output == 0) return NtStatus.InvalidParameter;
        var rid = c.Arg32(2);
        var user = FindByRid(c.Runtime, rid);
        if (user is null)
        {
            Trace(c, $"SamOpenUser(rid={rid}) -> STATUS_NO_SUCH_USER");
            try { c.Write(output, 0UL); } catch { }
            return StatusNoSuchUser;
        }
        var handle = NewHandle(c, Kind.User, user.Name);
        c.Write(output, handle);
        Trace(c, $"SamOpenUser(rid={rid}) -> '{user.Name}', handle=0x{handle:X}");
        return NtStatus.Success;
    }

    /// <summary>
    /// Enumerates the local users in one call.  The logon UI's identity store uses this to build the
    /// user tiles; the native SAMLIB would enumerate over SAMR and fail without a SAM service.  The
    /// buffer is an array of <c>SAM_RID_ENUMERATION</c> ({ ULONG RelativeId; UNICODE_STRING Name; })
    /// followed by the UTF-16 names, all inside one allocation released through <c>SamFreeMemory</c>.
    /// </summary>
    [VirtualApi("samlib.dll", "SamEnumerateUsersInDomain2", ApiCategory.Security)]
    private static ulong SamEnumerateUsersInDomain2(ApiCallContext c) => EnumerateUsers(c, c.Arg(4), c.Arg(6));

    [VirtualApi("samlib.dll", "SamEnumerateUsersInDomain", ApiCategory.Security)]
    private static ulong SamEnumerateUsersInDomain(ApiCallContext c) => EnumerateUsers(c, c.Arg(3), c.Arg(5));

    private static ulong EnumerateUsers(ApiCallContext c, ulong bufferPointer, ulong countPointer)
    {
        if (!TryGetHandle(c, c.Arg(0), Kind.Domain, out var domain)) return NtStatus.InvalidHandle;
        var contextPointer = c.Arg(1);
        if (!c.Memory.IsWritable(contextPointer, 4) || !c.Memory.IsWritable(bufferPointer, 8) ||
            !c.Memory.IsWritable(countPointer, 4)) return NtStatus.InvalidParameter;

        var context = c.Memory.Read<uint>(contextPointer);
        if (context != 0)
        {
            // Everything was returned by the first call; the caller stops on a zero count.
            c.Write(bufferPointer, 0UL);
            c.Write(countPointer, 0u);
            return NtStatus.Success;
        }

        var users = new List<Security.SecurityPrincipal>();
        var prefix = domain + "-";
        foreach (var user in c.Runtime.Security.Users)
            if (user.Sid.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) users.Add(user);
        if (users.Count == 0)
        {
            c.Write(bufferPointer, 0UL);
            c.Write(countPointer, 0u);
            return NtStatus.Success;
        }

        var headerSize = users.Count * 24;
        var textSize = users.Sum(u => Encoding.Unicode.GetByteCount(u.Name) + 2);
        var block = AllocateBlock(c, headerSize + textSize + 8);
        if (block == 0) return NtStatus.NoMemory;
        var text = block + (ulong)headerSize;
        for (var index = 0; index < users.Count; index++)
        {
            var entry = block + (ulong)(index * 24);
            var rid = RidOf(users[index].Sid);
            var nameBytes = Encoding.Unicode.GetBytes(users[index].Name);
            c.Write(entry, rid);
            c.Write(entry + 8, (ushort)nameBytes.Length);
            c.Write(entry + 10, (ushort)(nameBytes.Length + 2));
            c.Write(entry + 16, text);
            c.WriteBytes(text, nameBytes);
            c.Write(text + (ulong)nameBytes.Length, (ushort)0);
            text += (ulong)(nameBytes.Length + 2);
        }
        c.Write(contextPointer, 1u);
        c.Write(bufferPointer, block);
        c.Write(countPointer, (uint)users.Count);
        Trace(c, $"{c.Name} -> {users.Count} user(s)");
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamLookupNamesInDomain2", ApiCategory.Security)]
    [VirtualApi("samlib.dll", "SamLookupNamesInDomain", ApiCategory.Security)]
    private static ulong SamLookupNamesInDomain(ApiCallContext c)
    {
        if (!TryGetHandle(c, c.Arg(0), Kind.Domain, out var domain)) return NtStatus.InvalidHandle;
        var count = c.Arg32(1);
        var names = c.Arg(2);
        var ridsOut = c.Arg(3);
        var useOut = c.Arg(4);
        if (count is 0 or > 256 || !c.Memory.IsReadable(names, count * 16) ||
            !c.Memory.IsWritable(ridsOut, 8) || !c.Memory.IsWritable(useOut, 8)) return NtStatus.InvalidParameter;
        c.Write(ridsOut, 0UL);
        c.Write(useOut, 0UL);

        var rids = new uint[count];
        var uses = new uint[count];
        var mapped = 0;
        var prefix = domain + "-";
        for (var index = 0u; index < count; index++)
        {
            var entry = names + index * 16UL;
            var length = c.Memory.Read<ushort>(entry);
            var textAddress = c.Memory.Read<ulong>(entry + 8);
            if ((length & 1) != 0 || (length != 0 && !c.Memory.IsReadable(textAddress, length)))
                return NtStatus.InvalidParameter;
            var name = length > 0
                ? Encoding.Unicode.GetString(c.ReadBytes(textAddress, length))
                : string.Empty;
            var leaf = name.Contains('\\') ? name[(name.IndexOf('\\') + 1)..] : name;
            var user = c.Runtime.Security.FindUser(leaf);
            if (user is not null && user.Sid.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                rids[index] = RidOf(user.Sid);
                uses[index] = 1;
            }
            else if (c.Runtime.Security.Groups.FirstOrDefault(g => g.Sid.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                g.Name.Equals(leaf, StringComparison.OrdinalIgnoreCase)) is { } group)
            {
                rids[index] = RidOf(group.Sid);
                uses[index] = domain == "S-1-5-32" ? 4u : 2u;
            }
            else
            {
                uses[index] = 8;
                continue;
            }
            mapped++;
        }
        if (mapped == 0) return 0xC0000073; // STATUS_NONE_MAPPED
        var ridBuffer = AllocateBlock(c, (int)count * 4);
        if (ridBuffer == 0) return NtStatus.NoMemory;
        var useBuffer = AllocateBlock(c, (int)count * 4);
        if (useBuffer == 0)
        {
            FreeBlock(c, ridBuffer);
            return NtStatus.NoMemory;
        }
        for (var index = 0u; index < count; index++)
        {
            c.Write(ridBuffer + index * 4UL, rids[index]);
            c.Write(useBuffer + index * 4UL, uses[index]);
        }
        c.Write(ridsOut, ridBuffer);
        c.Write(useOut, useBuffer);
        Trace(c, $"{c.Name}(count={count}) -> mapped={mapped}");
        return mapped == count ? NtStatus.Success : 0x00000107; // STATUS_SOME_NOT_MAPPED
    }

    /// <summary>
    /// Maps RIDs back to account names.  The logon UI's identity store calls this to resolve the
    /// user tiles it enumerated; the in-box SAMLIB implementation opens the domain with the
    /// intercepted <c>SamOpenDomain</c> and then dereferences the returned handle as a native
    /// SAMR handle, so it has to be answered here instead of being left to the guest code.
    /// </summary>
    [VirtualApi("samlib.dll", "SamLookupIdsInDomain", ApiCategory.Security)]
    private static ulong SamLookupIdsInDomain(ApiCallContext c)
    {
        // NTSTATUS SamLookupIdsInDomain(SAMPR_HANDLE DomainHandle, ULONG Count, PULONG RelativeIds,
        //                               PUNICODE_STRING *Names, PULONG *Use)
        if (!TryGetHandle(c, c.Arg(0), Kind.Domain, out _)) return NtStatus.InvalidHandle;
        var count = c.Arg32(1);
        var ids = c.Arg(2);
        var namesOut = c.Arg(3);
        var useOut = c.Arg(4);
        if (ids == 0 || namesOut == 0 || useOut == 0 || count == 0 || count > 256) return NtStatus.InvalidParameter;

        // One allocation holds the UNICODE_STRING array, the SID_NAME_USE array and the names, so a
        // single SamFreeMemory on either returned pointer releases all of it.
        var names = new string?[count];
        var uses = new uint[count];
        var requested = new StringBuilder();
        var textSize = 0;
        var mapped = 0;
        for (var index = 0u; index < count; index++)
        {
            var rid = c.Memory.Read<uint>(ids + index * 4UL);
            requested.Append(index == 0 ? rid.ToString() : "," + rid);
            var user = FindByRid(c.Runtime, rid);
            if (user is not null)
            {
                names[index] = user.Name;
                uses[index] = 1; // SidTypeUser
                mapped++;
                textSize += Encoding.Unicode.GetByteCount(user.Name) + 2;
                continue;
            }
            var group = c.Runtime.Security.Groups.FirstOrDefault(g => RidOf(g.Sid) == rid);
            if (group is not null)
            {
                names[index] = group.Name;
                uses[index] = 2; // SidTypeGroup
                mapped++;
                textSize += Encoding.Unicode.GetByteCount(group.Name) + 2;
                continue;
            }
            // The credential providers probe the well-known built-in accounts (Administrator=500,
            // Guest=501, ...) even when the database does not list them; answer them like a stock
            // Windows install so the provider enumeration does not bail out on STATUS_NONE_MAPPED.
            if (BuiltInRids.TryGetValue(rid, out var builtIn))
            {
                names[index] = builtIn;
                uses[index] = 1; // SidTypeUser
                mapped++;
                textSize += Encoding.Unicode.GetByteCount(builtIn) + 2;
            }
        }

        var headerSize = (int)count * 16;
        var block = AllocateBlock(c, headerSize + (int)count * 4 + textSize);
        if (block == 0) return NtStatus.NoMemory;
        var useBlock = block + (ulong)headerSize;
        var text = useBlock + (ulong)(count * 4);
        for (var index = 0u; index < count; index++)
        {
            var entry = block + index * 16UL;
            if (names[index] is { } name)
            {
                var bytes = Encoding.Unicode.GetBytes(name);
                c.Write(entry, (ushort)bytes.Length);
                c.Write(entry + 2, (ushort)(bytes.Length + 2));
                c.Write(entry + 8, text);
                c.WriteBytes(text, bytes);
                c.Write(text + (ulong)bytes.Length, (ushort)0);
                text += (ulong)(bytes.Length + 2);
            }
            else
            {
                c.Write(entry, (ushort)0);
                c.Write(entry + 2, (ushort)0);
                c.Write(entry + 8, 0UL);
                uses[index] = 8; // SidTypeUnknown
            }
            c.Write(useBlock + index * 4UL, uses[index]);
        }
        c.Write(namesOut, block);
        c.Write(useOut, useBlock);
        Trace(c, $"SamLookupIdsInDomain(count={count}, rids=[{requested}]) -> mapped={mapped}");
        if (mapped == 0) return 0xC0000073; // STATUS_NONE_MAPPED
        return mapped == (int)count ? NtStatus.Success : 0x00000107; // STATUS_SOME_NOT_MAPPED
    }

    /// <summary>Builds the SID of a local account from its RID.</summary>
    [VirtualApi("samlib.dll", "SamRidToSid", ApiCategory.Security)]
    private static ulong SamRidToSid(ApiCallContext c)
    {
        // NTSTATUS SamRidToSid(SAM_HANDLE ObjectHandle, ULONG Rid, PSID *Sid)
        if (!TryGetHandle(c, c.Arg(0), Kind.Domain, out _)) return NtStatus.InvalidHandle;
        var output = c.Arg(2);
        if (output == 0) return NtStatus.InvalidParameter;
        var sidBytes = BuildSid(LsaLookupApis.MachineDomainSid(c.Runtime), c.Arg32(1));
        var block = AllocateBlock(c, sidBytes.Length);
        if (block == 0) return NtStatus.NoMemory;
        c.WriteBytes(block, sidBytes);
        c.Write(output, block);
        Trace(c, $"SamRidToSid(rid={c.Arg32(1)}) -> 0x{block:X}");
        return NtStatus.Success;
    }

    private static uint RidOf(string sid)
    {
        var index = sid.LastIndexOf('-');
        return index > 0 && uint.TryParse(sid[(index + 1)..], out var rid) ? rid : 0;
    }

    private static byte[] BuildSid(string domainSid, uint rid)
    {
        var parts = domainSid.Split('-');
        var subCount = parts.Length - 3 + 1;
        var bytes = new byte[8 + subCount * 4];
        bytes[0] = 1;
        bytes[1] = (byte)subCount;
        if (parts.Length > 2 && ulong.TryParse(parts[2], out var authority))
        {
            for (var index = 0; index < 6; index++)
                bytes[2 + index] = (byte)(authority >> (8 * (5 - index)));
        }
        var offset = 8;
        for (var index = 3; index < parts.Length; index++)
        {
            if (!uint.TryParse(parts[index], out var value)) value = 0;
            BitConverter.TryWriteBytes(bytes.AsSpan(offset), value);
            offset += 4;
        }
        BitConverter.TryWriteBytes(bytes.AsSpan(offset), rid);
        return bytes;
    }

    /// <summary>Returns the account's local group RIDs (primary group plus membership).</summary>
    [VirtualApi("samlib.dll", "SamGetGroupsForUser", ApiCategory.Security)]
    private static ulong SamGetGroupsForUser(ApiCallContext c)
    {
        // NTSTATUS SamGetGroupsForUser(SAM_HANDLE UserHandle, PGROUP_MEMBERSHIP *Groups,
        //                              PULONG MembershipCount)
        if (!TryGetHandle(c, c.Arg(0), Kind.User, out var userName)) return NtStatus.InvalidHandle;
        var groupsOut = c.Arg(1);
        var countOut = c.Arg(2);
        if (groupsOut == 0 || countOut == 0) return NtStatus.InvalidParameter;
        // Primary group (Domain Users) plus the built-in Users alias.  The runtime's own logon path
        // builds the token from SecurityAccounts; this answer only has to be self-consistent for
        // clients that resolve groups through SAMLIB.
        var membership = new List<uint> { 513, 545 };
        var block = AllocateBlock(c, membership.Count * 8);
        if (block == 0) return NtStatus.NoMemory;
        for (var index = 0; index < membership.Count; index++)
        {
            c.Write(block + (ulong)(index * 8), membership[index]);
            c.Write(block + (ulong)(index * 8) + 4, 7u); // mandatory | enabled by default | enabled
        }
        c.Write(groupsOut, block);
        c.Write(countOut, (uint)membership.Count);
        Trace(c, $"SamGetGroupsForUser('{userName}') -> {membership.Count} group(s)");
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamGetAliasMembership", ApiCategory.Security)]
    private static ulong SamGetAliasMembership(ApiCallContext c)
    {
        // NTSTATUS SamGetAliasMembership(SAM_HANDLE DomainHandle, ULONG PassedCount, PSID *Sids,
        //                                PULONG MembershipCount, PULONG *Aliases)
        var countOut = c.Arg(3);
        var aliasesOut = c.Arg(4);
        if (countOut == 0 || aliasesOut == 0) return NtStatus.InvalidParameter;
        c.Write(countOut, 0u);
        c.Write(aliasesOut, 0UL);
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamCloseHandle", ApiCategory.Security)]
    private static ulong SamCloseHandle(ApiCallContext c)
    {
        var state = StateFor(c);
        var handle = c.Arg(0);
        bool removed;
        lock (state) removed = state.Handles.Remove(handle);
        if (removed) Trace(c, $"SamCloseHandle(0x{handle:X})");
        return NtStatus.Success;
    }

    // ---------------------------------------------------------------------------
    // Queries
    // ---------------------------------------------------------------------------

    [VirtualApi("samlib.dll", "SamQueryInformationUser", ApiCategory.Security)]
    private static ulong SamQueryInformationUser(ApiCallContext c)
    {
        // NTSTATUS SamQueryInformationUser(SAMPR_HANDLE UserHandle,
        //                                  USER_INFORMATION_CLASS UserInformationClass,
        //                                  PVOID *Buffer)
        if (!TryGetHandle(c, c.Arg(0), Kind.User, out var userName)) return NtStatus.InvalidHandle;
        var output = c.Arg(2);
        if (output == 0) return NtStatus.InvalidParameter;
        var infoClass = c.Arg32(1);
        var principal = c.Runtime.Security.FindUser(userName);
        if (principal is null) return StatusNoSuchUser;

        var buffer = infoClass switch
        {
            1 => BuildGeneralInformation(c, principal),                            // UserGeneralInformation
            6 => BuildNameInformation(c, principal, fullName: true),               // UserNameInformation
            7 => BuildNameInformation(c, principal, fullName: false),              // UserAccountNameInformation
            8 => BuildFullNameInformation(c, principal),                           // UserFullNameInformation
            9 => BuildPrimaryGroupInformation(c),                                  // UserPrimaryGroupInformation
            30 => BuildAuthInformation(c),                                         // UserAuthInformation
            _ => 0UL
        };
        if (buffer == 0)
        {
            Trace(c, $"SamQueryInformationUser('{userName}', class={infoClass}) -> unsupported");
            try { c.Write(output, 0UL); } catch { }
            return infoClass is 1 or 6 or 7 or 8 or 9 or 30 ? NtStatus.NoMemory : StatusInvalidInfoClass;
        }
        c.Write(output, buffer);
        Trace(c, $"SamQueryInformationUser('{userName}', class={infoClass}) -> 0x{buffer:X}");
        return NtStatus.Success;
    }

    [VirtualApi("samlib.dll", "SamSetInformationUser", ApiCategory.Security)]
    private static ulong SamSetInformationUser(ApiCallContext c)
    {
        // NTSTATUS SamSetInformationUser(SAMPR_HANDLE UserHandle,
        //                                USER_INFORMATION_CLASS UserInformationClass,
        //                                PVOID Buffer)
        if (!TryGetHandle(c, c.Arg(0), Kind.User, out var userName)) return NtStatus.InvalidHandle;
        var infoClass = c.Arg32(1);
        Trace(c, $"SamSetInformationUser('{userName}', class={infoClass}, buffer=0x{c.Arg(2):X}) -> accepted");
        return NtStatus.Success;
    }

    // ---------------------------------------------------------------------------
    // Memory
    // ---------------------------------------------------------------------------

    [VirtualApi("samlib.dll", "SamFreeMemory", ApiCategory.Security)]
    private static ulong SamFreeMemory(ApiCallContext c) => FreeBlock(c, c.Arg(0));

    private static uint FreeBlock(ApiCallContext c, ulong address)
    {
        if (address == 0) return NtStatus.Success;
        var state = StateFor(c);
        var owned = false;
        lock (state) owned = state.Allocations.Remove((c.Process.Id, address));
        if (!owned) return NtStatus.InvalidParameter;
        lock (c.Runtime.Memory.Gate)
        {
            var result = HostLocalFree((nint)(long)address);
            if (result != 0) return NtStatus.InvalidParameter;
            c.Runtime.Memory.ForgetHostAllocation(0, address);
        }
        return NtStatus.Success;
    }

    private static ulong AllocateBlock(ApiCallContext c, int size)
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
        try { Marshal.Copy(new byte[rounded], 0, (nint)address, rounded); }
        catch { }
        lock (StateFor(c)) StateFor(c).Allocations.Add((c.Process.Id, address));
        return address;
    }

    /// <summary>Writes a UNICODE_STRING header whose characters live at <paramref name="textAddress"/>.</summary>
    private static void WriteUnicodeString(ApiCallContext c, ulong header, ulong textAddress, int byteLength)
    {
        c.Write(header, (ushort)byteLength);
        c.Write(header + 2, (ushort)(byteLength + 2));
        c.Write(header + 8, textAddress);
    }

    /// <summary>Appends a null-terminated UTF-16 copy of <paramref name="text"/> and returns its address.</summary>
    private static ulong AppendString(ApiCallContext c, ulong address, string text)
    {
        var bytes = Encoding.Unicode.GetBytes(text);
        c.WriteBytes(address, bytes);
        c.Write(address + (ulong)bytes.Length, (ushort)0);
        return address + (ulong)bytes.Length;
    }

    private static ulong BuildGeneralInformation(ApiCallContext c, Security.SecurityPrincipal user)
    {
        // USER_GENERAL_INFORMATION (x64): UserName(16) FullName(16) PrimaryGroupId(4+4)
        //                                  AdminComment(16) UserComment(16)
        var nameBytes = Encoding.Unicode.GetByteCount(user.Name);
        var block = AllocateBlock(c, 72 + nameBytes + 2 + nameBytes + 2 + 16);
        if (block == 0) return 0;
        var nameAddress = block + 72UL;
        var nameEnd = AppendString(c, nameAddress, user.Name);
        var fullEnd = AppendString(c, nameEnd, user.Name);
        WriteUnicodeString(c, block, nameAddress, nameBytes);
        WriteUnicodeString(c, block + 16, nameEnd, nameBytes);
        c.Write(block + 32, 513u); // primary group: Domain Users RID
        return block;
    }

    private static ulong BuildNameInformation(ApiCallContext c, Security.SecurityPrincipal user, bool fullName)
    {
        // USER_NAME_INFORMATION: UserName, FullName.  USER_ACCOUNT_NAME_INFORMATION: UserName only.
        var nameBytes = Encoding.Unicode.GetByteCount(user.Name);
        var headerSize = fullName ? 32 : 16;
        var block = AllocateBlock(c, headerSize + nameBytes + 2 + nameBytes + 2 + 16);
        if (block == 0) return 0;
        var nameAddress = block + (ulong)headerSize;
        var nameEnd = AppendString(c, nameAddress, user.Name);
        WriteUnicodeString(c, block, nameAddress, nameBytes);
        if (fullName)
        {
            AppendString(c, nameEnd, user.Name);
            WriteUnicodeString(c, block + 16, nameEnd, nameBytes);
        }
        return block;
    }

    private static ulong BuildFullNameInformation(ApiCallContext c, Security.SecurityPrincipal user)
    {
        // USER_FULL_NAME_INFORMATION: FullName only.
        var nameBytes = Encoding.Unicode.GetByteCount(user.Name);
        var block = AllocateBlock(c, 16 + nameBytes + 2 + 16);
        if (block == 0) return 0;
        var nameAddress = block + 16UL;
        AppendString(c, nameAddress, user.Name);
        WriteUnicodeString(c, block, nameAddress, nameBytes);
        return block;
    }

    private static ulong BuildPrimaryGroupInformation(ApiCallContext c)
    {
        // USER_PRIMARY_GROUP_INFORMATION: ULONG PrimaryGroupId.
        var block = AllocateBlock(c, 8);
        if (block == 0) return 0;
        c.Write(block, 513u);
        return block;
    }

    private static ulong BuildAuthInformation(ApiCallContext c)
    {
        // USER_AUTH_INFORMATION: SAM_BYTE_ARRAY_32K { ULONG Size; PUCHAR Data; }.
        // A password-less local account has no authentication data, so Size=0, Data=NULL; the
        // provider treats that as the normal "password credential" case.
        var block = AllocateBlock(c, 16);
        return block;
    }

    private static void Trace(ApiCallContext c, string message) =>
        c.Runtime.Trace.Info($"SAM: {message}", c.Process.Id, c.Thread.Id);

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    [DllImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    private static extern nint HostLocalFree(nint memory);
}
