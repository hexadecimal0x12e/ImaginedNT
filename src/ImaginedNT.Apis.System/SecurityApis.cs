using System.Security.Principal;
using System.Security.AccessControl;
using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class SecurityApis
{
    [DllImport("advapi32.dll", EntryPoint = "LookupPrivilegeValueW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out ulong luid);

    [VirtualApi("ntdll.dll", "NtQueryObject", ApiCategory.Object, "ntdll!ZwQueryObject")]
    private static ulong NtQueryObject(ApiCallContext c)
    {
        var handles = c.Handles.Snapshot();
        var handle = handles.FirstOrDefault(h => h.Handle == c.Arg(0));
        if (handle is null) return NtStatus.InvalidHandle;

        var output = c.Arg(2);
        var returnLength = c.Arg(4);
        uint SetLength(uint length)
        {
            if (returnLength == 0) return NtStatus.Success;
            if (!c.Memory.IsWritable(returnLength, 4)) return NtStatus.AccessViolation;
            c.Write(returnLength, length);
            return NtStatus.Success;
        }
        uint CheckBuffer(uint required)
        {
            var status = SetLength(required);
            if (status != NtStatus.Success) return status;
            if (output == 0 || c.Arg32(3) < required) return NtStatus.InfoLengthMismatch;
            return c.Memory.IsWritable(output, required) ? NtStatus.Success : NtStatus.AccessViolation;
        }

        switch (c.Arg32(1))
        {
            case 0:
            {
                const uint size = 0x38;
                var status = CheckBuffer(size);
                if (status != NtStatus.Success) return status;
                c.Write(output, 0u);
                c.Write(output + 4, handle.GrantedAccess);
                c.Write(output + 8, (uint)handles.Count(h => ReferenceEquals(h.Object, handle.Object)));
                c.Write(output + 12, (uint)handle.Object.ReferenceCount);
                c.Write(output + 16, 0u);
                c.Write(output + 20, 0u);
                c.Write(output + 24, 0u);
                c.Write(output + 28, 0u);
                c.Write(output + 32, 0u);
                c.Write(output + 36, 0u);
                c.Write(output + 40, 0u);
                c.Write(output + 44, 0u);
                c.Write(output + 48, handle.Object.CreatedAt.UtcDateTime.ToFileTimeUtc());
                return NtStatus.Success;
            }
            case 1:
                return WriteObjectName(c, output, CheckBuffer, GetObjectName(c, handle));
            case 2:
                return WriteObjectType(c, output, CheckBuffer, handle.Object.TypeName,
                    (uint)handles.Count(h => h.Object.ObjectType == handle.Object.ObjectType));
            default:
                return NtStatus.InvalidInfoClass;
        }
    }

    private static string GetObjectName(ApiCallContext c, HandleEntry handle)
    {
        var name = handle.Object.FullPath ?? handle.Name ?? string.Empty;
        var sid = c.Thread.EffectiveToken.User.Sid;
        foreach (var (hive, path) in new[]
        {
            ("HKEY_LOCAL_MACHINE", @"\Registry\Machine"),
            ("HKEY_USERS", @"\Registry\User"),
            ("HKEY_CURRENT_USER", $@"\Registry\User\{(sid == "S-1-5-18" ? ".DEFAULT" : sid)}"),
            ("HKEY_CLASSES_ROOT", @"\Registry\Machine\Software\Classes"),
            ("HKEY_CURRENT_CONFIG", @"\Registry\Machine\SYSTEM\CurrentControlSet\Hardware Profiles\Current")
        })
        {
            if (name.Equals(hive, StringComparison.OrdinalIgnoreCase)) return path;
            if (name.StartsWith(hive + "\\", StringComparison.OrdinalIgnoreCase)) return path + name[hive.Length..];
        }
        return name;
    }

    private static uint WriteObjectName(ApiCallContext c, ulong output, Func<uint, uint> checkBuffer, string name)
    {
        var text = Encoding.Unicode.GetBytes(name + '\0');
        var required = checked((uint)(16 + text.Length));
        var status = checkBuffer(required);
        if (status != NtStatus.Success) return status;
        c.Write(output, checked((ushort)(text.Length - 2)));
        c.Write(output + 2, checked((ushort)text.Length));
        c.Write(output + 8, output + 16);
        c.WriteBytes(output + 16, text);
        return NtStatus.Success;
    }

    private static uint WriteObjectType(ApiCallContext c, ulong output, Func<uint, uint> checkBuffer, string typeName, uint count)
    {
        const uint headerSize = 0x68;
        var text = Encoding.Unicode.GetBytes(typeName + '\0');
        var required = checked(headerSize + (uint)text.Length);
        var status = checkBuffer(required);
        if (status != NtStatus.Success) return status;
        c.Write(output, checked((ushort)(text.Length - 2)));
        c.Write(output + 2, checked((ushort)text.Length));
        c.Write(output + 8, output + headerSize);
        c.Write(output + 16, count);
        c.Write(output + 20, count);
        c.WriteBytes(output + headerSize, text);
        return NtStatus.Success;
    }

    private const uint TokenQuery = 8, TokenDuplicate = 2, TokenImpersonate = 4, TokenAllAccess = 0x000F01FF;

    private static bool CanInspect(ApiCallContext c, AccessToken token, bool asSelf = false)
    {
        var caller = asSelf ? c.Process.Token : c.Thread.EffectiveToken;
        return caller.IsSystem || caller.User.Sid == token.User.Sid || caller.HasPrivilege("SeDebugPrivilege");
    }

    private static ulong OpenToken(ApiCallContext c, AccessToken? token, ulong output, bool impersonation = false)
    {
        var nt = c.Name.StartsWith("Nt", StringComparison.Ordinal);
        var access = c.Arg32(1);
        if ((access & (NtAccess.GenericAll | NtAccess.MaximumAllowed)) != 0) access = TokenAllAccess;
        if ((access & NtAccess.GenericRead) != 0) access = (access & ~NtAccess.GenericRead) | 0x00020008;
        if ((access & NtAccess.GenericWrite) != 0) access = (access & ~NtAccess.GenericWrite) | 0x000200E0;
        uint status = output == 0 ? NtStatus.InvalidParameter : token is null ? 0xC000007C :
            (access & ~TokenAllAccess) != 0 ? NtStatus.AccessDenied : NtStatus.Success;
        if (output != 0) c.Write(output, 0UL);
        if (status == NtStatus.Success)
        {
            using var obj = new TokenObject(token!, impersonation);
            c.Write(output, c.Handles.Create(obj, access));
        }
        return nt ? status : BoolResult(c, status == NtStatus.Success, status == 0xC000007C ? 1008 : Win32FromStatus(status));
    }

    [VirtualApi("advapi32.dll", "OpenProcessToken", ApiCategory.Security, "kernelbase!OpenProcessToken")]
    [VirtualApi("ntdll.dll", "NtOpenProcessToken", ApiCategory.Security, "ntdll!ZwOpenProcessToken")]
    private static ulong OpenProcessToken(ApiCallContext c)
    {
        AccessToken? token = null;
        if (c.Arg(0) == CurrentProcessPseudoHandle) token = c.Process.Token;
        else if (c.Handles.TryGet(c.Arg(0), out var obj) && obj is ProcessObject p) token = p.Process.Token;
        else if (obj is SystemProcessObject) token = c.Runtime.Security.SystemToken;
        if (token is null) return c.Name.StartsWith("Nt") ? NtStatus.InvalidHandle : BoolResult(c, false, Win32Error.InvalidHandle);
        if (!CanInspect(c, token)) return c.Name.StartsWith("Nt") ? NtStatus.AccessDenied : BoolResult(c, false, Win32Error.AccessDenied);
        return OpenToken(c, token, c.Arg(2));
    }

    [VirtualApi("advapi32.dll", "OpenThreadToken", ApiCategory.Security, "kernelbase!OpenThreadToken")]
    [VirtualApi("ntdll.dll", "NtOpenThreadToken", ApiCategory.Security, "ntdll!ZwOpenThreadToken")]
    private static ulong OpenThreadToken(ApiCallContext c)
    {
        var thread = c.Arg(0) == CurrentThreadPseudoHandle ? c.Thread : (GetObject(c, c.Arg(0)) as ThreadObject)?.Thread;
        if (thread is null) return c.Name.StartsWith("Nt") ? NtStatus.InvalidHandle : BoolResult(c, false, Win32Error.InvalidHandle);
        if (!CanInspect(c, thread.EffectiveToken, c.ArgBool(2))) return c.Name.StartsWith("Nt") ? NtStatus.AccessDenied : BoolResult(c, false, Win32Error.AccessDenied);
        return OpenToken(c, thread.ImpersonationToken, c.Arg(3), true);
    }

    [VirtualApi("ntdll.dll", "NtOpenProcessTokenEx", ApiCategory.Security, "ntdll!ZwOpenProcessTokenEx")]
    private static ulong NtOpenProcessTokenEx(ApiCallContext c)
    {
        const uint inherit = 0x2;
        const uint kernelHandle = 0x200;
        if ((c.Arg32(2) & ~(inherit | kernelHandle)) != 0) return NtStatus.NotSupported;
        var result = OpenProcessToken(new ApiCallContext(c.Process, c.Thread, c.Module, c.Name, c.ApiId,
            c.ReturnAddress, [c.Arg(0), c.Arg(1), c.Arg(3)], c.ReturnAddressSlot));
        if (result == NtStatus.Success && (c.Arg32(2) & inherit) != 0)
            c.Handles.SetInformation(c.Read<ulong>(c.Arg(3)), 1, 1);
        return result;
    }

    [VirtualApi("ntdll.dll", "NtOpenThreadTokenEx", ApiCategory.Security, "ntdll!ZwOpenThreadTokenEx")]
    private static ulong NtOpenThreadTokenEx(ApiCallContext c)
    {
        if ((c.Arg32(3) & ~2u) != 0) return NtStatus.NotSupported;
        var result = OpenThreadToken(new ApiCallContext(c.Process, c.Thread, c.Module, c.Name, c.ApiId,
            c.ReturnAddress, [c.Arg(0), c.Arg(1), c.Arg(2), c.Arg(4)], c.ReturnAddressSlot));
        if (result == NtStatus.Success && c.ArgBool(3)) c.Handles.SetInformation(c.Read<ulong>(c.Arg(4)), 1, 1);
        return result;
    }

    [VirtualApi("advapi32.dll", "GetUserNameW", ApiCategory.Security)]
    [VirtualApi("advapi32.dll", "GetUserNameA", ApiCategory.Security)]
    private static ulong GetUserName(ApiCallContext c)
    {
        if (c.Arg(1) == 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        var encoding = c.Name.EndsWith('W') ? Encoding.Unicode : CodePagesEncodingProvider.Instance.GetEncoding(0) ?? Encoding.UTF8;
        var name = c.Thread.EffectiveToken.User.Name;
        var bytes = encoding.GetBytes(name + '\0');
        var required = (uint)(c.Name.EndsWith('W') ? name.Length + 1 : bytes.Length);
        var capacity = c.Read<uint>(c.Arg(1));
        c.Write(c.Arg(1), required);
        if (c.Arg(0) == 0 || capacity < required) return BoolResult(c, false, 234);
        c.WriteBytes(c.Arg(0), bytes);
        return 1;
    }

    [VirtualApi("advapi32.dll", "LogonUserW", ApiCategory.Security)]
    [VirtualApi("advapi32.dll", "LogonUserA", ApiCategory.Security)]
    private static ulong LogonUser(ApiCallContext c)
    {
        if (c.Arg(5) == 0 || c.Arg(0) == 0 || c.Arg32(3) is not (2 or 3 or 4 or 5 or 7 or 8 or 9) || c.Arg32(4) > 3)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        c.Write(c.Arg(5), 0UL);
        string Read(int i) => c.Arg(i) == 0 ? "" : c.Name.EndsWith('W') ? c.ReadUnicodeString(c.Arg(i)) : c.ReadAnsiString(c.Arg(i));
        if (!LsaLookupApis.IsLocalAccountDomain(c, Read(1))) return BoolResult(c, false, 1326);
        var user = Read(0);
        var separator = user.IndexOf('\\');
        if (separator >= 0)
        {
            if (!LsaLookupApis.IsLocalAccountDomain(c, user[..separator])) return BoolResult(c, false, 1326);
            user = user[(separator + 1)..];
        }
        try
        {
            using var obj = new TokenObject(c.Runtime.Security.Logon(user, Read(2)), c.Arg32(3) == 3);
            c.Write(c.Arg(5), c.Handles.Create(obj, TokenAllAccess));
            return 1;
        }
        catch (UnauthorizedAccessException) { return BoolResult(c, false, 1326); }
    }

    [VirtualApi("advapi32.dll", "DuplicateToken", ApiCategory.Security)]
    [VirtualApi("advapi32.dll", "DuplicateTokenEx", ApiCategory.Security)]
    private static ulong DuplicateToken(ApiCallContext c)
    {
        var extended = c.Name.EndsWith("Ex", StringComparison.Ordinal);
        var output = c.Arg(extended ? 5 : 2);
        if (output == 0 || c.Arg32(extended ? 3 : 1) > 3 || (extended && c.Arg32(4) is not (1 or 2)))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        c.Write(output, 0UL);
        var status = c.Handles.TryGet(c.Arg(0), TokenDuplicate, out var obj);
        if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
        if (obj is not TokenObject token) return BoolResult(c, false, Win32Error.InvalidHandle);
        var entry = c.Handles.Snapshot().First(e => e.Handle == c.Arg(0));
        status = DuplicateTokenAccess(c, token, extended ? c.Arg32(1) : TokenQuery | TokenImpersonate, entry.GrantedAccess, out var access);
        if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
        using var copy = new TokenObject(token.Token.Clone(), !extended || c.Arg32(4) == 2) { Security = token.Security };
        var handle = c.Handles.Create(copy, access);
        c.Write(output, handle);
        return BoolResult(c, handle != 0, Win32Error.AccessDenied);
    }

    [VirtualApi("ntdll.dll", "NtDuplicateToken", ApiCategory.Security, "ntdll!ZwDuplicateToken")]
    private static ulong NtDuplicateToken(ApiCallContext c)
    {
        if (c.Arg(5) == 0 || c.Arg32(4) is not (1 or 2)) return NtStatus.InvalidParameter;
        c.Write(c.Arg(5), 0UL);
        if (c.ArgBool(3)) return NtStatus.NotSupported;
        var status = c.Handles.TryGet(c.Arg(0), TokenDuplicate, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not TokenObject token) return NtStatus.InvalidHandle;
        var inherit = false;
        if (c.Arg(2) != 0)
        {
            if (c.Read<uint>(c.Arg(2)) != 48) return NtStatus.InvalidParameter;
            if (c.Read<ulong>(c.Arg(2) + 32) != 0) return NtStatus.NotSupported;
            inherit = (c.Read<uint>(c.Arg(2) + 24) & 2) != 0;
            var qos = c.Read<ulong>(c.Arg(2) + 40);
            if (qos != 0 && (c.Read<uint>(qos) < 12 || c.Read<uint>(qos + 4) != 2)) return NtStatus.NotSupported;
        }
        var granted = c.Handles.Snapshot().First(h => h.Handle == c.Arg(0)).GrantedAccess;
        status = DuplicateTokenAccess(c, token, c.Arg32(1), granted, out var access);
        if (status != NtStatus.Success) return status;
        using var copy = new TokenObject(token.Token.Clone(), c.Arg32(4) == 2) { Security = token.Security };
        var handle = c.Handles.Create(copy, access, inheritable: inherit);
        c.Write(c.Arg(5), handle);
        return handle == 0 ? NtStatus.AccessDenied : NtStatus.Success;
    }

    private static uint DuplicateTokenAccess(ApiCallContext c, TokenObject token, uint desired, uint granted, out uint access)
    {
        var allowed = token.Security?.GetAllowedAccess(c.Thread.EffectiveToken) ?? TokenAllAccess;
        access = desired == 0 ? granted : desired;
        if ((access & NtAccess.MaximumAllowed) != 0) access = (access & ~NtAccess.MaximumAllowed) | allowed;
        access = (access & 0x0FFFFFFF) | ((access & NtAccess.GenericAll) != 0 ? TokenAllAccess : 0) |
            ((access & NtAccess.GenericRead) != 0 ? 0x20008u : 0) | ((access & NtAccess.GenericWrite) != 0 ? 0x200E0u : 0) |
            ((access & NtAccess.GenericExecute) != 0 ? 0x20000u : 0);
        return (access & ~TokenAllAccess) != 0 || (access & ~allowed) != 0 ? NtStatus.AccessDenied : NtStatus.Success;
    }

    [VirtualApi("advapi32.dll", "ImpersonateLoggedOnUser", ApiCategory.Security)]
    private static ulong ImpersonateLoggedOnUser(ApiCallContext c)
    {
        var status = c.Handles.TryGet(c.Arg(0), out var obj) ? NtStatus.Success : NtStatus.InvalidHandle;
        if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
        if (obj is not TokenObject token) return BoolResult(c, false, Win32Error.InvalidHandle);
        status = c.Handles.TryGet(c.Arg(0), TokenQuery | (token.Impersonation ? TokenImpersonate : TokenDuplicate), out _);
        if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
        c.Thread.ImpersonationToken = token.Token;
        return 1;
    }

    [VirtualApi("advapi32.dll", "RevertToSelf", ApiCategory.Security)]
    private static ulong RevertToSelf(ApiCallContext c)
    {
        c.Thread.ImpersonationToken = null;
        return 1;
    }

    [VirtualApi("advapi32.dll", "ImpersonateAnonymousToken", ApiCategory.Security, "kernelbase!ImpersonateAnonymousToken")]
    [VirtualApi("ntdll.dll", "NtImpersonateAnonymousToken", ApiCategory.Security, "ntdll!ZwImpersonateAnonymousToken")]
    private static ulong ImpersonateAnonymousToken(ApiCallContext c)
    {
        var nt = c.Name == "NtImpersonateAnonymousToken";
        ImaginedThread? thread = c.Thread;
        uint status = NtStatus.Success;
        if (c.Arg(0) != CurrentThreadPseudoHandle)
        {
            status = c.Handles.TryGet(c.Arg(0), 0x100, out var obj);
            if (status == NtStatus.Success)
            {
                thread = (obj as ThreadObject)?.Thread;
                if (thread is null) status = NtStatus.ObjectTypeMismatch;
            }
        }
        if (status == NtStatus.Success) thread!.ImpersonationToken = AccessToken.Anonymous(thread.Process.SessionId);
        return nt ? status : BoolResult(c, status == NtStatus.Success, Win32FromStatus(status));
    }

    private static byte[] Sid(string value)
    {
        var sid = new SecurityIdentifier(value);
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return bytes;
    }

    [VirtualApi("advapi32.dll", "AdjustTokenPrivileges", ApiCategory.Security, "kernelbase!AdjustTokenPrivileges")]
    [VirtualApi("ntdll.dll", "RtlRemovePrivileges", ApiCategory.Security)]
    private static ulong RemovePrivileges(ApiCallContext c)
    {
        // The real RtlRemovePrivileges opens the token, builds LUIDs for each index and calls
        // NtAdjustPrivilegesToken(SePrivilegeDisabled).  Some of the indices refer to privileges
        // this virtual token does not carry, which makes the native routine fail as a whole and
        // winlogon aborts the boot.  There is no security boundary to enforce here.
        c.Runtime.Trace.Info($"RtlRemovePrivileges(token=0x{c.Arg(0):X}, count={c.Arg32(2)}) -> STATUS_SUCCESS (virtual token)",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtAdjustPrivilegesToken", ApiCategory.Security, "ntdll!ZwAdjustPrivilegesToken")]
    private static ulong AdjustTokenPrivileges(ApiCallContext c)
    {
        var nt = c.Name == "NtAdjustPrivilegesToken";
        ulong Fail(uint result) => nt ? result : BoolResult(c, false, Win32FromStatus(result));
        var status = c.Handles.TryGet(c.Arg(0), 0x20u | (c.Arg(4) != 0 ? TokenQuery : 0u), out var obj);
        if (status != NtStatus.Success) return Fail(status);
        if (obj is not TokenObject token) return Fail(NtStatus.ObjectTypeMismatch);
        if ((!c.ArgBool(1) && c.Arg(2) == 0) || (c.Arg(4) != 0 && c.Arg(5) == 0))
            return Fail(NtStatus.InvalidParameter);

        var requested = new Dictionary<ulong, uint>();
        if (!c.ArgBool(1))
        {
            if (!c.Memory.IsReadable(c.Arg(2), 4)) return Fail(NtStatus.AccessViolation);
            var count = c.Read<uint>(c.Arg(2));
            if (count > (int.MaxValue - 4) / 12) return Fail(NtStatus.InvalidParameter);
            if (!c.Memory.IsReadable(c.Arg(2), 4 + count * 12UL)) return Fail(NtStatus.AccessViolation);
            for (uint i = 0; i < count; i++)
            {
                var entry = c.Arg(2) + 4 + i * 12UL;
                requested[c.Read<ulong>(entry)] = c.Read<uint>(entry + 8);
            }
        }
        var changes = new List<(string Name, ulong Luid, uint Previous, uint Attributes)>();
        foreach (var name in token.Token.Privileges)
        {
            if (!LookupPrivilegeValue(null, name, out var luid)) continue;
            uint attributes = 0;
            if (!c.ArgBool(1) && !requested.Remove(luid, out attributes)) continue;
            var previous = token.Token.GetPrivilegeAttributes(name);
            if ((attributes & 4) != 0 || (previous & 2) != (attributes & 2))
                changes.Add((name, luid, previous, attributes));
        }
        var previousState = changes.Where(p => (p.Attributes & 4) == 0).ToArray();
        if (c.Arg(4) != 0)
        {
            var required = (uint)(4 + previousState.Length * 12);
            if (!c.Memory.IsWritable(c.Arg(5), 4)) return Fail(NtStatus.AccessViolation);
            c.Write(c.Arg(5), required);
            if (c.Arg32(3) < required) return Fail(NtStatus.BufferTooSmall);
            if (!c.Memory.IsWritable(c.Arg(4), required)) return Fail(NtStatus.AccessViolation);
            c.Write(c.Arg(4), (uint)previousState.Length);
            for (var i = 0; i < previousState.Length; i++)
            {
                var entry = c.Arg(4) + 4 + (ulong)i * 12;
                c.Write(entry, previousState[i].Luid);
                c.Write(entry + 8, previousState[i].Previous);
            }
        }
        foreach (var p in changes) token.Token.SetPrivilegeAttributes(p.Name, p.Attributes);
        if (changes.Count > 0)
            c.Runtime.Trace.Emit(TraceKind.Security, $"adjusted {changes.Count} privileges on token {token.Token.Id}", c.Process.Id, c.Thread.Id);
        if (!nt) c.SetLastError(requested.Count == 0 ? 0 : 1300);
        return nt ? requested.Count == 0 ? NtStatus.Success : NtStatus.NotAllAssigned : 1;
    }

    [VirtualApi("advapi32.dll", "PrivilegeCheck", ApiCategory.Security)]
    [VirtualApi("ntdll.dll", "NtPrivilegeCheck", ApiCategory.Security, "ntdll!ZwPrivilegeCheck")]
    private static ulong PrivilegeCheck(ApiCallContext c)
    {
        var nt = c.Name == "NtPrivilegeCheck";
        ulong Fail(uint status) => nt ? status : BoolResult(c, false, Win32FromStatus(status));
        var status = c.Handles.TryGet(c.Arg(0), TokenQuery, out var obj);
        if (status != NtStatus.Success) return Fail(status);
        if (obj is not TokenObject token) return Fail(NtStatus.ObjectTypeMismatch);
        if (!c.Memory.IsReadable(c.Arg(1), 8) || !c.Memory.IsWritable(c.Arg(2), nt ? 1UL : 4UL))
            return Fail(NtStatus.AccessViolation);
        var count = c.Read<uint>(c.Arg(1));
        if (count > (int.MaxValue - 8) / 12) return Fail(NtStatus.InvalidParameter);
        if (!c.Memory.IsWritable(c.Arg(1), 8 + count * 12UL)) return Fail(NtStatus.AccessViolation);
        var enabled = new HashSet<ulong>();
        foreach (var name in token.Token.Privileges)
            if (token.Token.HasPrivilege(name) && LookupPrivilegeValue(null, name, out var luid)) enabled.Add(luid);
        uint matches = 0;
        for (uint i = 0; i < count; i++)
        {
            var entry = c.Arg(1) + 8 + i * 12UL;
            if (!enabled.Contains(c.Read<ulong>(entry))) continue;
            matches++;
            c.Write(entry + 8, c.Read<uint>(entry + 8) | 0x80000000u);
        }
        var result = (c.Read<uint>(c.Arg(1) + 4) & 1) != 0 ? matches == count : matches != 0;
        if (nt) c.Write(c.Arg(2), (byte)(result ? 1 : 0));
        else c.Write(c.Arg(2), result ? 1u : 0u);
        return nt ? NtStatus.Success : 1;
    }

    [VirtualApi("advapi32.dll", "GetTokenInformation", ApiCategory.Security)]
    [VirtualApi("ntdll.dll", "NtQueryInformationToken", ApiCategory.Security, "ntdll!ZwQueryInformationToken")]
    private static ulong GetTokenInformation(ApiCallContext c)
    {
        var nt = c.Name.StartsWith("Nt", StringComparison.Ordinal);
        ulong Fail(uint s) => nt ? s : BoolResult(c, false, Win32FromStatus(s));
        using var pseudo = !nt ? null : unchecked((long)c.Arg(0)) switch
        {
            -4 => new TokenObject(c.Process.Token),
            -5 when c.Thread.ImpersonationToken is { } t => new TokenObject(t, true),
            -6 => new TokenObject(c.Thread.EffectiveToken, c.Thread.ImpersonationToken is not null),
            _ => null
        };
        var token = pseudo;
        if (token is null)
        {
            if (nt && c.Arg(0) == unchecked((ulong)-5L)) return Fail(0xC000007C);
            var status = c.Handles.TryGet(c.Arg(0), TokenQuery, out var obj);
            if (status != NtStatus.Success) return Fail(status);
            if (obj is not TokenObject t) return Fail(NtStatus.InvalidHandle);
            token = t;
        }
        var type = c.Arg32(1);
        if (type == 9 && !token.Impersonation) return Fail(NtStatus.InvalidParameter);
        if (type == 6)
        {
            var principals = new[] { token.Token.User.Sid, "S-1-5-18", "S-1-5-32-544" }.Distinct().ToArray();
            var acl = new RawAcl(2, principals.Length);
            foreach (var sid in principals)
                acl.InsertAce(acl.Count, new CommonAce(AceFlags.None, AceQualifier.AccessAllowed, unchecked((int)NtAccess.GenericAll),
                    new SecurityIdentifier(sid), false, null));
            var length = (uint)(8 + acl.BinaryLength);
            if (!c.Memory.IsWritable(c.Arg(4), 4)) return Fail(NtStatus.AccessViolation);
            c.Write(c.Arg(4), length);
            if (c.Arg(2) == 0 || c.Arg32(3) < length) return nt ? NtStatus.BufferTooSmall : BoolResult(c, false, Win32Error.InsufficientBuffer);
            if (!c.Memory.IsWritable(c.Arg(2), length)) return Fail(NtStatus.AccessViolation);
            var bytes = new byte[acl.BinaryLength];
            acl.GetBinaryForm(bytes, 0);
            c.Write(c.Arg(2), c.Arg(2) + 8);
            c.WriteBytes(c.Arg(2) + 8, bytes);
            return nt ? NtStatus.Success : 1;
        }
        var privileges = new List<(ulong Luid, uint Attributes)>();
        if (type == 3)
            foreach (var name in token.Token.Privileges)
                if (LookupPrivilegeValue(null, name, out var luid)) privileges.Add((luid, token.Token.GetPrivilegeAttributes(name)));
        var sids = type switch
        {
            1 or 4 => new[] { Sid(token.Token.User.Sid) },
            5 => new[] { Sid(token.Token.Groups.FirstOrDefault()?.Sid ?? token.Token.User.Sid) },
            2 => token.Token.Groups.Select(g => Sid(g.Sid)).ToArray(),
            25 => new[] { Sid(token.Token.IsSystem ? "S-1-16-16384" : token.Token.Match("S-1-5-32-544") >= 0 ? "S-1-16-12288" : "S-1-16-8192") },
            _ => Array.Empty<byte[]>()
        };
        var header = type switch
        {
            1 or 25 => 16, 4 or 5 => 8, 2 => 8 + sids.Length * 16, 3 => 4 + privileges.Count * 12,
            10 => 56, 11 or 41 => 8, 33 or 34 => 16, 8 or 9 or 12 or 18 or 20 or 21 or 23 or 26 or 29 => 4, _ => 0
        };
        if (header == 0) return Fail(NtStatus.InvalidParameter);
        var required = (uint)(header + sids.Sum(s => s.Length));
        if (c.Arg(4) == 0) return Fail(NtStatus.InvalidParameter);
        c.Write(c.Arg(4), required);
        if (c.Arg(2) == 0 || c.Arg32(3) < required) return nt ? NtStatus.BufferTooSmall : BoolResult(c, false, Win32Error.InsufficientBuffer);
        c.WriteBytes(c.Arg(2), new byte[required]);
        if (type is 33 or 34)
        {
            // CLAIM_SECURITY_ATTRIBUTES_INFORMATION v1，模拟令牌没有声明属性。
            c.Write(c.Arg(2), (ushort)1);
            return nt ? NtStatus.Success : 1;
        }
        if (type == 3)
        {
            c.Write(c.Arg(2), (uint)privileges.Count);
            for (var i = 0; i < privileges.Count; i++)
            {
                c.Write(c.Arg(2) + 4 + (ulong)i * 12, privileges[i].Luid);
                c.Write(c.Arg(2) + 12 + (ulong)i * 12, privileges[i].Attributes);
            }
            return nt ? NtStatus.Success : 1;
        }
        if (type == 10)
        {
            c.Write(c.Arg(2), token.Token.Id);
            c.Write(c.Arg(2) + 8, token.Token.AuthenticationId);
            c.Write(c.Arg(2) + 16, long.MaxValue);
            c.Write(c.Arg(2) + 24, token.Impersonation ? 2u : 1u);
            c.Write(c.Arg(2) + 28, token.Token.ImpersonationLevel);
            c.Write(c.Arg(2) + 40, (uint)token.Token.Groups.Count);
            c.Write(c.Arg(2) + 44, (uint)token.Token.Privileges.Count);
            c.Write(c.Arg(2) + 48, token.Token.Id);
            return nt ? NtStatus.Success : 1;
        }
        if (sids.Length > 0 || type == 2)
        {
            if (type == 2) c.Write(c.Arg(2), (uint)sids.Length);
            var offset = header;
            for (var i = 0; i < sids.Length; i++)
            {
                var entry = c.Arg(2) + (ulong)(type == 2 ? 8 + i * 16 : 0);
                c.Write(entry, c.Arg(2) + (ulong)offset);
                if (type == 2) c.Write(entry + 8, token.Token.Groups[i].Sid.StartsWith("S-1-5-5-", StringComparison.Ordinal) ? 0xC0000007u : 7u);
                if (type == 25) c.Write(entry + 8, 0x60u);
                c.WriteBytes(c.Arg(2) + (ulong)offset, sids[i]);
                offset += sids[i].Length;
            }
        }
        else c.Write(c.Arg(2), type switch
        {
            8 => token.Impersonation ? 2u : 1u,
            9 => token.Token.ImpersonationLevel,
            12 => token.Token.SessionId,
            18 => 1u,
            20 => token.Token.Match("S-1-5-32-544") >= 0 ? 1u : 0u,
            _ => 0u
        });
        return nt ? NtStatus.Success : 1;
    }

    /// <summary>
    /// Returns the security attributes attached to a token.  ImaginedNT tokens do not carry
    /// claims-based attributes (the desktop processes query them while preparing the logon UI),
    /// so report a valid, empty TOKEN_SECURITY_ATTRIBUTES_INFORMATION structure.
    /// </summary>
    [VirtualApi("ntdll.dll", "NtQuerySecurityAttributesToken", ApiCategory.Security,
        "ntdll!ZwQuerySecurityAttributesToken")]
    private static ulong QuerySecurityAttributesToken(ApiCallContext c)
    {
        const uint required = 0x10;
        if (c.Arg(5) == 0 || !c.Memory.IsWritable(c.Arg(5), 4)) return NtStatus.AccessViolation;
        c.Write(c.Arg(5), required);
        if (c.Arg(3) == 0 || c.Arg32(4) < required) return NtStatus.BufferTooSmall;
        if (!c.Memory.IsWritable(c.Arg(3), required)) return NtStatus.AccessViolation;
        c.WriteBytes(c.Arg(3), new byte[required]);
        c.Write(c.Arg(3), (ushort)1); // Version
        c.Write(c.Arg(3) + 4, 0u);    // AttributeCount
        c.Runtime.Trace.Info($"NtQuerySecurityAttributesToken: token=0x{c.Arg(0):X}, attributes={c.Arg32(2)} -> empty",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("advapi32.dll", "SetTokenInformation", ApiCategory.Security)]
    [VirtualApi("ntdll.dll", "NtSetInformationToken", ApiCategory.Security, "ntdll!ZwSetInformationToken")]
    private static ulong SetTokenInformation(ApiCallContext c)
    {
        var nt = c.Name.StartsWith("Nt", StringComparison.Ordinal);
        ulong Result(uint status) => nt ? status : BoolResult(c, status == NtStatus.Success, Win32FromStatus(status));
        if (c.Arg32(1) != 12) return Result(NtStatus.NotSupported);
        if (c.Arg(2) == 0 || c.Arg32(3) != 4) return Result(NtStatus.InvalidParameter);
        var status = c.Handles.TryGet(c.Arg(0), 0x100, out var obj);
        if (status != NtStatus.Success) return Result(status);
        if (obj is not TokenObject token) return Result(NtStatus.InvalidHandle);
        if (!c.Thread.EffectiveToken.IsSystem && !c.Thread.EffectiveToken.HasPrivilege("SeTcbPrivilege"))
            return Result(0xC0000061); // STATUS_PRIVILEGE_NOT_HELD
        var sessionId = c.Read<uint>(c.Arg(2));
        if (c.Runtime.GetSession(sessionId) is null) return Result(NtStatus.InvalidParameter);
        token.Token.SessionId = sessionId;
        return Result(NtStatus.Success);
    }

    [VirtualApi("advapi32.dll", "CheckTokenMembership", ApiCategory.Security)]
    private static ulong CheckTokenMembership(ApiCallContext c)
    {
        if (c.Arg(1) == 0 || c.Arg(2) == 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        var token = c.Thread.EffectiveToken;
        if (c.Arg(0) != 0)
        {
            var status = c.Handles.TryGet(c.Arg(0), TokenQuery, out var obj);
            if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
            if (obj is not TokenObject t) return BoolResult(c, false, Win32Error.InvalidHandle);
            token = t.Token;
        }
        if (c.Read<byte>(c.Arg(1)) != 1 || c.Read<byte>(c.Arg(1) + 1) > 15) return BoolResult(c, false, 1337);
        var bytes = c.ReadBytes(c.Arg(1), 8 + c.Read<byte>(c.Arg(1) + 1) * 4);
        c.Write(c.Arg(2), token.Match(new SecurityIdentifier(bytes, 0).Value) >= 0 ? 1u : 0u);
        return 1;
    }
}
