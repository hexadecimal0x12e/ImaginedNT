using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static class LsaAuthenticationApis
{
    private const uint Interactive = 2;
    private const uint RemoteInteractive = 10;
    private const uint Negotiate = 0x10000;
    private const uint Msv1_0 = 0x10001;
    private const uint LogonFailure = 0xC000006D;
    private const uint NoSuchPackage = 0xC00000FE;
    private const uint NoSuchLogonSession = 0xC000005F;
    private const uint AllTokenAccess = 0x000F01FF;
    private const int InteractiveLogonSize = 56;
    private const int InteractiveProfileSize = 160;
    private const int LogonSessionDataSize = 0x110;

    private sealed class LsaConnection(int owner, bool trusted) : NtObject
    {
        public override ObjectType ObjectType => ObjectType.Unknown;
        public override string TypeName => "LSA Logon Connection";
        internal int Owner { get; } = owner;
        internal bool Trusted { get; } = trusted;
    }

    private sealed record LogonSession(AccessToken Token, string Domain, string Profile, string Package, uint LogonType, long LogonTime);

    private static readonly ConditionalWeakTable<ImaginedRuntime, ConcurrentDictionary<ulong, LogonSession>> Sessions = new();
    private static readonly ConditionalWeakTable<ImaginedProcess, ConcurrentDictionary<ulong, byte>> ReturnBuffers = new();

    [VirtualApi("sspicli.dll", "LsaConnectUntrusted", ApiCategory.Security, "secur32.dll!LsaConnectUntrusted")]
    private static ulong ConnectUntrusted(ApiCallContext c) => OpenConnection(c, c.Arg(0), false);

    [VirtualApi("sspicli.dll", "LsaRegisterLogonProcess", ApiCategory.Security, "secur32.dll!LsaRegisterLogonProcess")]
    private static ulong RegisterLogonProcess(ApiCallContext c)
    {
        if (!c.Thread.EffectiveToken.HasPrivilege("SeTcbPrivilege")) return NtStatus.PrivilegeNotHeld;
        if (!c.Memory.IsWritable(c.Arg(2), 4)) return NtStatus.AccessViolation;
        if (!TryReadPackageName(c, c.Arg(0), out _)) return NtStatus.InvalidParameter;
        c.Write(c.Arg(2), 0u);
        return OpenConnection(c, c.Arg(1), true);
    }

    [VirtualApi("sspicli.dll", "LsaDeregisterLogonProcess", ApiCategory.Security, "secur32.dll!LsaDeregisterLogonProcess")]
    private static ulong DeregisterLogonProcess(ApiCallContext c) =>
        GetConnection(c) is null ? NtStatus.InvalidHandle : c.Handles.Close(c.Arg(0));

    [VirtualApi("sspicli.dll", "LsaLookupAuthenticationPackage", ApiCategory.Security, "secur32.dll!LsaLookupAuthenticationPackage")]
    private static ulong LookupAuthenticationPackage(ApiCallContext c)
    {
        if (GetConnection(c) is null) return NtStatus.InvalidHandle;
        if (!c.Memory.IsWritable(c.Arg(2), 4)) return NtStatus.AccessViolation;
        if (!TryReadPackageName(c, c.Arg(1), out var name)) return NtStatus.InvalidParameter;
        uint package = name.ToUpperInvariant() switch
        {
            "NEGOTIATE" => Negotiate,
            "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0" => Msv1_0,
            _ => 0
        };
        if (package == 0) return NoSuchPackage;
        c.Write(c.Arg(2), package);
        return NtStatus.Success;
    }

    [VirtualApi("sspicli.dll", "LsaCallAuthenticationPackage", ApiCategory.Security, "secur32.dll!LsaCallAuthenticationPackage")]
    private static ulong CallAuthenticationPackage(ApiCallContext c)
    {
        if (GetConnection(c) is not { } connection) return NtStatus.InvalidHandle;
        if (c.Arg32(1) is not (Negotiate or Msv1_0)) return NoSuchPackage;
        if (!c.Memory.IsWritable(c.Arg(4), 8) || !c.Memory.IsWritable(c.Arg(5), 4) ||
            !c.Memory.IsWritable(c.Arg(6), 4)) return NtStatus.AccessViolation;
        c.Write(c.Arg(4), 0UL);
        c.Write(c.Arg(5), 0u);
        c.Write(c.Arg(6), NtStatus.NotSupported);
        if (c.Arg32(1) != Negotiate || c.Arg32(3) != 24 || !c.Memory.IsReadable(c.Arg(2), 24) ||
            c.Read<uint>(c.Arg(2)) is not (2 or 0x402)) return NtStatus.NotSupported;
        if (!connection.Trusted || !c.Thread.EffectiveToken.IsSystem) return NtStatus.AccessDenied;

        var source = c.Read<ulong>(c.Arg(2) + 4);
        var target = c.Read<ulong>(c.Arg(2) + 12);
        var flags = c.Read<uint>(c.Arg(2) + 20);
        // Winlogon transfers credentials after authentication; local SAM logons have no network credentials.
        var sessions = Sessions.GetOrCreateValue(c.Runtime);
        var status = !sessions.ContainsKey(source) || target != 0 && !sessions.ContainsKey(target)
            ? NoSuchLogonSession : flags == 2 ? NtStatus.Success : NtStatus.NotSupported;
        c.Write(c.Arg(6), status);
        c.Runtime.Trace.Info($"LSA credential transfer: source=0x{source:X}, target=0x{target:X}, flags=0x{flags:X}, status=0x{status:X8}",
            c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("sspicli.dll", "LsaLogonUser", ApiCategory.Security, "secur32.dll!LsaLogonUser")]
    private static ulong LogonUser(ApiCallContext c)
    {
        if (GetConnection(c) is not { } connection) return NtStatus.InvalidHandle;
        if (c.Arg32(3) is not (Negotiate or Msv1_0)) return NoSuchPackage;
        if (c.Arg32(2) is not (Interactive or RemoteInteractive)) return NtStatus.NotSupported;
        if (!c.Memory.IsWritable(c.Arg(8), 8) || !c.Memory.IsWritable(c.Arg(9), 4) || !c.Memory.IsWritable(c.Arg(10), 8) ||
            !c.Memory.IsWritable(c.Arg(11), 8) || !c.Memory.IsWritable(c.Arg(12), 0x30) || !c.Memory.IsWritable(c.Arg(13), 4))
            return NtStatus.AccessViolation;
        c.Write(c.Arg(8), 0UL);
        c.Write(c.Arg(9), 0u);
        c.Write(c.Arg(11), 0UL);
        c.Write(c.Arg(13), NtStatus.Success);

        var info = c.Arg(4);
        var length = c.Arg32(5);
        if (length < InteractiveLogonSize || !c.Memory.IsReadable(info, length)) return NtStatus.InvalidParameter;
        if (c.Read<uint>(info) != Interactive) return NtStatus.NotSupported;
        if (!TryReadLogonString(c, info, length, 8, out var domainAddress, out var domainLength) ||
            !TryReadLogonString(c, info, length, 24, out var nameAddress, out var nameLength) || nameLength == 0 ||
            !TryReadLogonString(c, info, length, 40, out var passwordAddress, out var passwordLength))
            return NtStatus.InvalidParameter;
        var domain = ReadUnicode(c, domainAddress, domainLength);
        var user = ReadUnicode(c, nameAddress, nameLength);
        var localName = LsaLookupApis.DomainName(c);
        var separator = user.IndexOf('\\');
        if (separator >= 0)
        {
            if (!LsaLookupApis.IsLocalAccountDomain(c, user[..separator])) return LogonFailure;
            user = user[(separator + 1)..];
        }
        if (!LsaLookupApis.IsLocalAccountDomain(c, domain) || user.Length == 0 || user.Contains('\0')) return LogonFailure;

        var groups = new List<SecurityPrincipal> { new("INTERACTIVE", "S-1-5-4") };
        if (c.Arg(6) != 0)
        {
            if (!connection.Trusted || !c.Thread.EffectiveToken.HasPrivilege("SeTcbPrivilege")) return NtStatus.PrivilegeNotHeld;
            if (!ReadLocalGroups(c, c.Arg(6), groups)) return NtStatus.InvalidParameter;
        }
        var status = ReadPassword(c, passwordAddress, passwordLength, out var password);
        if (status != NtStatus.Success) return status;
        AccessToken token;
        try { token = c.Runtime.Security.Logon(user, password, groups); }
        catch (UnauthorizedAccessException) { return LogonFailure; }
        token.SessionId = c.Process.SessionId;
        var profilePath = RegistryStore.Get(c.Runtime, c.Process.FileSystem.Root).ReadProfilePath(token.User.Sid) ??
            $@"C:\Users\{token.User.Name}";
        profilePath = c.Process.ExpandEnvironmentVariables(profilePath);
        var logon = new LogonSession(token, localName, profilePath,
            c.Arg32(3) == Negotiate ? "Negotiate" : "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0", c.Arg32(2), DateTime.UtcNow.ToFileTimeUtc());
        var profile = AllocateRecord(c, InteractiveProfileSize, [], out var profileLength,
            (72, profilePath), (88, token.User.Name), (104, profilePath), (136, localName));
        if (profile == 0) return NtStatus.NoMemory;

        using var handleObject = new TokenObject(token);
        ulong handle = 0;
        try
        {
            handle = c.Handles.Create(handleObject, AllTokenAccess);
            c.Write(profile, 2u); // MSV1_0_INTERACTIVE_PROFILE / KERB_INTERACTIVE_PROFILE
            c.Write(profile + 8, logon.LogonTime);
            c.Write(profile + 16, long.MaxValue);
            c.Write(profile + 24, long.MaxValue);
            c.Write(profile + 48, long.MaxValue);
            c.Write(c.Arg(8), profile);
            c.Write(c.Arg(9), profileLength);
            c.Write(c.Arg(10), token.AuthenticationId);
            c.Write(c.Arg(11), handle);
            c.WriteBytes(c.Arg(12), new byte[0x30]);
            c.Write(c.Arg(12) + 0x28, long.MaxValue);
            Sessions.GetOrCreateValue(c.Runtime)[token.AuthenticationId] = logon;
            return NtStatus.Success;
        }
        catch
        {
            if (handle != 0) c.Handles.Close(handle);
            FreeBuffer(c, profile);
            throw;
        }
    }

    [VirtualApi("sspicli.dll", "LsaGetLogonSessionData", ApiCategory.Security, "secur32.dll!LsaGetLogonSessionData")]
    private static ulong GetLogonSessionData(ApiCallContext c)
    {
        if (!c.Memory.IsReadable(c.Arg(0), 8) || !c.Memory.IsWritable(c.Arg(1), 8)) return NtStatus.AccessViolation;
        c.Write(c.Arg(1), 0UL);
        var id = c.Read<ulong>(c.Arg(0));
        if (!Sessions.GetOrCreateValue(c.Runtime).TryGetValue(id, out var session)) return NoSuchLogonSession;
        if (!c.Thread.EffectiveToken.IsSystem && c.Thread.EffectiveToken.AuthenticationId != id) return NtStatus.AccessDenied;

        var sid = LsaLookupApis.ParseSid(session.Token.User.Sid);
        var data = AllocateRecord(c, LogonSessionDataSize, sid, out _, (0x10, session.Token.User.Name),
            (0x20, session.Domain), (0x30, session.Package), (0x58, session.Domain),
            (0xB8, session.Profile), (0xC8, session.Profile));
        if (data == 0) return NtStatus.NoMemory;
        c.Write(data, (uint)LogonSessionDataSize);
        c.Write(data + 8, id);
        c.Write(data + 0x40, session.LogonType);
        c.Write(data + 0x44, session.Token.SessionId);
        c.Write(data + 0x48, data + LogonSessionDataSize);
        c.Write(data + 0x50, session.LogonTime);
        c.Write(data + 0x90, session.LogonTime);
        c.Write(data + 0xE8, long.MaxValue);
        c.Write(data + 0xF0, long.MaxValue);
        c.Write(data + 0x108, long.MaxValue);
        c.Write(c.Arg(1), data);
        return NtStatus.Success;
    }

    [VirtualApi("sspicli.dll", "LsaFreeReturnBuffer", ApiCategory.Security, "secur32.dll!LsaFreeReturnBuffer")]
    private static ulong FreeReturnBuffer(ApiCallContext c) => FreeBuffer(c, c.Arg(0));

    private static uint OpenConnection(ApiCallContext c, ulong output, bool trusted)
    {
        if (!c.Memory.IsWritable(output, 8)) return NtStatus.AccessViolation;
        using var connection = new LsaConnection(c.Process.Id, trusted);
        c.Write(output, c.Handles.Create(connection, 0));
        return NtStatus.Success;
    }

    private static LsaConnection? GetConnection(ApiCallContext c) =>
        c.Handles.TryGet(c.Arg(0), out var handle) && handle is LsaConnection connection && connection.Owner == c.Process.Id
            ? connection : null;

    private static bool TryReadPackageName(ApiCallContext c, ulong address, out string name)
    {
        name = "";
        if (!c.Memory.IsReadable(address, 16)) return false;
        var length = c.Read<ushort>(address);
        var text = c.Read<ulong>(address + 8);
        if (length is 0 or > 127 || c.Read<ushort>(address + 2) < length || !c.Memory.IsReadable(text, length)) return false;
        name = Encoding.ASCII.GetString(c.ReadBytes(text, length));
        return true;
    }

    private static bool TryReadLogonString(ApiCallContext c, ulong buffer, uint size, uint offset, out ulong text, out ushort length)
    {
        text = 0;
        length = c.Read<ushort>(buffer + offset);
        if (length == 0) return true;
        if ((length & 1) != 0 || length > c.Read<ushort>(buffer + offset + 2)) return false;
        var address = c.Read<ulong>(buffer + offset + 8);
        // The provider serializes offsets. The LSA client can also hand over the unpacked pointers.
        var start = address < buffer ? address : address - buffer;
        if (start < InteractiveLogonSize || start > size || length > size - start) return false;
        text = buffer + start;
        return true;
    }

    private static string ReadUnicode(ApiCallContext c, ulong address, ushort length) =>
        length == 0 ? "" : Encoding.Unicode.GetString(c.ReadBytes(address, length));

    private static uint ReadPassword(ApiCallContext c, ulong address, ushort length, out string password)
    {
        password = "";
        if (length == 0) return NtStatus.Success;
        if (c.Process.FindModuleByName("sechost.dll") is null)
        {
            var path = c.Process.FindLibraryPath("sechost.dll");
            if (path is null || c.Process.LoadManagedLibrary(path) is null) return NtStatus.DllNotFound;
        }

        var scratchSize = 8 + 2 * (length + 2);
        var status = c.Memory.TryAllocate(0, (ulong)scratchSize, MemoryProtection.ReadWrite,
            AllocationType.Commit | AllocationType.Reserve, out var scratch, out _, "LSA credential buffer");
        if (status != NtStatus.Success) return status;
        var bytes = new byte[length + 2];
        try
        {
            if (!c.Memory.TryRead(address, bytes.AsSpan(0, length))) return NtStatus.AccessViolation;
            var input = scratch + 8;
            c.WriteBytes(input, bytes);
            if (!c.TryInvokeGuestExport("sechost.dll", "CredIsProtectedW", [input, scratch], out var result, out var error) || result == 0)
            {
                c.Runtime.Trace.Warn($"LSA credential protection query failed: lastError={c.LastError}, error={error}", c.Process.Id, c.Thread.Id);
                return LogonFailure;
            }
            var protection = c.Read<uint>(scratch);
            if (protection == 0)
            {
                password = Encoding.Unicode.GetString(bytes, 0, length);
                return NtStatus.Success;
            }

            var characters = (uint)length / 2 + 1;
            var plaintext = input + length + 2;
            c.Write(scratch + 4, characters);
            // Older CredIsProtectedW maps system-protected blobs to user/trusted protection too.
            var flags = protection == 3 || c.Thread.EffectiveToken.IsSystem ? 3UL : 1UL;
            if (!c.TryInvokeGuestExport("sechost.dll", "CredUnprotectEx", [flags, input, (uint)length / 2, plaintext, scratch + 4],
                out result, out error) || result == 0)
            {
                c.Runtime.Trace.Warn($"LSA credential decryption failed: protection={protection}, flags={flags}, lastError={c.LastError}, error={error}", c.Process.Id, c.Thread.Id);
                return LogonFailure;
            }
            var count = c.Read<uint>(scratch + 4);
            if (count > characters) return LogonFailure;
            var size = (int)count * 2;
            if (!c.Memory.TryRead(plaintext, bytes.AsSpan(0, size))) return NtStatus.AccessViolation;
            if (size >= 2 && bytes[size - 2] == 0 && bytes[size - 1] == 0) size -= 2;
            password = Encoding.Unicode.GetString(bytes, 0, size);
            return NtStatus.Success;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
            c.Memory.TryWrite(scratch, new byte[scratchSize]);
            c.Memory.TryFree(scratch, 0, FreeType.Release);
        }
    }

    private static bool ReadLocalGroups(ApiCallContext c, ulong address, List<SecurityPrincipal> groups)
    {
        if (!c.Memory.IsReadable(address, 8)) return false;
        var count = c.Read<uint>(address);
        if (!c.Memory.IsReadable(address, 8 + (ulong)count * 16)) return false;
        for (var i = 0u; i < count; i++)
        {
            var entry = address + 8 + i * 16UL;
            var sid = LsaLookupApis.TryFormatSid(c, c.Read<ulong>(entry));
            if (sid is null) return false;
            if ((c.Read<uint>(entry + 8) & 0x14) == 4) groups.Add(new(sid, sid));
        }
        return true;
    }

    private static ulong AllocateRecord(ApiCallContext c, int header, byte[] sid, out uint size, params (int Offset, string Text)[] strings)
    {
        size = (uint)(header + sid.Length + strings.Sum(s => (s.Text.Length + 1) * sizeof(char)));
        if (c.Memory.TryAllocate(0, size, MemoryProtection.ReadWrite, AllocationType.Commit | AllocationType.Reserve,
            out var address, out _, "LSA return buffer") != NtStatus.Success) return 0;
        try
        {
            var next = address + (ulong)header;
            if (sid.Length != 0) c.WriteBytes(next, sid);
            next += (ulong)sid.Length;
            foreach (var (offset, value) in strings)
            {
                var text = Encoding.Unicode.GetBytes(value + '\0');
                c.Write(address + (ulong)offset, (ushort)(text.Length - 2));
                c.Write(address + (ulong)offset + 2, (ushort)text.Length);
                c.Write(address + (ulong)offset + 8, next);
                c.WriteBytes(next, text);
                next += (ulong)text.Length;
            }
            ReturnBuffers.GetOrCreateValue(c.Process)[address] = 0;
            return address;
        }
        catch
        {
            c.Memory.TryFree(address, 0, FreeType.Release);
            throw;
        }
    }

    private static uint FreeBuffer(ApiCallContext c, ulong address)
    {
        if (address == 0) return NtStatus.Success;
        var buffers = ReturnBuffers.GetOrCreateValue(c.Process);
        if (!buffers.TryRemove(address, out _)) return NtStatus.InvalidParameter;
        var status = c.Memory.TryFree(address, 0, FreeType.Release);
        if (status != NtStatus.Success) buffers.TryAdd(address, 0);
        return status;
    }
}
