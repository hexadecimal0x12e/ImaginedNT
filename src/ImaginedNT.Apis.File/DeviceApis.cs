using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using static ImaginedNT.Apis.ApiHelpers;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static partial class FileApis
{
    private static readonly ConditionalWeakTable<ImaginedRuntime, byte[]> KsecKeys = new();

    private sealed class SecurityDeviceFile(string path) : FileObject
    {
        public override string Path => path;
        public override string Info => path;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override long Length => 0;
        public override bool CanRead => false;
        public override bool CanWrite => false;
        public override int Read(Span<byte> buffer) => throw new NotSupportedException();
        public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();
        public override void Flush() { }
    }

    private sealed class ConfigurationManagerFile : FileObject
    {
        internal const string DevicePath = @"\Device\DeviceApi\CMApi";
        public override string Path => DevicePath;
        public override string Info => DevicePath;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override long Length => 0;
        public override bool CanRead => false;
        public override bool CanWrite => false;
        public override int Read(Span<byte> buffer) => throw new NotSupportedException();
        public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();
        public override void Flush() { }
    }

    [VirtualApi("ntdll.dll", "NtDeviceIoControlFile", ApiCategory.File, "ntdll!ZwDeviceIoControlFile")]
    private static ulong NtDeviceIoControlFile(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(4), 16)) return NtStatus.AccessViolation;
        var access = (c.Arg32(5) >> 14) & 3;
        var status = c.Handles.TryGet(c.Arg(0), access, out var obj);
        if (status == NtStatus.Success)
        {
            if (obj is not FileObject) status = NtStatus.ObjectTypeMismatch;
            else if (c.Arg(2) != 0) status = NtStatus.NotSupported;
            else if ((c.Arg32(7) != 0 && !c.Memory.IsReadable(c.Arg(6), c.Arg32(7))) ||
                (c.Arg32(9) != 0 && !c.Memory.IsWritable(c.Arg(8), c.Arg32(9)))) status = NtStatus.AccessViolation;
            else if (obj is ConDrvFileObject conDrv)
            {
                status = conDrv.DeviceControl(c);
                if (status == NtStatus.Pending) return status;
                var information = status != NtStatus.Success ? 0UL : c.Arg32(5) switch
                {
                    0x00500006 or 0x00500016 => c.Memory.Read<ulong>(c.Arg(4) + 8),
                    0x00500023 => 4UL,
                    0x00500027 or 0x0050003B => 8UL,
                    _ => 0UL
                };
                WriteNtStatus(c, c.Arg(4), status, information);
                return status;
            }
            else if (obj is SecurityDeviceFile device && device.Path.Equals(@"\Device\KsecDD", StringComparison.OrdinalIgnoreCase) &&
                c.Arg32(5) is 0x0039000E or 0x00390012 or 0x00390016 or 0x0039001A or 0x0039001E or 0x00390022 or
                    0x0039007A or 0x0039007E)
            {
                status = ProtectKsecMemory(c);
                WriteNtStatus(c, c.Arg(4), status, status == NtStatus.Success ? c.Arg32(9) : 0);
                return status;
            }
            else if (obj is SecurityDeviceFile { Path: @"\Device\KsecDD" } && c.Arg32(5) == 0x00398000)
            {
                if (c.Arg32(9) < 4) status = NtStatus.BufferTooSmall;
                else
                {
                    c.Write(c.Arg(8), 0u);
                    WriteNtStatus(c, c.Arg(4), NtStatus.Success, 4);
                    return NtStatus.Success;
                }
            }
            else if (obj is SecurityDeviceFile { Path: @"\Device\KsecDD" } && c.Arg32(5) == 0x00390400)
            {
                // KsecDD IPC.  The request starts with the KSEC signature 0x1A2B3C4D and an
                // operation code; bcrypt!KsecInitialize probes it during DllMain while the
                // loader brings up bcrypt for LSASS/SAM.  A successful initialize reply lets
                // the user-mode CNG provider finish loading; other operations stay explicit.
                var input = c.Arg32(7) is > 0 and <= 0x1000 ? c.ReadBytes(c.Arg(6), (int)c.Arg32(7)) : [];
                var command = input.Length >= 8
                    ? System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(input.AsSpan(4)) : 0;
                var outputLength = (int)Math.Min(c.Arg32(9), 0x1000);
                if (command == 0x10500)
                {
                    if (outputLength < 4) status = NtStatus.BufferTooSmall;
                    else
                    {
                        var output = new byte[outputLength];
                        System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(output, 1);
                        c.WriteBytes(c.Arg(8), output);
                        WriteNtStatus(c, c.Arg(4), NtStatus.Success, (uint)outputLength);
                        c.Runtime.Trace.Info($"KsecDD initialize probe accepted: command=0x{command:X}", c.Process.Id, c.Thread.Id);
                        return NtStatus.Success;
                    }
                }
                else if (command == 0x20000 && input.Length > 0x30)
                {
                    // BCryptOpenAlgorithmProvider asks KsecDD which providers implement an
                    // algorithm.  KsecDD answers from the kernel copy of
                    // HKLM\SYSTEM\CurrentControlSet\Control\Cryptography\Providers; the
                    // simulator answers with the built-in Microsoft Primitive Provider, whose
                    // user-mode half is bcryptPrimitives.dll (mapped like any other guest image).
                    var algorithm = ReadKsecString(input, 0x30);
                    var reply = BuildAlgorithmProviderReply(algorithm);
                    if (outputLength < reply.Length) status = NtStatus.BufferTooSmall;
                    else
                    {
                        c.WriteBytes(c.Arg(8), reply);
                        WriteNtStatus(c, c.Arg(4), NtStatus.Success, (uint)reply.Length);
                        c.Runtime.Trace.Info($"KsecDD algorithm provider query: algorithm='{algorithm}', reply={reply.Length} bytes", c.Process.Id, c.Thread.Id);
                        return NtStatus.Success;
                    }
                }
                else
                {
                    status = NtStatus.InvalidDeviceRequest;
                    var names = input.Length > 0x30
                        ? new string(System.Text.Encoding.Unicode.GetString(input.AsSpan(0x30))
                            .Where(ch => ch >= 0x20 && ch < 0x7F).ToArray())
                        : "";
                    c.Runtime.Trace.Warn($"KsecDD IPC unsupported: command=0x{command:X}, input={c.Arg32(7)}, output={c.Arg32(9)}, caller=0x{c.ReturnAddress:X16}, names='{names}', bytes={Convert.ToHexString(input.AsSpan(0, Math.Min(input.Length, 96)))}", c.Process.Id, c.Thread.Id);
                }
            }
            else if (obj is SecurityDeviceFile { Path: @"\Device\CNG" } && c.Arg32(5) == 0x00390008)
            {
                if (c.Arg32(9) < 48) status = NtStatus.BufferTooSmall;
                else
                {
                    c.WriteBytes(c.Arg(8), new byte[48]);
                    WriteNtStatus(c, c.Arg(4), NtStatus.Success, 48);
                    return NtStatus.Success;
                }
            }
            else
            {
                status = NtStatus.InvalidDeviceRequest;
                c.Runtime.Trace.Warn($"device control unsupported: path={(obj as FileObject)?.Path}, ioctl=0x{c.Arg32(5):X8}, input={c.Arg32(7)}, output={c.Arg32(9)}", c.Process.Id, c.Thread.Id);
            }
        }
        WriteNtStatus(c, c.Arg(4), status);
        return status;
    }

    private static uint ProtectKsecMemory(ApiCallContext c)
    {
        var inputLength = c.Arg32(7);
        var outputLength = c.Arg32(9);
        if (inputLength > outputLength) return NtStatus.BufferTooSmall;
        if (outputLength > int.MaxValue || (outputLength & 7) != 0) return NtStatus.InvalidParameter;
        if (outputLength == 0) return NtStatus.Success;

        var control = c.Arg32(5);
        var operation = control >= 0x0039007A ? 6 + (control - 0x0039007A) / 4 : (control - 0x0039000E) / 4;
        var decrypt = (operation & 1) != 0;
        var scope = operation / 2; // Same process, cross process, same logon, or for SYSTEM.
        if (scope == 3 && decrypt && !c.Thread.EffectiveToken.IsSystem) return NtStatus.AccessDenied;
        var identity = scope switch
        {
            0 => ((ulong)c.Process.Id << 32) | c.Process.Cookie,
            2 => c.Thread.EffectiveToken.AuthenticationId,
            _ => 0UL
        };
        Span<byte> keyContext = stackalloc byte[9];
        keyContext[0] = (byte)scope;
        BinaryPrimitives.WriteUInt64LittleEndian(keyContext[1..], identity);
        Span<byte> keyMaterial = stackalloc byte[32];
        var input = new byte[(int)outputLength];
        byte[]? output = null;
        byte[]? cipherKey = null;
        try
        {
            if (inputLength != 0 && !c.Memory.TryRead(c.Arg(6), input.AsSpan(0, (int)inputLength)))
                return NtStatus.AccessViolation;
            HMACSHA256.HashData(KsecKeys.GetValue(c.Runtime, _ => RandomNumberGenerator.GetBytes(32)), keyContext, keyMaterial);
            using SymmetricAlgorithm cipher = (outputLength & 15) == 0 ? Aes.Create() : TripleDES.Create();
            cipherKey = keyMaterial[..(cipher.KeySize / 8)].ToArray();
            cipher.Key = cipherKey;
            Span<byte> iv = stackalloc byte[16];
            iv.Clear();
            iv = iv[..(cipher.BlockSize / 8)];
            output = decrypt
                ? cipher.DecryptCbc(input, iv, PaddingMode.None)
                : cipher.EncryptCbc(input, iv, PaddingMode.None);
            return c.Memory.TryWrite(c.Arg(8), output) ? NtStatus.Success : NtStatus.AccessViolation;
        }
        catch (CryptographicException ex)
        {
            c.Runtime.Trace.Warn($"KsecDD memory protection failed: {ex.Message}", c.Process.Id, c.Thread.Id);
            return NtStatus.InvalidParameter;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(keyMaterial);
            if (cipherKey is not null) CryptographicOperations.ZeroMemory(cipherKey);
            if (output is not null) CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>Read one NUL-terminated UTF-16 string from a KsecDD IPC request.</summary>
    private static string ReadKsecString(byte[] buffer, int offset)
    {
        if (offset < 0 || offset >= buffer.Length) return "";
        var end = offset;
        while (end + 1 < buffer.Length && (buffer[end] | buffer[end + 1]) != 0) end += 2;
        return System.Text.Encoding.Unicode.GetString(buffer, offset, end - offset);
    }

    /// <summary>
    /// Reply to the KsecDD "query algorithm providers" operation (0x00020000) that
    /// bcrypt!BCryptOpenAlgorithmProvider issues.  The layout was captured from a live kernel
    /// (same IOCTL, 64-bit Windows): a provider count, an array of offsets to provider entries,
    /// and per entry the algorithm name, the provider name, an optional property list and the
    /// user-mode provider DLL that implements the algorithm.  All pointers are offsets from the
    /// start of the reply buffer.  Ciphers carry a "KeyLength" property; hashes carry none.
    /// </summary>
    private static byte[] BuildAlgorithmProviderReply(string algorithm)
    {
        var (version, keyLength) = ClassifyAlgorithm(algorithm);
        var algorithmBytes = System.Text.Encoding.Unicode.GetBytes(algorithm + "\0");
        var providerBytes = System.Text.Encoding.Unicode.GetBytes("Microsoft Primitive Provider\0");
        var dllBytes = System.Text.Encoding.Unicode.GetBytes("bcryptprimitives.dll\0");
        var propertyBytes = keyLength is null ? [] : System.Text.Encoding.Unicode.GetBytes("KeyLength\0");

        const int entryOffset = 0x18;
        const int entrySize = 0x38;
        var algorithmOffset = entryOffset + entrySize;
        var providerOffset = Align8(algorithmOffset + algorithmBytes.Length);
        var propertyArrayOffset = Align8(providerOffset + providerBytes.Length);
        var recordOffset = propertyArrayOffset + (keyLength is null ? 0 : 8);
        var propertyNameOffset = recordOffset + (keyLength is null ? 0 : 0x18);
        var valueOffset = Align8(propertyNameOffset + propertyBytes.Length);
        var implementationOffset = Align8(valueOffset + (keyLength is null ? 0 : 4));
        var dllOffset = implementationOffset + 0x10;
        var total = Align8(dllOffset + dllBytes.Length);

        var buffer = new byte[Math.Max(total, 0x100)];
        void WriteU32(int offset, uint value) => System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(offset), value);
        void WriteU64(int offset, ulong value) => System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(offset), value);

        WriteU32(0x00, 1);                              // provider count
        WriteU32(0x04, 0x00020000);                     // operation code echoed by the kernel
        WriteU64(0x08, 0x10);                           // array of relative entry offsets
        WriteU64(0x10, entryOffset);
        WriteU32(entryOffset + 0x00, version);          // algorithm class reported by the kernel
        WriteU64(entryOffset + 0x08, (ulong)algorithmOffset);
        WriteU64(entryOffset + 0x10, (ulong)providerOffset);
        WriteU32(entryOffset + 0x18, keyLength is null ? 0u : 1u);   // property count
        WriteU64(entryOffset + 0x20, keyLength is null ? ulong.MaxValue : (ulong)propertyArrayOffset);
        WriteU64(entryOffset + 0x28, (ulong)implementationOffset);
        WriteU64(entryOffset + 0x30, ulong.MaxValue);
        algorithmBytes.CopyTo(buffer.AsSpan(algorithmOffset));
        providerBytes.CopyTo(buffer.AsSpan(providerOffset));
        if (keyLength is not null)
        {
            // { nameOffset, valueLength, valueOffset } — the router validates and rebases these.
            WriteU64(propertyArrayOffset, (ulong)recordOffset);
            WriteU64(recordOffset + 0x00, (ulong)propertyNameOffset);
            WriteU32(recordOffset + 0x08, 4);
            WriteU64(recordOffset + 0x10, (ulong)valueOffset);
            WriteU32(valueOffset, (uint)keyLength.Value);
            propertyBytes.CopyTo(buffer.AsSpan(propertyNameOffset));
        }
        WriteU64(implementationOffset + 0x00, (ulong)dllOffset);
        WriteU64(implementationOffset + 0x08, 1);
        dllBytes.CopyTo(buffer.AsSpan(dllOffset));
        return buffer.AsSpan(0, total).ToArray();
    }

    private static int Align8(int value) => (value + 7) & ~7;

    /// <summary>
    /// Algorithm class and default key length the kernel reports for an algorithm.  The class
    /// (the entry version bcrypt reads) decides which provider interface the router requests:
    /// 1 = cipher, 2 = hash/MAC, 4 = asymmetric, 7 = key derivation function.
    /// </summary>
    private static (uint Version, int? KeyLength) ClassifyAlgorithm(string algorithm)
    {
        var name = algorithm.ToUpperInvariant();
        if (name.StartsWith("SP800_", StringComparison.Ordinal) ||
            name is "PBKDF2" or "CAPI_KDF" or "HKDF" or "TLS_PRF" || name.EndsWith("_KDF", StringComparison.Ordinal))
            return (7, null);
        if (name.StartsWith("ECDH_", StringComparison.Ordinal) || name.StartsWith("ECDSA_", StringComparison.Ordinal))
            return (4u, name.EndsWith("_P384", StringComparison.Ordinal) ? 384
                : name.EndsWith("_P521", StringComparison.Ordinal) ? 521 : 256);
        if (name.StartsWith("SHA", StringComparison.Ordinal) || name.StartsWith("MD", StringComparison.Ordinal) ||
            name.Contains("HMAC", StringComparison.Ordinal) || name.Contains("GMAC", StringComparison.Ordinal) ||
            name.Contains("CMAC", StringComparison.Ordinal))
            return (2, null);
        return (1u, name switch
        {
            "AES" => 128,
            "3DES" or "3DES_112" => 168,
            "DES" => 56,
            "RSA" => 1024,
            _ => null
        });
    }
}
