using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Apis.System;

internal static class ApiSetApis
{
    [StructLayout(LayoutKind.Sequential)]
    private struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [DllImport("ntdll.dll", ExactSpelling = true)]
    private static extern int ApiSetQueryApiSetPresence(ref UnicodeString name, out byte present);

    [VirtualApi("ntdll.dll", "ApiSetQueryApiSetPresence", ApiCategory.System)]
    [VirtualApi("api-ms-win-core-apiquery-l1-1-0.dll", "ApiSetQueryApiSetPresence", ApiCategory.System)]
    private static ulong QueryPresence(ApiCallContext c)
    {
        var nameAddress = c.Arg(0);
        var presentAddress = c.Arg(1);
        var name = string.Empty;
        try
        {
            if (nameAddress != 0)
            {
                var length = c.Read<ushort>(nameAddress);
                var buffer = c.Read<ulong>(nameAddress + 8);
                if (length > 0 && buffer != 0) name = c.Memory.ReadUnicodeString(buffer);
            }
        }
        catch (Exception ex)
        {
            c.Runtime.Trace.Warn($"ApiSetQueryApiSetPresence: cannot read the name: {ex.Message}", c.Process.Id, c.Thread.Id);
        }

        var status = 0;
        var schemaPresent = (byte)0;
        var bufferPointer = IntPtr.Zero;
        try
        {
            if (c.Runtime.Installation is { } installation)
            {
                // Feature checks must use the same guest schema as import resolution.
                schemaPresent = string.Equals(installation.Resolve(name, c.Process.ImagePath), name,
                    StringComparison.OrdinalIgnoreCase) ? (byte)0 : (byte)1;
            }
            else
            {
                bufferPointer = Marshal.StringToHGlobalUni(name);
                var unicode = new UnicodeString
                {
                    Length = (ushort)(name.Length * 2),
                    MaximumLength = (ushort)(name.Length * 2 + 2),
                    Buffer = bufferPointer
                };
                status = ApiSetQueryApiSetPresence(ref unicode, out schemaPresent);
            }
        }
        catch (Exception ex)
        {
            c.Runtime.Trace.Warn($"ApiSetQueryApiSetPresence('{name}') query failed: {ex.Message}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        finally
        {
            if (bufferPointer != IntPtr.Zero) Marshal.FreeHGlobal(bufferPointer);
        }

        // Preserve managed contracts and the unsupported remote WinRT exclusion.
        var present = status >= 0 && schemaPresent != 0;
        if (!present && (name.StartsWith("ext-ms-win-session-usertoken-", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("ext-ms-win-core-stateseparationext-l1-1-0", StringComparison.OrdinalIgnoreCase)))
            present = true;
        if (name.Equals("ext-ms-win-core-winrt-remote-l1-1-0", StringComparison.OrdinalIgnoreCase))
            present = false;
        if (presentAddress != 0) c.Write(presentAddress, present ? (byte)1 : (byte)0);

        c.Runtime.Trace.Info($"ApiSetQueryApiSetPresence: api-set='{name}', guestSchema={c.Runtime.Installation is not null}, " +
            $"status=0x{status:X8}, present={present}", c.Process.Id, c.Thread.Id);
        return unchecked((uint)status);
    }
}
