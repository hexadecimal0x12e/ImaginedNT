using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Apis.System;

/// <summary>
/// <c>ntdll!ApiSetQueryApiSetPresence</c> answers "does this API set exist in the running system?" from
/// the loader's API set schema.
///
/// logoncontroller.dll (10.0.19041) gates its per-session user lookup on
/// <c>ext-ms-win-session-usertoken-l1-1-0</c>: <c>IsQueryActiveSessionPresent()</c> caches the answer
/// and <c>GetInSessionUserFromTS</c> returns <c>HRESULT_FROM_WIN32(ERROR_NOT_SUPPORTED)</c> when it is
/// false.  That status is what <c>WluirRequestCredentials</c> hands back to winlogon, which treats a
/// failed credentials request as "the user cancelled" (<c>LognUI_Cancel</c>) and loops through
/// Welcome again.  The real image answers from the host schema, which is not the schema the simulated
/// Windows ships, so the presence question is answered here explicitly: a session API set that the
/// simulator can serve reports present.
/// </summary>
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

        var hostPresent = (byte)0;
        var hostStatus = 0;
        var bufferPointer = IntPtr.Zero;
        try
        {
            bufferPointer = Marshal.StringToHGlobalUni(name);
            var unicode = new UnicodeString
            {
                Length = (ushort)(name.Length * 2),
                MaximumLength = (ushort)(name.Length * 2 + 2),
                Buffer = bufferPointer
            };
            hostStatus = ApiSetQueryApiSetPresence(ref unicode, out hostPresent);
        }
        catch (Exception ex)
        {
            c.Runtime.Trace.Warn($"ApiSetQueryApiSetPresence('{name}') host call failed: {ex.Message}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotImplemented;
        }
        finally
        {
            if (bufferPointer != IntPtr.Zero) Marshal.FreeHGlobal(bufferPointer);
        }

        // Managed API sets remain available even when absent from the host schema.
        var present = hostStatus >= 0 && hostPresent != 0;
        if (!present && (name.StartsWith("ext-ms-win-session-usertoken-", StringComparison.OrdinalIgnoreCase) ||
            name.Equals("ext-ms-win-core-stateseparationext-l1-1-0", StringComparison.OrdinalIgnoreCase)))
            present = true;
        if (name.Equals("ext-ms-win-core-winrt-remote-l1-1-0", StringComparison.OrdinalIgnoreCase))
            present = false;
        if (presentAddress != 0) c.Write(presentAddress, present ? (byte)1 : (byte)0);

        c.Runtime.Trace.Info($"ApiSetQueryApiSetPresence: api-set='{name}' -> hostStatus=0x{hostStatus:X8}, " +
            $"hostPresent={hostPresent}, answered={present}", c.Process.Id, c.Thread.Id);
        return unchecked((uint)hostStatus);
    }
}
