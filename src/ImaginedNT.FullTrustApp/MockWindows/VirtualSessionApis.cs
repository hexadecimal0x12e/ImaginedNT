using System.Runtime.CompilerServices;
using System.Text;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal static class VirtualSessionApis
{
    internal const string Module = "imagined.session.dll";
    internal static readonly ConditionalWeakTable<ImaginedRuntime, VirtualWindowsSystem> Systems = new();

    private static string ReadString(RegistryKeyData? key, string name)
    {
        if (key is null || !key.Values.TryGetValue(name, out var value) || value.Type is not (1 or 2) || (value.Data.Length & 1) != 0) return "";
        return Encoding.Unicode.GetString(value.Data).TrimEnd('\0');
    }

    internal static bool TryGetWindowsAutoLogon(ImaginedRuntime runtime, uint sessionId, out string user,
        out string password, out string domain)
    {
        user = password = domain = "";
        if (runtime.Installation is null || runtime.ActiveConsoleSessionId != sessionId) return false;
        var store = RegistryStore.Get(runtime, runtime.Installation.Root);
        var found = false;
        var autoUser = "";
        var autoPassword = "";
        var autoDomain = "";
        lock (store.Gate)
        {
            var key = RegistryStore.Find(store.Root(0x80000002), @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
            if (ReadString(key, "AutoAdminLogon") == "1")
            {
                autoUser = ReadString(key, "DefaultUserName");
                autoPassword = ReadString(key, "DefaultPassword");
                autoDomain = ReadString(key, "DefaultDomainName");
                found = autoUser.Length > 0;
                if (found && key!.Values.TryGetValue("AutoLogonCount", out var value) && value.Type == 4 && value.Data.Length == 4)
                {
                    var count = BitConverter.ToUInt32(value.Data);
                    if (count == 1) store.SetValue(key, "AutoAdminLogon", 1, Encoding.Unicode.GetBytes("0\0"));
                    else if (count > 1) store.SetValue(key, "AutoLogonCount", 4, BitConverter.GetBytes(count - 1));
                }
            }
        }
        if (!found) return false;
        user = autoUser;
        password = autoPassword;
        domain = autoDomain;
        return true;
    }

    private static ulong GetAutomaticLogonCredentials(ApiCallContext c)
    {
        if (c.Runtime.Installation is null || c.Runtime.ActiveConsoleSessionId != c.Process.SessionId) return 0;
        if (!TryGetWindowsAutoLogon(c.Runtime, c.Process.SessionId, out var user, out var password, out var domain)) return 0;
        c.WriteBytes(c.Arg(0), Encoding.Unicode.GetBytes(user + "\0"));
        c.WriteBytes(c.Arg(1), Encoding.Unicode.GetBytes(password + "\0"));
        c.WriteBytes(c.Arg(2), Encoding.Unicode.GetBytes(domain + "\0"));
        c.Runtime.Trace.Info($"automatic logon credentials supplied: user={user}, session={c.Process.SessionId}", c.Process.Id);
        return 1;
    }

    [VirtualApi(Module, "GetAutomaticLogonCredentials", ApiCategory.Security)]
    private static ulong AutoLogonCredentials(ApiCallContext c) => GetAutomaticLogonCredentials(c);

    [VirtualApi(Module, "CsrInitializeSession", ApiCategory.Process)]
    private static ulong CsrInitializeSession(ApiCallContext c)
    {
        if (!Systems.TryGetValue(c.Runtime, out _) || !c.Process.IsImaginedProcess ||
            !Path.GetFileName(c.Process.ImagePath).Equals("csrss.exe", StringComparison.OrdinalIgnoreCase)) return 0;
        c.ObjectManager.EnsureDirectory($@"\Sessions\{c.Process.SessionId}\Windows\Subsystems\Windows");
        c.Runtime.Csr.Initialize(c.Process);
        return 1;
    }

    internal static ulong Call(ImaginedProcessContext c, string module, string name, params ulong[] args)
    {
        if (!c.Runtime.Apis.TryGet(module, name, out var api) || api is null)
            throw new InvalidOperationException($"缺少虚拟 API：{module}!{name}");
        var result = api.Handler(new ApiCallContext(c.Process, c.Thread, module, name, 0, 0, args));
        c.Runtime.Trace.Emit(TraceKind.Api, $"{module}!{name} => 0x{result:X}", c.Process.Id, c.Thread.Id);
        return result;
    }

    internal static ulong CallWithName(ImaginedProcessContext c, string module, string name, string value, params ulong[] args)
    {
        var bytes = Encoding.Unicode.GetBytes(value + '\0');
        var address = c.Heap.Allocate((ulong)bytes.Length);
        if (address == 0) throw new OutOfMemoryException();
        try
        {
            c.Memory.WriteBytes(address, bytes);
            return Call(c, module, name, [address, .. args]);
        }
        finally { c.Heap.Free(address); }
    }

    /// <summary>
    /// Connects this CSRSS to the Local Session Manager's winstation API port
    /// (<c>\SmSsWinStationApiPort</c>), mirroring winsrvext!ConnectToTerminalServer.  LSM treats
    /// this connection as the session's CSRSS becoming available, which is what advances the
    /// session state that <c>RpcWaitForSessionState</c> waits for.  Returns the connected port
    /// handle, or 0 when the session manager has not created its port yet.
    /// </summary>
    /// <summary>
    /// The console's terminal is "connected" by the harness, so report the wait as satisfied
    /// instead of driving the real LSM RPC (which times out and makes winlogon tear the session
    /// down before it starts LogonUI).
    /// </summary>
    /// <summary>
    /// Experimental: report the DWM session process as created.  The real dwminit path starts
    /// dwm.exe with the Window Manager token and waits for the composition port; the simulator
    /// has no DWM service, so this lets winlogon continue to the logon state machine.
    /// </summary>
    [VirtualApi("ext-ms-win-composition-init-l1-1-0.dll", "DwmpCreateSessionProcess", ApiCategory.Gui)]
    [VirtualApi("dwminit.dll", "DwmpCreateSessionProcess", ApiCategory.Gui)]
    private static ulong DwmpCreateSessionProcess(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"DwmpCreateSessionProcess -> S_OK (virtual composition session {c.Process.SessionId})",
            c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("ext-ms-win-composition-init-l1-1-0.dll", "DwmpTerminateSessionProcess", ApiCategory.Gui)]
    [VirtualApi("dwminit.dll", "DwmpTerminateSessionProcess", ApiCategory.Gui)]
    private static ulong DwmpTerminateSessionProcess(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"DwmpTerminateSessionProcess (virtual composition session {c.Process.SessionId})",
            c.Process.Id, c.Thread.Id);
        return 0;
    }
    /// <summary>
    /// <c>winlogon!WLGeneric_Start_Execute</c> (the first state machine action) asks winsta whether the
    /// console session may proceed.  The real winsta call has no server in the simulator and returns
    /// an error, and winlogon then treats that error as fatal: it formats it with
    /// <c>MyFormatMessage</c> and blocks in <c>WlDisplayMessage</c>, so the state machine never sees
    /// the <c>Action_Succeeded</c> signal.  Reporting success (0) lets the logon flow continue.
    /// </summary>
    [VirtualApi("winsta.dll", "WinStationIsSessionPermitted", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-0.dll", "WinStationIsSessionPermitted", ApiCategory.Process)]
    private static ulong WinStationIsSessionPermitted(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"winsta!WinStationIsSessionPermitted -> 0 (virtual console session {c.Process.SessionId} permitted)",
            c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("winsta.dll", "WinStationNegotiateSession", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-0.dll", "WinStationNegotiateSession", ApiCategory.Process)]
    private static ulong WinStationNegotiateSession(ApiCallContext c)
    {
        if (!Systems.TryGetValue(c.Runtime, out _) || c.Runtime.ActiveConsoleSessionId != c.Process.SessionId)
            return 50; // ERROR_NOT_SUPPORTED
        if (!c.Memory.IsWritable(c.Arg(2), 4) || !c.Memory.IsWritable(c.Arg(3), 4) ||
            !c.Memory.IsWritable(c.Arg(4), 8) || !c.Memory.IsWritable(c.Arg(5), 4))
            return 87; // ERROR_INVALID_PARAMETER

        // Select a new logon in the current console session with no reconnect candidates.
        c.Write(c.Arg(2), 1u);
        c.Write(c.Arg(3), 0u);
        c.Write(c.Arg(4), 0UL);
        c.Write(c.Arg(5), 0u);
        c.Runtime.Trace.Info($"winsta!WinStationNegotiateSession: local logon in session {c.Process.SessionId}",
            c.Process.Id, c.Thread.Id);
        return 0;
    }

    [VirtualApi("winsta.dll", "WinStationGetConnectionProperty", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-0.dll", "WinStationGetConnectionProperty", ApiCategory.Process)]
    private static ulong WinStationGetConnectionProperty(ApiCallContext c)
    {
        // This image's credentials action queries the remote logon timeout at this call site.
        if (c.Runtime.ActiveConsoleSessionId != c.Process.SessionId ||
            c.Process.FindModuleByName("winlogon.exe") is not { } image ||
            c.ReturnAddress - image.BaseAddress != 0x1B81B)
        {
            c.SetLastError(50);
            return 0;
        }
        if (!c.Memory.IsWritable(c.Arg(2), 8))
        {
            c.SetLastError(87);
            return 0;
        }
        var value = c.Process.Heap.Allocate(16);
        if (value == 0)
        {
            c.SetLastError(8);
            return 0;
        }
        c.WriteBytes(value, new byte[16]);
        c.Write(value, (ushort)1);
        c.Write(value + 8, uint.MaxValue);
        c.Write(c.Arg(2), value);
        c.Runtime.Trace.Info("winsta!WinStationGetConnectionProperty: local console logon has no remote timeout", c.Process.Id, c.Thread.Id);
        return 1;
    }

    [VirtualApi("winsta.dll", "WinStationFreePropertyValue", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-0.dll", "WinStationFreePropertyValue", ApiCategory.Process)]
    private static ulong WinStationFreePropertyValue(ApiCallContext c)
    {
        if (c.Arg(0) != 0) c.Process.Heap.Free(c.Arg(0));
        return 0;
    }

    [VirtualApi("winsta.dll", "WinStationIsBoundToCacheTerminal", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-3.dll", "WinStationIsBoundToCacheTerminal", ApiCategory.Process)]
    private static ulong WinStationIsBoundToCacheTerminal(ApiCallContext c)
    {
        c.Write(c.Arg(0), (byte)0);
        return 0;
    }

    [VirtualApi("winsta.dll", "WinStationGetRestrictedLogonInfo", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-0.dll", "WinStationGetRestrictedLogonInfo", ApiCategory.Process)]
    private static ulong WinStationGetRestrictedLogonInfo(ApiCallContext c)
    {
        // The virtual session has no restricted credentials supplied by Terminal Services.
        c.Write(c.Arg(0), 0u);
        c.Write(c.Arg(1), 0UL);
        c.Runtime.Trace.Info("winsta!WinStationGetRestrictedLogonInfo: unrestricted interactive logon", c.Process.Id, c.Thread.Id);
        return 0;
    }

    /// <summary>
    /// winlogon queries <c>WinStationQueryInformationW(NULL, -1, 8, buf, 0x4C0, &amp;len)</c> to detect the
    /// "connect and lock desktop" state.  Class 8 has no answer here, and answering "wrong" sends the
    /// Start action down the disconnected/failed path, so fail the query like an unsupported class.
    /// </summary>
    [VirtualApi("winsta.dll", "WinStationQueryInformationW", ApiCategory.Process)]
    [VirtualApi("ext-ms-win-session-winsta-l1-1-0.dll", "WinStationQueryInformationW", ApiCategory.Process)]
    private static ulong WinStationQueryInformation(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"winsta!WinStationQueryInformationW(server=0x{c.Arg(0):X}, session={unchecked((int)c.Arg32(1))}, " +
            $"class={c.Arg32(2)}, buffer=0x{c.Arg(3):X}, length=0x{c.Arg(4):X}) -> FALSE (virtual session)",
            c.Process.Id, c.Thread.Id);
        return 0;
    }

    /// <summary>
    /// <c>winsta!WinStationRegisterConsoleNotification</c> asks the session manager to notify a window
    /// about console sessions.  The real implementation makes an SM API request the virtual image
    /// never answers, so LogonUI's logon UI waited forever for the console-connect notification.
    /// Accept the registration and deliver one console-connect notification to the registered
    /// window (<c>WM_WTSSESSION_CHANGE</c> / <c>WTS_CONSOLE_CONNECT</c>).
    /// </summary>
    [VirtualApi("winsta.dll", "WinStationRegisterConsoleNotification", ApiCategory.Process)]
    [VirtualApi("winsta.dll", "_WinStationRegisterConsoleNotification", ApiCategory.Process)]
    private static ulong WinStationRegisterConsoleNotification(ApiCallContext c)
    {
        var window = c.Arg(1);
        c.Runtime.Trace.Info($"winsta!WinStationRegisterConsoleNotification(hwnd=0x{window:X}, flags=0x{c.Arg32(2):X}) -> TRUE " +
            $"(virtual console session {c.Process.SessionId})", c.Process.Id, c.Thread.Id);
        if (window != 0)
        {
            // WM_WTSSESSION_CHANGE = 0x02B1, WTS_CONSOLE_CONNECT = 1: the documented "a console
            // session was connected" notification.  LogonUI's worker window uses it to enter its
            // logon UI state machine.
            try { Invoke(c, "user32.dll", "PostMessageW", [window, 0x02B1, 1, 0]); }
            catch (InvalidOperationException) { }
        }
        return 1;
    }

    [VirtualApi("winsta.dll", "WinStationUnRegisterConsoleNotification", ApiCategory.Process)]
    [VirtualApi("winsta.dll", "_WinStationUnRegisterConsoleNotification", ApiCategory.Process)]
    private static ulong WinStationUnRegisterConsoleNotification(ApiCallContext c)
    {
        c.Runtime.Trace.Info("winsta!WinStationUnRegisterConsoleNotification -> TRUE", c.Process.Id, c.Thread.Id);
        return 1;
    }
    [VirtualApi(Module, "CsrConnectTerminalServer", ApiCategory.Process)]
    private static ulong CsrConnectTerminalServer(ApiCallContext c)
    {
        const string portName = @"\SmSsWinStationApiPort";
        if (!c.Runtime.IsSessionCsrReady(c.Process.SessionId)) return 0;
        var nameBytes = Encoding.Unicode.GetBytes(portName);
        var heap = c.Process.Heap;
        var nameAddress = heap.Allocate((ulong)nameBytes.Length);
        var unicodeAddress = heap.Allocate(16);
        var messageAddress = heap.Allocate(0x38);
        var lengthAddress = heap.Allocate(8);
        var handleAddress = heap.Allocate(8);
        var attributesAddress = heap.Allocate(0x48);
        if (nameAddress == 0 || unicodeAddress == 0 || messageAddress == 0 || lengthAddress == 0 ||
            handleAddress == 0 || attributesAddress == 0)
            return 0;
        try
        {
            c.Memory.WriteBytes(nameAddress, nameBytes);
            c.Memory.Write(unicodeAddress, (ushort)nameBytes.Length);
            c.Memory.Write(unicodeAddress + 2, (ushort)(nameBytes.Length + 2));
            c.Memory.Write(unicodeAddress + 8, nameAddress);
            // winsrvext passes an _ALPC_PORT_ATTRIBUTES with MaxMessageLength 0x4070 and the
            // connection request carries the 0x20000 connect flag; without them the 0x4070-byte
            // winstation messages are rejected by the host ALPC port.
            var attributes = new byte[0x48];
            BitConverter.TryWriteBytes(attributes.AsSpan(0x08), 2u);
            BitConverter.TryWriteBytes(attributes.AsSpan(0x0C), (ushort)0x0101);
            BitConverter.TryWriteBytes(attributes.AsSpan(0x10), 0x4070UL);
            BitConverter.TryWriteBytes(attributes.AsSpan(0x20), 0x80E00UL);
            c.Memory.WriteBytes(attributesAddress, attributes);
            // winsrvext builds this exact 0x38-byte LPC connection request: DataLength 0x10,
            // TotalLength 0x38, message type 0xA (LPC_CONNECTION_REQUEST).
            var message = new byte[0x38];
            BitConverter.TryWriteBytes(message.AsSpan(0), (ushort)0x10);
            BitConverter.TryWriteBytes(message.AsSpan(2), (ushort)0x38);
            BitConverter.TryWriteBytes(message.AsSpan(4), (ushort)0x0A);
            // The kernel normally fills PORT_MESSAGE.ClientId for a connection request; provide the
            // host-side identity so the runtime can map it back to this virtual process/thread.
            BitConverter.TryWriteBytes(message.AsSpan(8), (ulong)Environment.ProcessId);
            BitConverter.TryWriteBytes(message.AsSpan(16), (ulong)GetCurrentThreadId());
            // LSM validates the connection data word (PORT_MESSAGE data starts at 0x28).
            BitConverter.TryWriteBytes(message.AsSpan(0x28), 1UL);
            c.Memory.WriteBytes(messageAddress, message);
            c.Memory.Write(lengthAddress, (ulong)message.Length);
            c.Memory.Write(handleAddress, 0UL);
            var status = Invoke(c, "ntdll.dll", "NtAlpcConnectPort",
                [handleAddress, unicodeAddress, 0, attributesAddress, 0x20000, 0, messageAddress, lengthAddress, 0, 0, 0]);
            var handle = c.Memory.Read<ulong>(handleAddress);
            c.Runtime.Trace.Info($"csrss winstation connect: session={c.Process.SessionId}, status=0x{status:X8}, handle=0x{handle:X}",
                c.Process.Id, c.Thread.Id);
            return status == 0 ? handle : 0;
        }
        finally
        {
            heap.Free(nameAddress);
            heap.Free(unicodeAddress);
            heap.Free(messageAddress);
            heap.Free(lengthAddress);
            heap.Free(handleAddress);
            heap.Free(attributesAddress);
        }
    }

    /// <summary>
    /// Consumes the LPC connection reply (PORT_MESSAGE type 0xB) that the kernel delivers when the
    /// server accepts the connection.  The CSR notification must not be sent before the connection
    /// is fully established: a message sent while the connection is still pending is queued on the
    /// listener instead of the accepted communication port, which is exactly what LSM's per-session
    /// CSR pipe never sees.
    /// </summary>
    [VirtualApi(Module, "CsrWaitConnectionReply", ApiCategory.Process)]
    private static ulong CsrWaitConnectionReply(ApiCallContext c)
    {
        var heap = c.Process.Heap;
        var buffer = heap.Allocate(0x100);
        var length = heap.Allocate(8);
        var timeoutAddress = heap.Allocate(8);
        if (buffer == 0 || length == 0 || timeoutAddress == 0) return 0;
        try
        {
            c.Memory.Write(length, 0x100UL);
            const long timeout = -200_000; // 20 ms in 100 ns units
            for (var i = 0; i < 8; i++) c.Memory.Write(timeoutAddress + (ulong)i, (byte)((timeout >> (8 * i)) & 0xFF));
            var status = Invoke(c, "ntdll.dll", "NtAlpcSendWaitReceivePort",
                [c.Arg(0), 0, 0, 0, buffer, length, 0, timeoutAddress]);
            var type = -1;
            if (status == 0)
            {
                var header = c.Memory.ReadBytes(buffer, 40);
                type = BitConverter.ToUInt16(header, 4) & 0xFFF;
            }
            c.Runtime.Trace.Info($"csrss winstation connection reply: session={c.Process.SessionId}, status=0x{status:X8}, type={type}",
                c.Process.Id, c.Thread.Id);
            return status == 0 && type is 11 or 1 or 2 ? 1UL : 0UL;
        }
        finally { heap.Free(buffer); heap.Free(length); heap.Free(timeoutAddress); }
    }

    /// <summary>
    /// Sends the initial CSR initialization notification to the LSM winstation pipe,
    /// mirroring winsrvext!TerminalServerRequestThread: a type 0 message whose data begins
    /// at +0x28 with the qword 0x40704048 (DataLength 0x4048/TotalLength 0x4070) and the
    /// winstation API number 0 at +0x2C.  LSM handles it in CCsrPipe::OnGetSMCommand and
    /// marks the pipe initialized, which lets the session advance to CsrInitialized.
    /// </summary>
    [VirtualApi(Module, "CsrSendInitializedNotification", ApiCategory.Process)]
    private static ulong CsrSendInitializedNotification(ApiCallContext c)
    {
        var heap = c.Process.Heap;
        var message = heap.Allocate(0x4070);
        if (message == 0) return 0;
        try
        {
            var buffer = new byte[0x4070];
            BitConverter.TryWriteBytes(buffer.AsSpan(0), 0x40704048UL);

            c.Memory.WriteBytes(message, buffer);
            // LSM sends its next command after this notification, rather than an acknowledgement.
            // Leave that command queued for CsrReceiveTerminalServerRequest.
            var status = Invoke(c, "ntdll.dll", "NtAlpcSendWaitReceivePort",
                [c.Arg(0), 0, message, 0, 0, 0, 0, 0]);
            c.Runtime.Trace.Info($"csrss winstation initialized notification: session={c.Process.SessionId}, status=0x{status:X8}",
                c.Process.Id, c.Thread.Id);
            return status == NtStatus.Success ? 1UL : 0UL;
        }
        finally
        {
            heap.Free(message);
        }
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    private static extern uint GetCurrentThreadId();

    /// <summary>Processes requests on the CSRSS winstation port.</summary>
    [VirtualApi(Module, "CsrReceiveTerminalServerRequest", ApiCategory.Process)]
    private static ulong CsrReceiveTerminalServerRequest(ApiCallContext c)
    {
        var heap = c.Process.Heap;
        var receive = heap.Allocate(0x4070);
        var length = heap.Allocate(8);
        if (receive == 0 || length == 0) return 0;
        try
        {
            c.Memory.Write(length, 0x4070UL);
            var timeout = (long)-100000; // 10ms
            var timeoutAddress = heap.Allocate(8);
            if (timeoutAddress == 0) return 0;
            try
            {
                for (var i = 0; i < 8; i++) c.Memory.Write(timeoutAddress + (ulong)i, (byte)((timeout >> (8 * i)) & 0xFF));
                var status = Invoke(c, "ntdll.dll", "NtAlpcSendWaitReceivePort",
                    [c.Arg(0), 0, 0, 0, receive, length, 0, timeoutAddress]);
                if (status is 0xC00000B0 or 0xC0000034 or 0xC0000008) return ulong.MaxValue;
                if (status == 0 && c.Memory.Read<ulong>(length) >= 40)
                {
                    var size = c.Memory.Read<ushort>(receive + 2);
                    if (size < 40 || size > 0x4070) return 0;
                    var request = c.Memory.ReadBytes(receive, size);
                    var type = BitConverter.ToUInt16(request, 4) & 0xFFF;
                    c.Runtime.Trace.Info($"csrss winstation request: session={c.Process.SessionId}, type={type}, size={size}, " +
                        $"data={Convert.ToHexString(request.AsSpan(0, Math.Min((int)size, 0x100)))}",
                        c.Process.Id, c.Thread.Id);
                    if (type is 11 or 2) return size;
                    if (type == 1)
                    {
                        if (size != 0x4070) return size;
                        const uint connect = 4;
                        const uint setDynamicTimeZone = 0x1A;
                        var operation = BitConverter.ToUInt32(request, 0x2C);
                        var sessionId = c.Process.SessionId;
                        var station = c.Runtime.WindowStations.FindStation(sessionId, "WinSta0");
                        // The local console has no redirected client time zone.
                        var result = c.Runtime.ActiveConsoleSessionId == sessionId &&
                            (operation == setDynamicTimeZone || operation == connect && station is not null &&
                             c.Runtime.WindowStations.FindDesktop(station, "Default") is not null)
                            ? NtStatus.Success : NtStatus.NotSupported;
                        // winsrvext keeps the transaction ID at +0x28 and returns the status at +0x34.
                        BitConverter.TryWriteBytes(request.AsSpan(), 0x40704048UL);
                        BitConverter.TryWriteBytes(request.AsSpan(0x2C), 0u);
                        BitConverter.TryWriteBytes(request.AsSpan(0x34), result);
                        c.Memory.WriteBytes(receive, request);
                        var sent = Invoke(c, "ntdll.dll", "NtAlpcSendWaitReceivePort",
                            [c.Arg(0), 0x20000, receive, 0, 0, 0, 0, 0]);
                        c.Runtime.Trace.Info($"csrss terminal reply: session={sessionId}, operation=0x{operation:X}, result=0x{result:X8}, send=0x{sent:X8}",
                            c.Process.Id, c.Thread.Id);
                        return size;
                    }
                    // LSM sends the winstation API requests as type 0 messages whose API number
                    // lives at +0x2C.  Answer in the winsrvext layout: type 0, DataLength 0x4048,
                    // TotalLength 0x4070, API number at +0x2C, result fields at +0x30/+0x38.
                    var reply = new byte[0x4070];
                    BitConverter.TryWriteBytes(reply.AsSpan(0), (ushort)0x4048);
                    BitConverter.TryWriteBytes(reply.AsSpan(2), (ushort)0x4070);
                    BitConverter.TryWriteBytes(reply.AsSpan(4), (ushort)0);
                    BitConverter.TryWriteBytes(reply.AsSpan(8), (ulong)c.Thread.NativeId);
                    BitConverter.TryWriteBytes(reply.AsSpan(0x2C), BitConverter.ToUInt32(request, 0x2C));
                    BitConverter.TryWriteBytes(reply.AsSpan(0x30), 1u);
                    BitConverter.TryWriteBytes(reply.AsSpan(0x38), 0u);
                    c.Memory.WriteBytes(receive, reply);
                    var replyStatus = Invoke(c, "ntdll.dll", "NtAlpcSendWaitReceivePort",
                        [c.Arg(0), 0x20000, receive, 0, 0, 0, 0, 0]);
                    c.Runtime.Trace.Info($"csrss winstation reply: session={c.Process.SessionId}, status=0x{replyStatus:X8}, " +
                        $"data={Convert.ToHexString(reply.AsSpan(0, 0x60))}",
                        c.Process.Id, c.Thread.Id);
                    return size;
                }
                return 0;
            }
            finally { heap.Free(timeoutAddress); }
        }
        finally { heap.Free(receive); heap.Free(length); }
    }

    /// <summary>
    /// Diagnostic: winlogon calls NtShutdownSystem through InternalInitiateShutdown when
    /// WinLogonBootShell fails.  There is no kernel to stop, but the guest call stack tells us
    /// which winlogon branch requested the shutdown.
    /// </summary>
    [VirtualApi("ntdll.dll", "NtShutdownSystem", ApiCategory.Process)]
    private static ulong NtShutdownSystem(ApiCallContext c)
    {
        var operation = c.Arg32(0) switch
        {
            0 => "Shutdown but not power off",
            1 => "Reset",
            2 => "Shutdown and power off",
            3 => "Shutdown and reboot to WinRE (Windows 11)",
            _ => $"Unknown operation {c.Arg32(0)}"
        };
        DumpGuestStack(c, "NtShutdownSystem caller");
        if (int.TryParse(Environment.GetEnvironmentVariable("IMAGINEDNT_HOLD_SHUTDOWN_SECONDS"), out var hold) && hold > 0)
        {
            c.Runtime.Trace.Info($"holding shutdown for {hold}s to allow debugger attach", c.Process.Id, c.Thread.Id);
            Thread.Sleep(TimeSpan.FromSeconds(hold));
        }
        c.Runtime.SendGlobalMessage($"{c.Process.ImagePath} is calling for '{operation}'. You may close runtime safely now.");
        return NtStatus.NotImplemented;
    }

    internal static void DumpGuestStack(ApiCallContext c, string label, int count = 40)
    {
        if (c.ReturnAddressSlot == 0) return;
        var sb = new StringBuilder();
        for (var i = 0; i < count; i++)
        {
            ulong value;
            try { value = c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)i * 8); }
            catch { break; }
            var module = c.Process.FindModule(value);
            sb.Append(' ').Append(module is null
                ? $"0x{value:X}"
                : $"{Path.GetFileName(module.Image.FileName)}+0x{value - module.BaseAddress:X}");
        }
        c.Runtime.Trace.Info($"{label} guest stack:{sb}", c.Process.Id, c.Thread.Id);
    }

    private static ulong Invoke(ApiCallContext c, string module, string name, params ulong[] args)
    {
        if (!c.Runtime.Apis.TryGet(module, name, out var api) || api is null)
            throw new InvalidOperationException($"缺少虚拟 API：{module}!{name}");
        return api.Handler(new ApiCallContext(c.Process, c.Thread, module, name, 0, 0, args));
    }
}
