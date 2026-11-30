using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Pe;

using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class SystemApis
{
    private static bool HasEndpoint(ApiCallContext c, string path) =>
        c.Runtime.AlpcPorts.Any(p => !p.IsDisconnected && p.Owner == c.Process &&
            string.Equals(p.FullPath, path, StringComparison.OrdinalIgnoreCase));

    private static void WaitForEndpoint(ApiCallContext c, string path, int timeoutMs)
    {
        var deadline = Environment.TickCount64 + timeoutMs;
        while (Environment.TickCount64 < deadline && !c.Process.IsTerminating && !c.Runtime.IsBugChecked && !HasEndpoint(c, path))
            Thread.Sleep(50);
    }

    private sealed class ServiceStatusHandle : NtObject
    {
        public override ObjectType ObjectType => ObjectType.Unknown;
        public override string TypeName => "ServiceStatusHandle";
    }

    private sealed class DeviceNotificationHandle : NtObject
    {
        public override ObjectType ObjectType => ObjectType.Unknown;
        public override string TypeName => "DeviceNotificationHandle";
    }

    // --- process / thread identity ------------------------------------------------
    [VirtualApi("kernel32.dll", "GetCurrentProcessId", ApiCategory.Process)]
    private static ulong GetCurrentProcessId(ApiCallContext ctx) => (ulong)ctx.Process.Id;

    [VirtualApi("kernel32.dll", "GetCurrentThreadId", ApiCategory.Thread)]
    private static ulong GetCurrentThreadId(ApiCallContext ctx)
    {
        // The system console reads RTL_CRITICAL_SECTION.OwningThread directly.
        if (ctx.Thread.NativeId != 0 && ctx.Runtime.Options.WindowsInstallationRoot is not null &&
            ctx.Process.Image is { } image &&
            ctx.ReturnAddress >= image.BaseAddress &&
            ctx.ReturnAddress - image.BaseAddress < image.Image.SizeOfImage &&
            Path.GetFileName(ctx.Process.ImagePath).Equals("conhost.exe", StringComparison.OrdinalIgnoreCase))
            return ctx.Thread.NativeId;

        // Runs on every guest thread and is called by the credential data model's UI thread, which
        // makes it a convenient (throttled) pump for the model diagnostics/fixups.
        CredProvModelDiagnostics.OnApiCall(ctx);
        return (ulong)CurrentVirtualThreadId(ctx);
    }

    [VirtualApi("kernel32.dll", "GetCurrentProcess", ApiCategory.Process)]
    private static ulong GetCurrentProcess(ApiCallContext ctx) => CurrentProcessPseudoHandle;

    [VirtualApi("kernel32.dll", "GetCurrentThread", ApiCategory.Thread)]
    private static ulong GetCurrentThread(ApiCallContext ctx) => CurrentThreadPseudoHandle;

    [VirtualApi("advapi32.dll", "StartServiceCtrlDispatcherW", ApiCategory.System, "sechost!StartServiceCtrlDispatcherW")]
    [VirtualApi("advapi32.dll", "StartServiceCtrlDispatcherA", ApiCategory.System, "sechost!StartServiceCtrlDispatcherA")]
    [VirtualApi("kernel32.dll", "StartServiceCtrlDispatcherW", ApiCategory.System)]
    [VirtualApi("kernel32.dll", "StartServiceCtrlDispatcherA", ApiCategory.System)]
    private static ulong StartServiceCtrlDispatcher(ApiCallContext c)
    {
        var table = c.Arg(0);
        c.Runtime.Trace.Info($"service dispatcher enter: pid={c.Process.Id}, api={c.Module}!{c.Name}, table=0x{table:X16}, caller=0x{c.ReturnAddress:X16}", c.Process.Id, c.Thread.Id);
        if (table == 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        var args = c.Process.CommandLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var serviceArgument = Array.FindIndex(args, a => a.Equals("-s", StringComparison.OrdinalIgnoreCase));
        var targetService = serviceArgument >= 0 && serviceArgument + 1 < args.Length
            ? args[serviceArgument + 1].Trim('"') : null;
        c.Runtime.Trace.Info($"service dispatcher target: pid={c.Process.Id}, service={targetService ?? "<all>"}, commandLine={c.Process.CommandLine}", c.Process.Id, c.Thread.Id);
        var started = false;
        var serviceThreads = new List<(ImaginedThread Thread, ulong Arguments, string Name)>();
        var tableNames = new List<string>();

        // svchost's per-service mode (-s Netlogon) relies on the SCM's svchost group state, which the
        // simulator does not provide; its ServiceMain then bails out without loading the service DLL.
        // Host netlogon directly: load netlogon.dll and call its own entry point, like svchost would.
        if (targetService?.Equals("Netlogon", StringComparison.OrdinalIgnoreCase) == true)
        {
            var root = c.Runtime.Options.WindowsInstallationRoot ?? c.Runtime.Options.SandboxRoot;
            var dllPath = root is null ? null : Path.Combine(root, "Windows", "System32", "netlogon.dll");
            c.Runtime.Trace.Info($"direct Netlogon host: root='{root ?? "<null>"}', path='{dllPath ?? "<null>"}', " +
                $"exists={(dllPath is not null && HostFileSystem.FileExists(dllPath))}", c.Process.Id, c.Thread.Id);
            if (dllPath is not null && HostFileSystem.FileExists(dllPath))
            {
                try
                {
                    var mapped = c.Process.LoadManagedLibrary(dllPath);
                    var export = mapped?.Image.Exports.FirstOrDefault(e =>
                        string.Equals(e.Name, "NlNetlogonMain", StringComparison.OrdinalIgnoreCase));
                    var entry = export is null || export.Forwarder is not null ? 0 : mapped!.BaseAddress + export.Rva;
                    if (entry != 0)
                    {
                        var nameBytes = System.Text.Encoding.Unicode.GetBytes("Netlogon\0");
                        var nameStatus = c.Memory.TryAllocate(0, (ulong)nameBytes.Length, MemoryProtection.ReadWrite,
                            AllocationType.Commit | AllocationType.Reserve, out var namePtr, out _, "service name");
                        if (nameStatus == NtStatus.Success)
                        {
                            var argsStatus = c.Memory.TryAllocate(0, 16, MemoryProtection.ReadWrite,
                                AllocationType.Commit | AllocationType.Reserve, out var argsPtr, out _, "service arguments");
                            if (argsStatus == NtStatus.Success)
                            {
                                c.Memory.WriteBytes(namePtr, nameBytes);
                                c.Memory.Write(argsPtr, namePtr);
                                c.Memory.Write(argsPtr + 8, 0UL);
                                c.Runtime.Trace.Info($"service dispatcher direct: Netlogon entry=0x{entry:X16} (netlogon.dll!NlNetlogonMain)",
                                    c.Process.Id, c.Thread.Id);
                                var directThread = c.Process.CreateThreadAt(entry, argsPtr, name: "service-Netlogon", arguments: [1, argsPtr]);
                                serviceThreads.Add((directThread, argsPtr, "Netlogon"));
                                ServiceControlApis.NoteServiceRunning(c.Runtime, "Netlogon");
                                started = true;
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    c.Runtime.Trace.Warn($"direct Netlogon host failed: {ex.GetType().Name}: {ex.Message}", c.Process.Id, c.Thread.Id);
                }
            }
        }

        for (var i = 0; i < 64 && (!started || targetService is null); i++)
        {
            var entry = table + (ulong)i * 16;
            if (!c.Memory.IsReadable(entry, 16))
            {
                c.Runtime.Trace.Warn($"service dispatcher table unreadable: pid={c.Process.Id}, target={targetService ?? "<all>"}, entry={i}, address=0x{entry:X}",
                    c.Process.Id, c.Thread.Id);
                return BoolResult(c, false, 998);
            }
            var name = c.Read<ulong>(entry);
            var main = c.Read<ulong>(entry + 8);
            if (name == 0 && main == 0)
                break;
            if (main == 0 || (name != 0 && !c.Memory.IsReadable(name, 2)))
            {
                c.Runtime.Trace.Warn($"service dispatcher entry invalid: pid={c.Process.Id}, target={targetService ?? "<all>"}, entry={i}, " +
                    $"name=0x{name:X}, main=0x{main:X}, nameReadable={c.Memory.IsReadable(name, 2)}", c.Process.Id, c.Thread.Id);
                return BoolResult(c, false, Win32Error.InvalidParameter);
            }

            // svchost passes a NULL lpServiceName in per-service (-s) mode; the SCM already selected
            // the service through the command line, so the target name is the table entry's name.
            var service = name == 0
                ? targetService
                : c.Name.EndsWith('A') ? c.ReadAnsiString(name) : c.ReadUnicodeString(name);
            if (service is null || service.Length == 0)
            {
                c.Runtime.Trace.Warn($"service dispatcher entry has no name: pid={c.Process.Id}, target={targetService ?? "<all>"}, entry={i}",
                    c.Process.Id, c.Thread.Id);
                return BoolResult(c, false, Win32Error.InvalidParameter);
            }
            tableNames.Add(service);
            if (targetService is not null && !service.Equals(targetService, StringComparison.OrdinalIgnoreCase)) continue;
            var status = c.Memory.TryAllocate(0, 16, MemoryProtection.ReadWrite,
                AllocationType.Commit | AllocationType.Reserve, out var serviceArgs, out _, "service arguments");
            if (status != NtStatus.Success) return BoolResult(c, false, Win32Error.NotEnoughMemory);
            ulong serviceNameArgument = name;
            if (name == 0 || !c.Memory.IsReadable(name, 2))
            {
                var serviceNameBytes = System.Text.Encoding.Unicode.GetBytes(service + "\0");
                var nameStatus = c.Memory.TryAllocate(0, (ulong)serviceNameBytes.Length, MemoryProtection.ReadWrite,
                    AllocationType.Commit | AllocationType.Reserve, out serviceNameArgument, out _, "service name");
                if (nameStatus != NtStatus.Success) return BoolResult(c, false, Win32Error.NotEnoughMemory);
                c.Memory.WriteBytes(serviceNameArgument, serviceNameBytes);
            }
            c.Memory.Write(serviceArgs, serviceNameArgument);
            c.Memory.Write(serviceArgs + 8, 0UL);
            c.Runtime.Trace.Info($"service dispatcher starting: {service}, main=0x{main:X16}", c.Process.Id, c.Thread.Id);
            var thread = c.Process.CreateThreadAt(main, serviceArgs, name: $"service-{service}", arguments: [1, serviceArgs]);
            serviceThreads.Add((thread, serviceArgs, service));
            ServiceControlApis.NoteServiceRunning(c.Runtime, service, c.Process.Id);
            started = true;
        }
        c.Runtime.Trace.Info($"service dispatcher table: pid={c.Process.Id}, target={targetService ?? "<all>"}, " +
            $"entries={tableNames.Count}, matched={serviceThreads.Count}, names=[{string.Join(",", tableNames.Take(12))}]",
            c.Process.Id, c.Thread.Id);

        if (started)
        {
            while (serviceThreads.Count > 0 && !c.Process.IsTerminating && !c.Runtime.IsBugChecked)
            {
                for (var i = serviceThreads.Count - 1; i >= 0; i--)
                {
                    var item = serviceThreads[i];
                    if (!item.Thread.Wait(TimeSpan.FromMilliseconds(100), out var result)) continue;
                    c.Runtime.Trace.Info($"service main returned: {item.Name}, result=0x{result:X8}", c.Process.Id, c.Thread.Id);
                    c.Memory.TryFree(item.Arguments, 0, FreeType.Release);
                    serviceThreads.RemoveAt(i);
                }
            }
            foreach (var item in serviceThreads)
                c.Memory.TryFree(item.Arguments, 0, FreeType.Release);
            if (IsRpcssServiceHost(c.Process))
            {
                // rpcss!ServiceMain returns once the endpoint mapper is listening; the real SCM keeps
                // the service host alive.  Do not block here: svchost's main thread still has to run
                // its post-dispatch path before rpcss publishes \RPC Control\epmapper, so the host is
                // kept alive by ExitProcess instead (see ExitProcess in this file).
                if (HasEndpoint(c, @"\RPC Control\epmapper"))
                {
                    c.Runtime.Trace.Info("RPC endpoint mapper host remains active", c.Process.Id, c.Thread.Id);
                    while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked) Thread.Sleep(100);
                }
            }
            if (targetService?.Equals("Netlogon", StringComparison.OrdinalIgnoreCase) == true)
            {
                WaitForEndpoint(c, @"\RPC Control\NETLOGON_LRPC", 15000);
                if (HasEndpoint(c, @"\RPC Control\NETLOGON_LRPC"))
                {
                    c.Runtime.Trace.Info("netlogon service host remains active", c.Process.Id, c.Thread.Id);
                    while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked) Thread.Sleep(100);
                }
            }
            if (targetService?.Equals("LSM", StringComparison.OrdinalIgnoreCase) == true)
            {
                // lsm.dll registers \RPC Control\LSMApi from a worker thread while its ServiceMain
                // returns; the port may not exist yet when we get here, so give it a moment before
                // keeping the host alive.  The real SCM never retires the session manager.
                WaitForEndpoint(c, @"\RPC Control\LSMApi", 10000);
                c.Runtime.Trace.Info("session manager service host remains active", c.Process.Id, c.Thread.Id);
                while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked) Thread.Sleep(100);
            }
            if (targetService?.Equals("TermService", StringComparison.OrdinalIgnoreCase) == true)
            {
                // termsrv!ServiceMain returns after spawning its listener/session workers.  The
                // real SCM keeps the service host alive; keep the svchost host alive so those
                // workers can publish the session-completion notification LSM waits on.
                c.Runtime.Trace.Info("terminal service host remains active", c.Process.Id, c.Thread.Id);
                while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked) Thread.Sleep(100);
            }
            if (targetService?.Equals("SessionEnv", StringComparison.OrdinalIgnoreCase) == true)
            {
                while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked && HasEndpoint(c, @"\RPC Control\SessEnvPrivateRpc"))
                    Thread.Sleep(100);
            }
            if (targetService?.Equals("gpsvc", StringComparison.OrdinalIgnoreCase) == true)
            {
                while (!c.Process.IsTerminating && !c.Runtime.IsBugChecked && RpcEndpointBrokerApis.HasNotificationPort(c.Process))
                    Thread.Sleep(100);
                ServiceControlApis.NoteServiceStopped(c.Runtime, targetService);
            }
            return BoolResult(c, true, 0);
        }
        return BoolResult(c, false, targetService is not null ? 1060 : Win32Error.InvalidParameter);
    }

    [VirtualApi("advapi32.dll", "RegisterServiceCtrlHandlerW", ApiCategory.System, "sechost!RegisterServiceCtrlHandlerW")]
    [VirtualApi("advapi32.dll", "RegisterServiceCtrlHandlerA", ApiCategory.System, "sechost!RegisterServiceCtrlHandlerA")]
    [VirtualApi("advapi32.dll", "RegisterServiceCtrlHandlerExW", ApiCategory.System, "sechost!RegisterServiceCtrlHandlerExW")]
    [VirtualApi("advapi32.dll", "RegisterServiceCtrlHandlerExA", ApiCategory.System, "sechost!RegisterServiceCtrlHandlerExA")]
    private static ulong RegisterServiceCtrlHandler(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || c.Arg(1) == 0)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var name = c.Name.EndsWith('A') ? c.ReadAnsiString(c.Arg(0)) : c.ReadUnicodeString(c.Arg(0));
        using var handle = new ServiceStatusHandle();
        c.Runtime.Trace.Info($"service control handler registered: {name}", c.Process.Id, c.Thread.Id);
        return c.Handles.Create(handle);
    }

    [VirtualApi("advapi32.dll", "SetServiceStatus", ApiCategory.System, "sechost!SetServiceStatus")]
    private static ulong SetServiceStatus(ApiCallContext c)
    {
        if (!c.TryGetObject(c.Arg(0), out var obj) || obj is not ServiceStatusHandle ||
            !c.Memory.IsReadable(c.Arg(1), 28))
            return BoolResult(c, false, Win32Error.InvalidHandle);
        return BoolResult(c, true, 0);
    }

    [VirtualApi("user32.dll", "RegisterDeviceNotificationW", ApiCategory.System)]
    [VirtualApi("user32.dll", "RegisterDeviceNotificationA", ApiCategory.System)]
    private static ulong RegisterDeviceNotification(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || c.Arg(1) == 0)
            return BoolResult(c, false, Win32Error.InvalidParameter);
        if (!c.Memory.IsReadable(c.Arg(1), 12)) return BoolResult(c, false, 998);
        if (c.Read<uint>(c.Arg(1)) < 12) return BoolResult(c, false, Win32Error.InvalidParameter);
        using var handle = new DeviceNotificationHandle();
        return c.Handles.Create(handle);
    }

    [VirtualApi("user32.dll", "UnregisterDeviceNotification", ApiCategory.System)]
    private static ulong UnregisterDeviceNotification(ApiCallContext c)
    {
        if (!c.TryGetObject(c.Arg(0), out var obj) || obj is not DeviceNotificationHandle)
            return BoolResult(c, false, Win32Error.InvalidHandle);
        var status = c.Handles.Close(c.Arg(0));
        return BoolResult(c, status == 0, status == 0 ? 0 : Win32Error.InvalidHandle);
    }

    [VirtualApi("kernel32.dll", "GetProcessId", ApiCategory.Process)]
    private static ulong GetProcessId(ApiCallContext ctx)
    {
        var handle = ctx.Arg(0);
        if (handle == CurrentProcessPseudoHandle) return (ulong)ctx.Process.Id;
        var obj = GetObject(ctx, handle);
        return obj switch
        {
            ProcessObject p => (ulong)p.Process.Id,
            SystemProcessObject => ProcessInformation.SystemProcessId,
            _ => 0
        };
    }

    [VirtualApi("kernel32.dll", "GetThreadId", ApiCategory.Thread)]
    private static ulong GetThreadId(ApiCallContext ctx)
    {
        var handle = ctx.Arg(0);
        if (handle == CurrentThreadPseudoHandle) return (ulong)ctx.Thread.Id;
        var obj = GetObject(ctx, handle);
        return obj is ThreadObject t ? (ulong)t.Thread.Id : 0;
    }

    [VirtualApi("kernel32.dll", "GetExitCodeProcess", ApiCategory.Process)]
    private static ulong GetExitCodeProcess(ApiCallContext ctx)
    {
        var p = GetProcessInformation(ctx, ctx.Arg(0));
        if (p is null) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        if (ctx.Arg(1) != 0) ctx.Memory.Write(ctx.Arg(1), unchecked((uint)(p.ExitCode ?? 259)));
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetExitCodeThread", ApiCategory.Thread)]
    private static ulong GetExitCodeThread(ApiCallContext ctx)
    {
        var obj = GetObject(ctx, ctx.Arg(0));
        if (obj is not ThreadObject t) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        if (ctx.Arg(1) != 0)
            ctx.Memory.Write(ctx.Arg(1), t.Thread.GetExitCode());
        return 1;
    }

    // Read the TEB before a managed transition can overwrite the native API's last error.
    [VirtualApi("kernel32.dll", "GetLastError", ApiCategory.System, EntryStub = new byte[]
    {
        0x65, 0x8B, 0x04, 0x25, 0x68, 0x00, 0x00, 0x00, // mov eax, gs:[0x68]
        0xC3                                               // ret
    })]
    private static ulong GetLastError(ApiCallContext ctx) => unchecked((uint)ctx.LastError);

    [VirtualApi("kernel32.dll", "SetLastError", ApiCategory.System)]
    private static ulong SetLastError(ApiCallContext ctx)
    {
        var value = unchecked((int)ctx.Arg32(0));
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
            ctx.Runtime.Trace.Info($"SetLastError({value}) caller=0x{ctx.ReturnAddress:X16}", ctx.Process.Id, ctx.Thread.Id);
        ctx.SetLastError(value);
        return 0;
    }

    // --- termination ---------------------------------------------------------------
    [VirtualApi("kernel32.dll", "RaiseFailFastException", ApiCategory.Process, "kernelbase!RaiseFailFastException")]
    [VirtualApi("ntdll.dll", "RtlFailFast2", ApiCategory.Process)]
    private static ulong RaiseFailFastException(ApiCallContext ctx)
    {
        Span<byte> record = stackalloc byte[40];
        if (ctx.Arg(0) != 0 && ctx.Memory.TryRead(ctx.Arg(0), record))
        {
            var count = BitConverter.ToUInt32(record[24..]);
            var address = BitConverter.ToUInt64(record[16..]);
            if (address != 0)
            {
                Span<byte> details = stackalloc byte[16];
                var extra = count >= 3 && ctx.Memory.TryRead(ctx.Arg(0) + 40, details)
                    ? $", parameter1=0x{BitConverter.ToUInt64(details):X}, parameter2=0x{BitConverter.ToUInt64(details[8..]):X}"
                    : "";
                ctx.Runtime.Trace.Error($"RaiseFailFastException origin: {ctx.Process.DescribeAddress(address)}, " +
                    $"parameters={count}{extra}",
                    ctx.Process.Id, ctx.Thread.Id);
            }
            return ctx.FailFast(count > 0 ? (uint)BitConverter.ToUInt64(record[32..]) : 7, BitConverter.ToUInt32(record));
        }
        return ctx.FailFast(7, NtStatus.FailFastException);
    }

    [VirtualApi("ntdll.dll", "RtlFailFast", ApiCategory.Process)]
    private static ulong RtlFailFast(ApiCallContext ctx) => ctx.FailFast(ctx.Arg32(0));

    [VirtualApi("ntdll.dll", "RtlReportCriticalFailure", ApiCategory.Process)]
    [VirtualApi("ntdll.dll", "RtlReportFatalFailure", ApiCategory.Process)]
    private static ulong ReportFatalFailure(ApiCallContext ctx) => ctx.FailFast(7, ctx.Arg32(0));

    [VirtualApi("kernel32.dll", "FatalAppExitA", ApiCategory.Process, "kernelbase!FatalAppExitA")]
    [VirtualApi("kernel32.dll", "FatalAppExitW", ApiCategory.Process, "kernelbase!FatalAppExitW")]
    private static ulong FatalAppExit(ApiCallContext ctx) => ctx.FailFast(7, NtStatus.FatalAppExit);

    [VirtualApi("kernel32.dll", "ExitProcess", ApiCategory.Process)]
    [VirtualApi("kernel32.dll", "FatalExit", ApiCategory.Process)]
    private static ulong ExitProcess(ApiCallContext ctx)
    {
        var code = unchecked((int)ctx.Arg32(0));
        TraceTermination(ctx, code, ctx.Name);
        // svchost exits as soon as StartServiceCtrlDispatcherW returns, but the endpoint mapper
        // service is still starting up at that point (rpcss publishes \RPC Control\epmapper from
        // its own worker threads afterwards).  The real SCM keeps the RPCSS service host alive, so
        // ignore the host's ExitProcess and wait here until the runtime shuts the process down.
        if (!ctx.Process.IsTerminating && IsRpcssServiceHost(ctx.Process))
        {
            ctx.Runtime.Trace.Info($"RPC endpoint mapper host ignores ExitProcess(0x{(uint)code:X8}) and keeps serving",
                ctx.Process.Id, ctx.Thread.Id);
            while (!ctx.Process.IsTerminating && !ctx.Runtime.IsBugChecked) Thread.Sleep(100);
        }
        ctx.Process.RequestProcessExit(code, ctx);
        return 0;
    }

    private static bool IsRpcssServiceHost(ImaginedProcess process)
    {
        var commandLine = process.CommandLine;
        return commandLine.Contains("-s RpcSs", StringComparison.OrdinalIgnoreCase) ||
            commandLine.Contains("-s RpcEptMapper", StringComparison.OrdinalIgnoreCase) ||
            commandLine.Contains("-k rpcss ", StringComparison.OrdinalIgnoreCase);
    }

    private static void TraceTermination(ApiCallContext ctx, int code, string api)
    {
        var trace = ctx.Runtime.Trace;
        trace.Emit(TraceKind.Process,
            $"{api}(0x{(uint)code:X8}) caller=0x{ctx.ReturnAddress:X16} rsp=0x{ctx.ReturnAddressSlot:X16}",
            ctx.Process.Id, ctx.Thread.Id);
        if (ctx.Process.Image is { } image && Path.GetFileName(ctx.Process.ImagePath).Equals("services.exe", StringComparison.OrdinalIgnoreCase) &&
            ctx.Memory.IsReadable(image.BaseAddress + 0xA0328, 4))
            trace.Emit(TraceKind.Process, $"SCM initialization checkpoint: image=0x{image.BaseAddress:X}, stateRva=0xA0328, value=0x{ctx.Read<uint>(image.BaseAddress + 0xA0328):X8}", ctx.Process.Id, ctx.Thread.Id);
        if (!trace.VerboseMode) return;
        var traceStack = ctx.Runtime.Options.TraceNativeCalls ||
            (api == "TerminateProcess" && Path.GetFileName(ctx.Process.ImagePath).Equals("services.exe", StringComparison.OrdinalIgnoreCase));
        if (!traceStack || ctx.ReturnAddressSlot == 0) return;
        var stack = new ulong[32];
        var count = 0;
        for (; count < stack.Length; count++)
        {
            try { stack[count] = ctx.Memory.Read<ulong>(ctx.ReturnAddressSlot + (ulong)(count * 8)); }
            catch { break; }
        }
        trace.Emit(TraceKind.Process,
            "guest stack: " + string.Join(' ', stack.Take(count).Select(v => $"0x{v:X}")),
            ctx.Process.Id, ctx.Thread.Id);
        if (api == "TerminateProcess" && Path.GetFileName(ctx.Process.ImagePath).Equals("services.exe", StringComparison.OrdinalIgnoreCase))
        {
            var callerStack = new ulong[12];
            for (var i = 0; i < callerStack.Length; i++)
            {
                try { callerStack[i] = ctx.Memory.Read<ulong>(ctx.ReturnAddressSlot + 0x180 + (ulong)(i * 8)); }
                catch { break; }
            }
            trace.Emit(TraceKind.Process,
                "services caller frame: " + string.Join(' ', callerStack.Select(v => $"0x{v:X}")),
                ctx.Process.Id, ctx.Thread.Id);
        }
    }

    [VirtualApi("kernel32.dll", "ExitThread", ApiCategory.Thread)]
    [VirtualApi("ntdll.dll", "RtlExitUserThread", ApiCategory.Thread)]
    private static ulong ExitThread(ApiCallContext ctx)
    {
        ctx.Process.ExitCurrentThread(unchecked((int)ctx.Arg32(0)), ctx);
        return 0;
    }

    [VirtualApi("kernel32.dll", "TerminateProcess", ApiCategory.Process,
        "kernelbase!TerminateProcess", "api-ms-win-core-processthreads-l1-1-0.dll!TerminateProcess")]
    private static ulong TerminateProcess(ApiCallContext ctx)
    {
        var handle = ctx.Arg(0);
        var code = unchecked((int)ctx.Arg32(1));
        TraceTermination(ctx, code, "TerminateProcess");
        if (handle == CurrentProcessPseudoHandle)
        {
            ctx.Process.RequestProcessExit(code, ctx);
            return 1;
        }
        var status = ctx.Handles.TryGet(handle, 1 /* PROCESS_TERMINATE */, out var obj);
        if (status != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(status));
        if (obj is SystemProcessObject) return BoolResult(ctx, false, Win32Error.AccessDenied);
        if (obj is ProcessObject p)
        {
            if (ReferenceEquals(p.Process, ctx.Process))
            {
                ctx.Process.RequestProcessExit(code, ctx);
                return 1;
            }
            p.Process.Terminate(code);
            return 1;
        }
        return BoolResult(ctx, false, Win32Error.InvalidHandle);
    }

    [VirtualApi("ntdll.dll", "NtTerminateProcess", ApiCategory.Process, "ntdll!ZwTerminateProcess")]
    private static ulong NtTerminateProcess(ApiCallContext ctx)
    {
        var handle = ctx.Arg(0);
        var code = unchecked((int)ctx.Arg32(1));
        TraceTermination(ctx, code, "NtTerminateProcess");
        if (handle == 0 || handle == CurrentProcessPseudoHandle)
        {
            ctx.Process.RequestProcessExit(code, ctx);
            return NtStatus.Success;
        }
        var status = ctx.Handles.TryGet(handle, 1 /* PROCESS_TERMINATE */, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is SystemProcessObject) return NtStatus.AccessDenied;
        if (obj is not ProcessObject process) return NtStatus.InvalidHandle;
        if (ReferenceEquals(process.Process, ctx.Process)) ctx.Process.RequestProcessExit(code, ctx);
        else process.Process.Terminate(code);
        return NtStatus.Success;
    }

    private static void TerminateGuestThread(ApiCallContext ctx, ThreadObject thread, int exitCode)
    {
        if (ReferenceEquals(thread.Thread, ctx.Thread)) ctx.Process.ExitCurrentThread(exitCode, ctx);
        else thread.Thread.Terminate(exitCode);
    }

    [VirtualApi("kernel32.dll", "TerminateThread", ApiCategory.Thread)]
    private static ulong TerminateThread(ApiCallContext ctx)
    {
        var obj = GetObject(ctx, ctx.Arg(0));
        if (obj is not ThreadObject t) return BoolResult(ctx, false, Win32Error.InvalidHandle);
        TerminateGuestThread(ctx, t, unchecked((int)ctx.Arg32(1)));
        return 1;
    }

    [VirtualApi("ntdll.dll", "NtTerminateThread", ApiCategory.Thread)]
    private static ulong NtTerminateThread(ApiCallContext ctx)
    {
        if (ctx.Arg(0) == 0 || ctx.Arg(0) == CurrentThreadPseudoHandle)
        {
            ctx.Process.ExitCurrentThread(unchecked((int)ctx.Arg32(1)), ctx);
            return NtStatus.Success;
        }
        var obj = GetObject(ctx, ctx.Arg(0));
        if (obj is not ThreadObject t) return NtStatus.InvalidHandle;
        TerminateGuestThread(ctx, t, unchecked((int)ctx.Arg32(1)));
        return NtStatus.Success;
    }

    // --- timing / system information ----------------------------------------------
    [VirtualApi("kernel32.dll", "GetTickCount", ApiCategory.System)]
    private static ulong GetTickCount(ApiCallContext ctx) => (ulong)(uint)Environment.TickCount64;

    [VirtualApi("kernel32.dll", "GetTickCount64", ApiCategory.System)]
    private static ulong GetTickCount64(ApiCallContext ctx) => (ulong)Environment.TickCount64;

    [VirtualApi("kernel32.dll", "QueryPerformanceCounter", ApiCategory.System)]
    private static ulong QueryPerformanceCounter(ApiCallContext ctx)
    {
        var value = System.Diagnostics.Stopwatch.GetTimestamp();
        if (ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), value);
        return 1;
    }

    [VirtualApi("kernel32.dll", "QueryPerformanceFrequency", ApiCategory.System)]
    private static ulong QueryPerformanceFrequency(ApiCallContext ctx)
    {
        if (ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), System.Diagnostics.Stopwatch.Frequency);
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetSystemTimeAsFileTime", ApiCategory.System, "ntdll!NtQuerySystemTime")]
    private static ulong GetSystemTimeAsFileTime(ApiCallContext ctx)
    {
        if (ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), ToFileTime(DateTime.UtcNow));
        return 0;
    }

    [VirtualApi("kernel32.dll", "GetSystemTime", ApiCategory.System)]
    private static ulong GetSystemTime(ApiCallContext ctx)
    {
        WriteSystemTime(ctx, ctx.Arg(0), DateTime.UtcNow);
        return 0;
    }

    [VirtualApi("kernel32.dll", "GetLocalTime", ApiCategory.System)]
    private static ulong GetLocalTime(ApiCallContext ctx)
    {
        WriteSystemTime(ctx, ctx.Arg(0), DateTime.Now);
        return 0;
    }

    [VirtualApi("kernel32.dll", "Sleep", ApiCategory.Thread)]
    private static ulong Sleep(ApiCallContext ctx)
    {
        var ms = ctx.Arg32(0);
        Thread.Sleep((int)Math.Min(ms, int.MaxValue));
        return 0;
    }

    [VirtualApi("kernel32.dll", "SleepEx", ApiCategory.Thread)]
    private static ulong SleepEx(ApiCallContext ctx)
    {
        var ms = ctx.Arg32(0);
        Thread.Sleep((int)Math.Min(ms, int.MaxValue));
        return 0;
    }

    [VirtualApi("kernel32.dll", "SwitchToThread", ApiCategory.Thread)]
    private static ulong SwitchToThread(ApiCallContext ctx) => 1;

    [VirtualApi("kernel32.dll", "GetSystemInfo", ApiCategory.System)]
    private static ulong GetSystemInfo(ApiCallContext ctx)
    {
        WriteSystemInfo(ctx, ctx.Arg(0));
        return 0;
    }

    [VirtualApi("kernel32.dll", "GetNativeSystemInfo", ApiCategory.System)]
    private static ulong GetNativeSystemInfo(ApiCallContext ctx)
    {
        WriteSystemInfo(ctx, ctx.Arg(0));
        return 0;
    }

    // --- version reporting ----------------------------------------------------------
    private static readonly Lazy<Version> HostWindowsVersion = new(QueryHostWindowsVersion);

    internal static Version EffectiveWindowsVersion(ApiCallContext ctx) =>
        ctx.Runtime.Options.SimulatedWindowsVersion ?? HostWindowsVersion.Value;

    private static Version QueryHostWindowsVersion()
    {
        try
        {
            var info = new HostOsVersionInfo { Size = (uint)System.Runtime.InteropServices.Marshal.SizeOf<HostOsVersionInfo>() };
            if (HostRtlGetVersion(ref info) == 0 && info.Major != 0)
                return new Version((int)info.Major, (int)info.Minor, (int)info.Build, 0);
        }
        catch
        {
            // Fall back to the managed view below.
        }
        return Environment.OSVersion.Version;
    }

    [VirtualApi("kernel32.dll", "GetVersion", ApiCategory.System,
        "api-ms-win-core-sysinfo-l1-1-0.dll!GetVersion", "kernelbase.dll!GetVersion")]
    private static ulong GetVersion(ApiCallContext ctx)
    {
        var version = EffectiveWindowsVersion(ctx);
        return (uint)(((version.Build & 0xFFFF) << 16) | ((version.Minor & 0xFF) << 8) | (version.Major & 0xFF));
    }

    [VirtualApi("kernel32.dll", "GetVersionExW", ApiCategory.System,
        "api-ms-win-core-sysinfo-l1-1-0.dll!GetVersionExW", "kernelbase.dll!GetVersionExW")]
    private static ulong GetVersionExW(ApiCallContext ctx) => ctx.Arg(0) == 0 ? 0 :
        WriteVersionInfo(ctx, ctx.Arg(0), ctx.Read<uint>(ctx.Arg(0)), unicode: true);

    [VirtualApi("kernel32.dll", "GetVersionExA", ApiCategory.System,
        "api-ms-win-core-sysinfo-l1-1-0.dll!GetVersionExA", "kernelbase.dll!GetVersionExA")]
    private static ulong GetVersionExA(ApiCallContext ctx) => ctx.Arg(0) == 0 ? 0 :
        WriteVersionInfo(ctx, ctx.Arg(0), ctx.Read<uint>(ctx.Arg(0)), unicode: false);

    [VirtualApi("ntdll.dll", "RtlGetVersion", ApiCategory.System)]
    private static ulong RtlGetVersion(ApiCallContext ctx)
    {
        var buffer = ctx.Arg(0);
        if (buffer == 0) return NtStatus.InvalidParameter;
        var size = ctx.Memory.Read<uint>(buffer);
        return WriteVersionInfo(ctx, buffer, size, unicode: true) != 0 ? NtStatus.Success : NtStatus.InvalidParameter;
    }

    [VirtualApi("ntdll.dll", "RtlGetNtVersionNumbers", ApiCategory.System)]
    private static ulong RtlGetNtVersionNumbers(ApiCallContext ctx)
    {
        var version = EffectiveWindowsVersion(ctx);
        if (ctx.Arg(0) != 0) ctx.Memory.Write(ctx.Arg(0), (uint)version.Major);
        if (ctx.Arg(1) != 0) ctx.Memory.Write(ctx.Arg(1), (uint)version.Minor);
        if (ctx.Arg(2) != 0) ctx.Memory.Write(ctx.Arg(2), (uint)version.Build);
        return 0;
    }

    private static ulong WriteVersionInfo(ApiCallContext ctx, ulong buffer, uint size, bool unicode)
    {
        var baseSize = unicode ? 0x114u : 0x94u;
        var exSize = unicode ? 0x11Cu : 0x9Cu;
        if (buffer == 0 || size < baseSize)
        {
            ctx.SetLastError(Win32Error.InsufficientBuffer);
            return 0;
        }

        var version = EffectiveWindowsVersion(ctx);
        ctx.Memory.Write(buffer, size);
        ctx.Memory.Write(buffer + 4, (uint)version.Major);
        ctx.Memory.Write(buffer + 8, (uint)version.Minor);
        ctx.Memory.Write(buffer + 12, (uint)version.Build);
        ctx.Memory.Write(buffer + 16, 2u); // VER_PLATFORM_WIN32_NT
        const int csdOffset = 20;
        var csdBytes = unicode ? 256 : 128;
        ctx.Memory.WriteBytes(buffer + csdOffset, new byte[csdBytes]);
        if (size >= exSize)
        {
            var ex = buffer + csdOffset + (ulong)csdBytes;
            ctx.Memory.Write(ex, (ushort)0);      // wServicePackMajor
            ctx.Memory.Write(ex + 2, (ushort)0);  // wServicePackMinor
            ctx.Memory.Write(ex + 4, (ushort)0);  // wSuiteMask
            ctx.Memory.Write(ex + 6, (byte)1);    // VER_NT_WORKSTATION
            ctx.Memory.Write(ex + 7, (byte)0);
        }
        return 1;
    }

    [VirtualApi("kernel32.dll", "VerifyVersionInfoW", ApiCategory.System,
        "api-ms-win-core-sysinfo-l1-1-0.dll!VerifyVersionInfoW", "kernelbase.dll!VerifyVersionInfoW")]
    private static ulong VerifyVersionInfoW(ApiCallContext ctx) => VerifyVersionInfo(ctx, unicode: true);

    [VirtualApi("kernel32.dll", "VerifyVersionInfoA", ApiCategory.System,
        "api-ms-win-core-sysinfo-l1-1-0.dll!VerifyVersionInfoA", "kernelbase.dll!VerifyVersionInfoA")]
    private static ulong VerifyVersionInfoA(ApiCallContext ctx) => VerifyVersionInfo(ctx, unicode: false);

    private static ulong VerifyVersionInfo(ApiCallContext ctx, bool unicode)
    {
        var info = ctx.Arg(0);
        var typeMask = ctx.Arg32(1);
        var conditionMask = ctx.Arg(2);
        if (info == 0) return BoolResult(ctx, false, Win32Error.InvalidParameter);

        var size = ctx.Memory.Read<uint>(info);
        var version = EffectiveWindowsVersion(ctx);
        var requiredMajor = ctx.Memory.Read<uint>(info + 4);
        var requiredMinor = ctx.Memory.Read<uint>(info + 8);
        var requiredBuild = ctx.Memory.Read<uint>(info + 12);
        var requiredPlatform = ctx.Memory.Read<uint>(info + 16);
        const int csdOffset = 20;
        var csdBytes = unicode ? 256 : 128;
        var ex = info + csdOffset + (ulong)csdBytes;
        var hasExFields = size >= (uint)(csdOffset + csdBytes + 8);
        var requiredSpMajor = hasExFields ? ctx.Memory.Read<ushort>(ex) : (ushort)0;
        var requiredSpMinor = hasExFields ? ctx.Memory.Read<ushort>(ex + 2) : (ushort)0;
        var requiredProductType = hasExFields ? ctx.Memory.Read<byte>(ex + 6) : (byte)0;

        static bool Matches(uint actual, uint required, ulong mask, int shift)
        {
            return ((mask >> shift) & 7) switch
            {
                1 => actual == required,   // VER_EQUAL
                2 => actual > required,    // VER_GREATER
                3 => actual >= required,   // VER_GREATER_EQUAL
                4 => actual < required,    // VER_LESS
                5 => actual <= required,   // VER_LESS_EQUAL
                6 => actual != required,   // VER_NOT_EQUAL
                _ => true
            };
        }

        if ((typeMask & 0x0001) != 0 && !Matches((uint)version.Minor, requiredMinor, conditionMask, 0) ||
            (typeMask & 0x0002) != 0 && !Matches((uint)version.Major, requiredMajor, conditionMask, 1) ||
            (typeMask & 0x0004) != 0 && !Matches((uint)version.Build, requiredBuild, conditionMask, 2) ||
            (typeMask & 0x0008) != 0 && !Matches(2, requiredPlatform, conditionMask, 3) ||
            (typeMask & 0x0010) != 0 && !Matches(0, requiredSpMinor, conditionMask, 4) ||
            (typeMask & 0x0020) != 0 && !Matches(0, requiredSpMajor, conditionMask, 5) ||
            (typeMask & 0x0080) != 0 && !Matches(1, requiredProductType, conditionMask, 7))
            return BoolResult(ctx, false, Win32Error.OldWinVersion);

        return 1;
    }

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential,
        CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private struct HostOsVersionInfo
    {
        public uint Size;
        public uint Major;
        public uint Minor;
        public uint Build;
        public uint Platform;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 128)]
        public string ServicePack;
        public ushort ServicePackMajor;
        public ushort ServicePackMinor;
        public ushort SuiteMask;
        public byte ProductType;
        public byte Reserved;
    }

    [System.Runtime.InteropServices.DllImport("ntdll.dll", EntryPoint = "RtlGetVersion")]
    private static extern int HostRtlGetVersion(ref HostOsVersionInfo info);

    // --- branding -------------------------------------------------------------------
    [VirtualApi("ext-ms-win-branding-winbrand-l1-1-0.dll", "BrandingFormatString", ApiCategory.System,
        "winbrand.dll!BrandingFormatString")]
    private static ulong BrandingFormatString(ApiCallContext ctx)
    {
        var options = ctx.Runtime.Options;
        if (options.CopyrightText is null && options.ProductName is null)
            return (ulong)(long)HostBrandingFormatString((nint)(long)ctx.Arg(0));

        var format = ctx.Arg(0) == 0 ? string.Empty : ctx.ReadUnicodeString(ctx.Arg(0));
        var version = EffectiveWindowsVersion(ctx);
        var product = options.ProductName ?? $"Windows {version.Major}.{version.Minor}";
        var copyright = options.CopyrightText ?? "Copyright © Microsoft Corporation. All rights reserved.";
        var text = format
            .Replace("%WINDOWS_COPYRIGHT%", copyright, StringComparison.Ordinal)
            .Replace("%WINDOWS_LONG%", product, StringComparison.Ordinal)
            .Replace("%WINDOWS_SHORT%", product, StringComparison.Ordinal)
            .Replace("%WINDOWS_PRODUCT%", product, StringComparison.Ordinal);
        var pointer = System.Runtime.InteropServices.Marshal.StringToHGlobalUni(text);
        return (ulong)(long)pointer;
    }

    [System.Runtime.InteropServices.DllImport("winbrand.dll", EntryPoint = "BrandingFormatString",
        CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern nint HostBrandingFormatString(nint format);

    [VirtualApi("kernel32.dll", "IsDebuggerPresent", ApiCategory.System)]
    private static ulong IsDebuggerPresent(ApiCallContext ctx) => 0;

    [VirtualApi("kernel32.dll", "SetUnhandledExceptionFilter", ApiCategory.System)]
    private static ulong SetUnhandledExceptionFilter(ApiCallContext ctx) => 0;

    [VirtualApi("kernel32.dll", "OutputDebugStringW", ApiCategory.System)]
    private static ulong OutputDebugStringW(ApiCallContext ctx)
    {
        var text = ReadUnicodeArg(ctx, 0);
        ctx.Runtime.Trace.Emit(TraceKind.Api, $"OutputDebugString: {text} caller=0x{ctx.ReturnAddress:X16}", ctx.Process.Id, ctx.Thread.Id);
        return 0;
    }

    [VirtualApi("kernel32.dll", "OutputDebugStringA", ApiCategory.System)]
    private static ulong OutputDebugStringA(ApiCallContext ctx)
    {
        var text = ctx.Arg(0) == 0 ? null : ctx.ReadAnsiString(ctx.Arg(0));
        ctx.Runtime.Trace.Emit(TraceKind.Api, $"OutputDebugStringA: {text} caller=0x{ctx.ReturnAddress:X16}", ctx.Process.Id, ctx.Thread.Id);
        return 0;
    }

    [VirtualApi("kernel32.dll", "RtlNtStatusToDosError", ApiCategory.System)]
    [VirtualApi("ntdll.dll", "RtlNtStatusToDosError", ApiCategory.System)]
    private static ulong RtlNtStatusToDosError(ApiCallContext ctx) => (ulong)Win32FromStatus(ctx.Arg32(0));

    // --- environment / command line ------------------------------------------------
    [VirtualApi("kernel32.dll", "GetCommandLineW", ApiCategory.Process)]
    private static ulong GetCommandLineW(ApiCallContext ctx)
    {
        if (Path.GetFileName(ctx.Process.ImagePath).Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
            ctx.Runtime.Trace.Info($"svchost command line: {ctx.Process.CommandLine}", ctx.Process.Id, ctx.Thread.Id);
        return ctx.Process.GetCommandLineBuffer();
    }

    [VirtualApi("kernel32.dll", "GetCommandLineA", ApiCategory.Process)]
    private static ulong GetCommandLineA(ApiCallContext ctx)
    {
        // ANSI command line is rarely used; allocate lazily each call.
        return ctx.Process.WriteGuestString(ctx.Process.CommandLine, unicode: false);
    }

    [VirtualApi("kernel32.dll", "GetCurrentDirectoryW", ApiCategory.File)]
    private static ulong GetCurrentDirectoryW(ApiCallContext ctx)
    {
        var size = (int)Math.Min(ctx.Arg32(0), int.MaxValue);
        var buffer = ctx.Arg(1);
        var value = ctx.Process.CurrentDirectory;
        return WriteUtf16(ctx, buffer, size, value);
    }

    [VirtualApi("kernel32.dll", "SetCurrentDirectoryW", ApiCategory.File)]
    private static ulong SetCurrentDirectoryW(ApiCallContext ctx)
    {
        var value = ReadUnicodeArg(ctx, 0);
        if (string.IsNullOrEmpty(value)) return BoolResult(ctx, false, Win32Error.InvalidParameter);
        try
        {
            var status = ctx.Process.FileSystem.TryMapPath(value, ctx.Process.CurrentDirectory, FileOperation.Enum, out var host);
            if (status != NtStatus.Success) return BoolResult(ctx, false, Win32FromStatus(status));
            if (!HostFileSystem.DirectoryExists(host))
            {
                ctx.Runtime.Trace.Warn($"SetCurrentDirectoryW('{value}') failed: current='{ctx.Process.CurrentDirectory}', host='{host}'",
                    ctx.Process.Id, ctx.Thread.Id);
                return BoolResult(ctx, false, Win32Error.PathNotFound);
            }
            ctx.Process.CurrentDirectory = ctx.Process.FileSystem.GetFullPath(value, ctx.Process.CurrentDirectory);
            return 1;
        }
        catch (NtFileException ex)
        {
            return BoolResult(ctx, false, Win32FromStatus(ex.Status));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return BoolResult(ctx, false, Win32Error.AccessDenied);
        }
    }

    [VirtualApi("kernel32.dll", "GetTempPathW", ApiCategory.File)]
    private static ulong GetTempPathW(ApiCallContext ctx)
    {
        var size = (int)Math.Min(ctx.Arg32(0), int.MaxValue);
        var buffer = ctx.Arg(1);
        const string temp = "C:\\Temp\\";
        return WriteUtf16(ctx, buffer, size, temp);
    }

    [VirtualApi("kernel32.dll", "GetWindowsDirectoryW", ApiCategory.System)]
    [VirtualApi("kernel32.dll", "GetSystemWindowsDirectoryW", ApiCategory.System)]
    private static ulong GetWindowsDirectoryW(ApiCallContext ctx) =>
        WriteUtf16(ctx, ctx.Arg(0), (int)Math.Min(ctx.Arg32(1), int.MaxValue), "C:\\Windows");

    [VirtualApi("kernel32.dll", "GetSystemDirectoryW", ApiCategory.System)]
    private static ulong GetSystemDirectoryW(ApiCallContext ctx) =>
        WriteUtf16(ctx, ctx.Arg(0), (int)Math.Min(ctx.Arg32(1), int.MaxValue), "C:\\Windows\\System32");

    /// <summary>
    /// Power information queries.  The logon stack probes system power/battery information while
    /// it prepares the logon UI; returning a zeroed, successful answer keeps it on the normal
    /// desktop path instead of failing its startup sequence.
    /// </summary>
    /// <summary>
    /// winlogon registers the "lock console on wake" power setting right after <c>ToInitialize</c>
    /// and treats a failure as fatal (WinMain then skips the logon state machine and tears the
    /// session down).  The virtual session never suspends, so no notification can ever arrive:
    /// report success and hand back a dummy registration handle for the unregister call.
    /// </summary>
    [VirtualApi("powrprof.dll", "PowerSettingRegisterNotification", ApiCategory.System)]
    [VirtualApi("api-ms-win-power-setting-l1-1-0.dll", "PowerSettingRegisterNotification", ApiCategory.System)]
    private static ulong PowerSettingRegisterNotification(ApiCallContext ctx)
    {
        if (ctx.Arg(3) != 0 && ctx.Memory.IsWritable(ctx.Arg(3), 8)) ctx.Write(ctx.Arg(3), 0x504F5752u);
        ctx.Runtime.Trace.Info($"PowerSettingRegisterNotification(flags=0x{ctx.Arg32(1):X}) accepted; virtual session never suspends",
            ctx.Process.Id, ctx.Thread.Id);
        return 0;
    }

    [VirtualApi("powrprof.dll", "PowerSettingUnregisterNotification", ApiCategory.System)]
    [VirtualApi("api-ms-win-power-setting-l1-1-0.dll", "PowerSettingUnregisterNotification", ApiCategory.System)]
    private static ulong PowerSettingUnregisterNotification(ApiCallContext ctx) => 0;

    [VirtualApi("ntdll.dll", "NtPowerInformation", ApiCategory.System, "ntdll!ZwPowerInformation")]
    private static ulong NtPowerInformation(ApiCallContext ctx)
    {
        var level = ctx.Arg32(0);
        var output = ctx.Arg(3);
        var outputLength = (int)Math.Min(ctx.Arg32(4), 0x1000);
        if (output != 0 && outputLength > 0 && ctx.Memory.IsWritable(output, (ulong)outputLength))
            ctx.WriteBytes(output, new byte[outputLength]);
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
            ctx.Runtime.Trace.Info($"NtPowerInformation: level={level}, outputLength={outputLength}", ctx.Process.Id, ctx.Thread.Id);
        return NtStatus.Success;
    }

    // --- library / module loading --------------------------------------------------
    [VirtualApi("kernel32.dll", "GetModuleHandleW", ApiCategory.Library)]
    private static ulong GetModuleHandleW(ApiCallContext ctx) =>
        GetModuleHandle(ctx, ctx.Arg(0) == 0 ? null : ctx.ReadUnicodeString(ctx.Arg(0)));

    [VirtualApi("kernel32.dll", "GetModuleHandleA", ApiCategory.Library)]
    private static ulong GetModuleHandleA(ApiCallContext ctx) =>
        GetModuleHandle(ctx, ctx.Arg(0) == 0 ? null : ctx.ReadAnsiString(ctx.Arg(0)));

    [VirtualApi("kernel32.dll", "GetModuleHandleExW", ApiCategory.Library, "kernelbase!GetModuleHandleExW")]
    [VirtualApi("kernel32.dll", "GetModuleHandleExA", ApiCategory.Library, "kernelbase!GetModuleHandleExA")]
    private static ulong GetModuleHandleEx(ApiCallContext ctx)
    {
        if (ctx.Arg(2) == 0 || (ctx.Arg32(0) & ~7u) != 0 || (ctx.Arg32(0) & 3) == 3)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        ctx.Write(ctx.Arg(2), 0UL);
        var module = (ctx.Arg32(0) & 4) != 0 ? ctx.Process.FindModule(ctx.Arg(1))?.BaseAddress ?? 0 :
            GetModuleHandle(ctx, ctx.Arg(1) == 0 ? null : ctx.Name.EndsWith('W')
                ? ctx.ReadUnicodeString(ctx.Arg(1)) : ctx.ReadAnsiString(ctx.Arg(1)));
        if (module == 0)
        {
            ctx.SetLastError(126);
            return 0;
        }
        ctx.Write(ctx.Arg(2), module);
        return 1;
    }

    private static ulong GetModuleHandle(ApiCallContext ctx, string? name)
    {
        if (string.IsNullOrEmpty(name) || MatchesMainImage(ctx, name)) return ctx.Process.Image?.BaseAddress ?? 0;
        name = ctx.Runtime.ResolveLibraryName(name);
        var managed = ctx.Process.FindModuleByName(name);
        if (managed is not null) return managed.BaseAddress;
        ctx.Runtime.Trace.Info($"GetModuleHandle: module '{name}' is not loaded; probing host", ctx.Process.Id, ctx.Thread.Id);
        if (ctx.Runtime.Options.WindowsInstallationRoot is not null || ctx.Runtime.FindImportedLibrary(name) is not null || ctx.Runtime.IsDllRedirectPath(name) ||
            (ctx.Runtime.Apis.IsPartiallyImagined(name) &&
                (!ImaginedRuntime.IsHostSystemModule(name) ||
                    ApiRegistry.NormalizeModule(name) is "msvcrt" or "ucrtbase")))
        {
            ctx.Runtime.Trace.Info($"GetModuleHandle: module '{name}' not found (virtual installation)", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(126);
            return 0;
        }
        try
        {
            var handle = ctx.Runtime.NativeApis.GetModuleHandle(name);
            if (handle == IntPtr.Zero)
            {
                ctx.Runtime.Trace.Info($"GetModuleHandle: module '{name}' not found (host)", ctx.Process.Id, ctx.Thread.Id);
                ctx.SetLastError(126);
            }
            return (ulong)(long)handle;
        }
        catch (NtFileException ex)
        {
            ctx.SetLastError(Win32FromStatus(ex.Status));
            return 0;
        }
    }

    [VirtualApi("kernel32.dll", "GetProcAddress", ApiCategory.Library)]
    private static ulong GetProcAddress(ApiCallContext ctx)
    {
        try { return ResolveProcedureAddress(ctx, ctx.Arg(0), ctx.Arg(1)); }
        catch (NtFileException ex)
        {
            ctx.SetLastError(Win32FromStatus(ex.Status));
            return 0;
        }
    }

    [VirtualApi("ntdll.dll", "LdrGetProcedureAddress", ApiCategory.Library)]
    private static ulong LdrGetProcedureAddress(ApiCallContext ctx)
    {
        if (ctx.Arg(3) == 0) return NtStatus.InvalidParameter;
        var name = ctx.Arg(1);
        if (name == 0 && ctx.Arg32(2) > ushort.MaxValue) return NtStatus.InvalidParameter;
        var address = name == 0
            ? ResolveProcedureAddress(ctx, ctx.Arg(0), ctx.Arg32(2))
            : ResolveProcedureAddress(ctx, ctx.Arg(0), 0,
                System.Text.Encoding.ASCII.GetString(ctx.Memory.ReadBytes(
                    ctx.Memory.Read<ulong>(name + 8), ctx.Memory.Read<ushort>(name))));
        ctx.Memory.Write(ctx.Arg(3), address);
        return address == 0 ? NtStatus.EntrypointNotFound : NtStatus.Success;
    }

    private static ulong ResolveProcedureAddress(ApiCallContext ctx, ulong module, ulong namePtr, string? exportName = null)
    {
        var requested = exportName ?? (module != 0 && namePtr >= 0x1_0000 ? ctx.ReadAnsiString(namePtr) : null);
        var address = namePtr < 0x1_0000 && exportName is null
            ? ctx.Runtime.ResolveExport(ctx.Process, module, null, (ushort)namePtr)
            : ctx.Runtime.ResolveExport(ctx.Process, module, requested);
        if (requested is not null && ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
            ctx.Runtime.Trace.Info($"GetProcAddress: module=0x{module:X}, name={requested}, address=0x{address:X}",
                ctx.Process.Id, ctx.Thread.Id);
        else if (requested is not null && requested.StartsWith("Lsa", StringComparison.Ordinal) &&
            (requested.Contains("Policy", StringComparison.Ordinal) || requested.Contains("Lookup", StringComparison.Ordinal)))
            ctx.Runtime.Trace.Info($"GetProcAddress: module=0x{module:X}, name={requested}, address=0x{address:X}",
                ctx.Process.Id, ctx.Thread.Id);
        if (address == 0) ctx.SetLastError(127);
        return address;
    }

    /// <summary>
    /// Guest-mapped modules are not visible to the host loader, so a native FormatMessageW called
    /// by guest code with FORMAT_MESSAGE_FROM_HMODULE (or lpSource == 0, meaning "the calling
    /// module") cannot see the guest image's message table.  Load the backing file as a datafile
    /// once and retry with that handle.  System/string sources still go straight to the host.
    /// </summary>
    [VirtualApi("kernel32.dll", "FormatMessageW", ApiCategory.System)]
    private static ulong FormatMessageW(ApiCallContext ctx)
    {
        var flags = ctx.Arg32(0);
        var source = ctx.Arg(1);
        var messageId = ctx.Arg32(2);
        var languageId = ctx.Arg32(3);
        var buffer = ctx.Arg(4);
        var size = ctx.Arg32(5);
        var arguments = ctx.Arg(6);
        const uint FromModule = 0x0000_0800;
        if ((flags & FromModule) != 0)
        {
            var path = source == 0
                ? FindCallerModulePath(ctx)
                : ctx.Process.FindModule(source)?.Image.Path;
            if (path is not null)
            {
                var module = LoadResourceModule(ctx, path);
                if (module == 0) return 0;
                var result = NativeFormatMessageW(flags, module, messageId, languageId, (nint)(long)buffer, size, (nint)(long)arguments);
                if (result == 0) ctx.SetLastError(MarshalGetLastError());
                return result;
            }
            if (source == 0)
            {
                ctx.SetLastError(Win32Error.InvalidHandle);
                return 0;
            }
        }
        var formatted = NativeFormatMessageW(flags, (nint)(long)source, messageId, languageId, (nint)(long)buffer, size, (nint)(long)arguments);
        if (formatted == 0) ctx.SetLastError(MarshalGetLastError());
        return formatted;
    }

    private static string? FindCallerModulePath(ApiCallContext ctx)
    {
        foreach (var module in ctx.Process.LoadedModules)
            if (module.ContainsAddress(ctx.ReturnAddress)) return module.Image.Path;
        return ctx.Process.Image?.Image.Path;
    }

    private static nint LoadResourceModule(ApiCallContext ctx, string path)
    {
        try
        {
            path = ctx.Process.FileSystem.MapImagePath(path);
            var handle = ctx.Runtime.ResourceModules.Load(path, out var error);
            if (handle == 0) ctx.SetLastError(error);
            return handle;
        }
        catch (NtFileException ex)
        {
            ctx.SetLastError(Win32FromStatus(ex.Status));
            return 0;
        }
    }

    [VirtualApi("user32.dll", "LoadStringW", ApiCategory.Library,
        "kernel32!LoadStringW", "api-ms-win-core-libraryloader-l1-2-0!LoadStringW")]
    private static ulong LoadStringW(ApiCallContext ctx)
    {
        var module = ResourceModuleFor(ctx, ctx.Arg(0));
        if (module == 0) return 0;
        var result = NativeLoadStringW(module, ctx.Arg32(1), (nint)(long)ctx.Arg(2), ctx.ArgInt32(3));
        if (result == 0) ctx.SetLastError(MarshalGetLastError());
        return (uint)result;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", EntryPoint = "LoadStringW", SetLastError = true)]
    private static extern int NativeLoadStringW(nint module, uint id, nint buffer, int capacity);

    /// <summary>
    /// Resource lookup is forwarded to the host with the guest module loaded as a data file.  The
    /// guest kernel32 walks the resource directory of a module that this runtime mapped by hand,
    /// and its MUI fallback (ConsoleLogon loads its strings from <c>zh-CN\ConsoleLogon.dll.mui</c>)
    /// depends on the guest loader's module list, which does not contain that mapping.
    /// </summary>
    private static nint ResourceModuleFor(ApiCallContext ctx, ulong handle)
    {
        var mapped = handle == 0 ? ctx.Process.Image : ctx.Process.FindModule(handle);
        if (mapped?.Image.Path is { } path) return LoadResourceModule(ctx, path);
        if (handle == 0) ctx.SetLastError(Win32Error.InvalidHandle);
        return (nint)(long)handle;
    }

    [VirtualApi("kernel32.dll", "FindResourceExW", ApiCategory.Library)]
    private static ulong FindResourceExW(ApiCallContext ctx)
    {
        var module = ResourceModuleFor(ctx, ctx.Arg(0));
        if (module == 0) return 0;
        var result = NativeFindResourceExW(module, (nint)(long)ctx.Arg(1), (nint)(long)ctx.Arg(2), (ushort)ctx.Arg32(3));
        if (result == 0) ctx.SetLastError(MarshalGetLastError());
        return (ulong)(long)result;
    }

    [VirtualApi("kernel32.dll", "FindResourceW", ApiCategory.Library)]
    private static ulong FindResourceW(ApiCallContext ctx)
    {
        var module = ResourceModuleFor(ctx, ctx.Arg(0));
        if (module == 0) return 0;
        var result = NativeFindResourceW(module, (nint)(long)ctx.Arg(1), (nint)(long)ctx.Arg(2));
        if (result == 0) ctx.SetLastError(MarshalGetLastError());
        return (ulong)(long)result;
    }

    [VirtualApi("kernel32.dll", "LoadResource", ApiCategory.Library)]
    private static ulong LoadResource(ApiCallContext ctx)
    {
        var module = ResourceModuleFor(ctx, ctx.Arg(0));
        if (module == 0) return 0;
        var result = NativeLoadResource(module, (nint)(long)ctx.Arg(1));
        if (result == 0) ctx.SetLastError(MarshalGetLastError());
        return (ulong)(long)result;
    }

    [VirtualApi("kernel32.dll", "LockResource", ApiCategory.Library)]
    private static ulong LockResource(ApiCallContext ctx) => (ulong)(long)NativeLockResource((nint)(long)ctx.Arg(0));

    [VirtualApi("kernel32.dll", "SizeofResource", ApiCategory.Library)]
    private static ulong SizeofResource(ApiCallContext ctx)
    {
        var module = ResourceModuleFor(ctx, ctx.Arg(0));
        if (module == 0) return 0;
        var result = NativeSizeofResource(module, (nint)(long)ctx.Arg(1));
        if (result == 0) ctx.SetLastError(MarshalGetLastError());
        return result;
    }

    [VirtualApi("kernel32.dll", "FreeResource", ApiCategory.Library)]
    private static ulong FreeResource(ApiCallContext ctx) => 0;

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "FindResourceExW",
        CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern nint NativeFindResourceExW(nint module, nint type, nint name, ushort language);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "FindResourceW",
        CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern nint NativeFindResourceW(nint module, nint name, nint type);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "LoadResource", SetLastError = true)]
    private static extern nint NativeLoadResource(nint module, nint info);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "LockResource", SetLastError = true)]
    private static extern nint NativeLockResource(nint data);

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "SizeofResource", SetLastError = true)]
    private static extern uint NativeSizeofResource(nint module, nint info);

    private static int MarshalGetLastError() =>
        (int)System.Runtime.InteropServices.Marshal.GetLastWin32Error();

    [System.Runtime.InteropServices.DllImport("kernel32.dll", EntryPoint = "FormatMessageW",
        CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
    private static extern uint NativeFormatMessageW(uint flags, nint source, uint messageId, uint languageId,
        nint buffer, uint size, nint arguments);

    [VirtualApi("kernel32.dll", "GetModuleFileNameW", ApiCategory.Library)]
    private static ulong GetModuleFileNameW(ApiCallContext ctx)
    {
        var module = ctx.Arg(0);
        var buffer = ctx.Arg(1);
        var size = (int)Math.Min(ctx.Arg32(2), int.MaxValue);
        var mapped = module == 0 ? ctx.Process.Image : ctx.Process.FindModule(module);
        if (mapped is null)
        {
            ctx.SetLastError(126);
            return 0;
        }
        var value = ModuleGuestPath(ctx, mapped.Image.Path ?? ctx.Process.ImagePath);
        var returnValue = WriteUtf16(ctx, buffer, size, value);
        if (returnValue + 1 > (ulong)size) ctx.SetLastError(122);
        return returnValue;
    }

    [VirtualApi("kernel32.dll", "LoadLibraryW", ApiCategory.Library)]
    private static ulong LoadLibraryW(ApiCallContext ctx) => LoadLibrary(ctx, ReadUnicodeArg(ctx, 0));

    [VirtualApi("kernel32.dll", "LoadLibraryA", ApiCategory.Library)]
    private static ulong LoadLibraryA(ApiCallContext ctx) =>
        LoadLibrary(ctx, ctx.Arg(0) == 0 ? null : ctx.ReadAnsiString(ctx.Arg(0)));

    [VirtualApi("kernel32.dll", "LoadLibraryExW", ApiCategory.Library, "kernelbase!LoadLibraryExW")]
    [VirtualApi("kernel32.dll", "LoadLibraryExA", ApiCategory.Library, "kernelbase!LoadLibraryExA")]
    private static ulong LoadLibraryEx(ApiCallContext ctx)
    {
        if (ctx.Arg(0) == 0 || ctx.Arg(1) != 0)
        {
            ctx.SetLastError(Win32Error.InvalidParameter);
            return 0;
        }
        var name = ctx.Name.EndsWith('W') ? ctx.ReadUnicodeString(ctx.Arg(0)) : ctx.ReadAnsiString(ctx.Arg(0));
        var flags = ctx.Arg32(2);
        const uint searchSystem32 = 0x0800;
        const uint searchSystem32NoForwarder = 0x4000;
        if ((flags & ~(0x1F6Au | searchSystem32NoForwarder)) != 0)
        {
            ctx.Runtime.Trace.Warn($"{ctx.Name}: unsupported flags=0x{flags:X8}, module={name}", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(Win32Error.NotSupported);
            return 0;
        }
        if ((flags & (searchSystem32 | searchSystem32NoForwarder)) != 0 &&
            ctx.Runtime.Options.WindowsInstallationRoot is { } root && !Path.IsPathRooted(name))
        {
            name = ctx.Runtime.ResolveLibraryName(name, ctx.Process.FindModule(ctx.ReturnAddress)?.Image.Path);
            if (!Path.IsPathRooted(name)) name = Path.Combine(root, "Windows", "System32", name);
        }
        if ((flags & 0x62) != 0)
        {
            var path = ResolveManagedLibraryPath(ctx, name);
            if (path is not null) return (ulong)LoadResourceModule(ctx, path);
            ctx.SetLastError(126);
            return 0;
        }
        if ((flags & 0x1100) != 0)
        {
            if ((flags & 0x100) != 0 && !Path.IsPathFullyQualified(name))
            {
                ctx.SetLastError(Win32Error.InvalidParameter);
                return 0;
            }
            using (ctx.Process.PushLibrarySearch(flags)) return LoadLibrary(ctx, name);
        }
        return LoadLibrary(ctx, name);
    }

    [VirtualApi("ntdll.dll", "LdrLoadDll", ApiCategory.Library)]
    private static ulong LdrLoadDll(ApiCallContext ctx)
    {
        if (ctx.Arg(2) == 0 || ctx.Arg(3) == 0) return NtStatus.InvalidParameter;
        ctx.Write(ctx.Arg(3), 0UL);
        // kernelbase's LoadLibraryExW always passes a characteristics pointer (and may pass a
        // search path) and treats STATUS_NOT_SUPPORTED from LdrLoadDll as a critical failure that
        // it answers with RaiseFailFastException.  Neither field changes which module to map for
        // our loader, so keep loading normally instead of rejecting the call.
        if (ctx.Arg(1) != 0 && ctx.Read<uint>(ctx.Arg(1)) != 0)
            ctx.Runtime.Trace.Info($"LdrLoadDll: DllCharacteristics=0x{ctx.Read<uint>(ctx.Arg(1)):X8} ignored",
                ctx.Process.Id, ctx.Thread.Id);
        var length = ctx.Read<ushort>(ctx.Arg(2));
        var buffer = ctx.Read<ulong>(ctx.Arg(2) + 8);
        if ((length & 1) != 0 || length == 0 || buffer == 0) return NtStatus.InvalidParameter;
        var name = System.Text.Encoding.Unicode.GetString(ctx.ReadBytes(buffer, length));
        if (ctx.Arg(0) != 0)
        {
            // DllPath overrides the search path; the plain module name still resolves through the
            // installation's standard directories, so ignore the override.
            var searchLength = ctx.Read<ushort>(ctx.Arg(0));
            var searchBuffer = ctx.Read<ulong>(ctx.Arg(0) + 8);
            var search = searchLength is > 0 and < 1024 && searchBuffer != 0
                ? System.Text.Encoding.Unicode.GetString(ctx.ReadBytes(searchBuffer, searchLength))
                : "";
            ctx.Runtime.Trace.Info($"LdrLoadDll: search path '{search}' ignored for module '{name}'",
                ctx.Process.Id, ctx.Thread.Id);
        }
        var module = LoadLibrary(ctx, name);
        var error = ctx.LastError;
        ctx.Write(ctx.Arg(3), module);
        return module != 0 ? NtStatus.Success : error switch
        {
            126 => 0xC0000135u, // STATUS_DLL_NOT_FOUND
            193 => 0xC000007Bu, // STATUS_INVALID_IMAGE_FORMAT
            5 => NtStatus.AccessDenied,
            _ => NtStatus.NotSupported
        };
    }

    [VirtualApi("ntdll.dll", "LdrGetDllHandle", ApiCategory.Library)]
    private static ulong LdrGetDllHandle(ApiCallContext ctx)
    {
        if (ctx.Arg(2) == 0 || ctx.Arg(3) == 0) return NtStatus.InvalidParameter;
        ctx.Write(ctx.Arg(3), 0UL);
        var length = ctx.Read<ushort>(ctx.Arg(2));
        var buffer = ctx.Read<ulong>(ctx.Arg(2) + 8);
        if ((length & 1) != 0 || length == 0 || buffer == 0) return NtStatus.InvalidParameter;
        var module = GetModuleHandle(ctx, System.Text.Encoding.Unicode.GetString(ctx.ReadBytes(buffer, length)));
        ctx.Write(ctx.Arg(3), module);
        return module == 0 ? 0xC0000135u : NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "LdrQueryProcessModuleInformation", ApiCategory.Library)]
    private static ulong LdrQueryProcessModuleInformation(ApiCallContext ctx)
    {
        const int headerSize = 8;
        const int entrySize = 296;
        const int pathOffset = 40;
        var modules = ctx.Process.LoadedModules;
        if (ctx.Process.Image is { } image)
            modules = modules.Where(m => m.BaseAddress != image.BaseAddress).Prepend(image).ToArray();

        var size = checked(headerSize + modules.Count * entrySize);
        var outputLength = ctx.Arg(2);
        if (outputLength != 0)
        {
            if (!ctx.Memory.IsWritable(outputLength, 4)) return NtStatus.AccessViolation;
            ctx.Write(outputLength, (uint)size);
        }
        if (ctx.Arg32(1) < (uint)size) return NtStatus.InfoLengthMismatch;
        if (!ctx.Memory.IsWritable(ctx.Arg(0), (ulong)size)) return NtStatus.AccessViolation;

        var data = new byte[size];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32LittleEndian(data, modules.Count);
        var encoding = System.Text.CodePagesEncodingProvider.Instance.GetEncoding(0) ?? System.Text.Encoding.ASCII;
        for (int i = 0; i < modules.Count; i++)
        {
            var module = modules[i];
            var entry = data.AsSpan(headerSize + i * entrySize, entrySize);
            var path = ModuleGuestPath(ctx, module.Image.Path ?? module.Image.FileName);
            var pathBytes = encoding.GetBytes(path);
            if (pathBytes.Length >= entrySize - pathOffset)
                pathBytes = encoding.GetBytes(module.Image.FileName);
            var bytes = pathBytes.AsSpan(0, Math.Min(pathBytes.Length, entrySize - pathOffset - 1));
            bytes.CopyTo(entry[pathOffset..]);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt64LittleEndian(entry[16..], module.BaseAddress);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(entry[24..], (uint)module.SizeOfImage);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(entry[32..], (ushort)i);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(entry[36..], ushort.MaxValue);
            System.Buffers.Binary.BinaryPrimitives.WriteUInt16LittleEndian(entry[38..], (ushort)(bytes.LastIndexOf((byte)'\\') + 1));
        }
        ctx.WriteBytes(ctx.Arg(0), data);
        return NtStatus.Success;
    }

    private static ulong LoadLibrary(ApiCallContext ctx, string? name)
    {
        ulong result;
        try { result = LoadLibraryCore(ctx, name); }
        catch (NtFileException ex)
        {
            ctx.SetLastError(Win32FromStatus(ex.Status));
            return 0;
        }
        catch (Exception ex) when (ex is IOException or BadImageFormatException or System.Xml.XmlException)
        {
            ctx.Runtime.Trace.Warn($"{ctx.Name}('{name}') failed: {ex}", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(14001);
            return 0;
        }
        if (ctx.Runtime.Options.MatchesTraceCommand(ctx.Process))
            ctx.Runtime.Trace.Info($"LoadLibrary('{name}') -> 0x{result:X}, lastError={ctx.LastError}",
                ctx.Process.Id, ctx.Thread.Id);
        return result;
    }

    private static ulong LoadLibraryCore(ApiCallContext ctx, string? name)
    {
        if (string.IsNullOrEmpty(name)) return 0;
        if (VirtualImagePolicy.IsMissingModule(name))
        {
            ctx.Runtime.Trace.Info($"LoadLibrary('{name}') presented as missing so the guest takes its non-WinRT fallback",
                ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(126); // ERROR_MOD_NOT_FOUND
            return 0;
        }
        name = ctx.Runtime.ResolveLibraryName(name, ctx.Process.FindModule(ctx.ReturnAddress)?.Image.Path);
        if (ctx.Process.FindModuleByName(name) is { } existing) return existing.BaseAddress;
        if (ctx.Runtime.Options.PreferHostSystemDlls && ctx.Runtime.Options.AllowNativeForwarding &&
            ctx.Runtime.Options.ImportPolicy != ImportPolicy.ManagedOnly && ImaginedRuntime.IsHostSystemModule(name) &&
            // A partially imagined module must stay guest-mapped: its redirected export entries are
            // the only thing that routes calls (including internal and delay-loaded ones) to the
            // managed implementation.  Loading the host copy would silently bypass them.
            !ctx.Runtime.Apis.IsPartiallyImagined(name) &&
            ApiRegistry.NormalizeModule(name) is not ("msvcrt" or "ucrtbase"))
        {
            var hostModule = ctx.Runtime.NativeApis.GetModuleHandle(name);
            if (hostModule != 0) return (ulong)(long)hostModule;
        }

        try
        {
            var managedPath = ResolveManagedLibraryPath(ctx, name);
            if (managedPath is not null)
            {
                if (ctx.Runtime.Options.AllowNativeForwarding && ctx.Runtime.Options.ImportPolicy != ImportPolicy.ManagedOnly &&
                    ctx.Runtime.ShouldLoadLibraryNatively(managedPath))
                {
                    var native = ctx.Runtime.NativeApis.LoadLibrary(managedPath);
                    if (native == 0) ctx.SetLastError(126);
                    return native;
                }
                var module = ctx.Process.LoadManagedLibrary(managedPath);
                if (module is null)
                {
                    ctx.SetLastError(193); // ERROR_BAD_EXE_FORMAT
                    return 0;
                }
                return module.BaseAddress;
            }
        }
        catch (Exception ex) when (ex is BadImageFormatException or InvalidOperationException or IOException)
        {
            ctx.Runtime.Trace.Warn($"{ctx.Name}('{name}') failed: {ex.Message}", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(ex is FileNotFoundException or DirectoryNotFoundException ? 126 : 193);
            return 0;
        }

        if (ctx.Runtime.Options.WindowsInstallationRoot is not null || ctx.Runtime.Apis.IsPartiallyImagined(name))
        {
            ctx.SetLastError(126);
            return 0;
        }
        if (!ctx.Runtime.Options.AllowNativeForwarding)
        {
            ctx.SetLastError(Win32Error.CallNotImplemented);
            return 0;
        }

        var handle = ctx.Runtime.NativeApis.LoadLibrary(name);
        if (handle == 0)
        {
            ctx.SetLastError(126);
            return 0;
        }
        return handle;
    }

    [VirtualApi("kernel32.dll", "FreeLibrary", ApiCategory.Library)]
    private static ulong FreeLibrary(ApiCallContext ctx)
    {
        var mapped = ctx.Process.FindModule(ctx.Arg(0));
        if (mapped is not null)
        {
            // Diagnostic: LogonUI unloads the logon controller at a very specific point; the guest
            // stack shows whether that is the clean hand-off or an error path.
            var frames = new System.Text.StringBuilder();
            for (var i = 0; i < 12 && ctx.ReturnAddressSlot != 0; i++)
            {
                try { frames.Append(' ').Append(ctx.Process.DescribeAddress(ctx.Memory.Read<ulong>(ctx.ReturnAddressSlot + (ulong)i * 8))); }
                catch { break; }
            }
            ctx.Runtime.Trace.Emit(TraceKind.Image, $"FreeLibrary({mapped.Image.FileName}) ignored; modules live for the process lifetime; " +
                $"caller={ctx.Process.DescribeAddress(ctx.ReturnAddress)}; stack:{frames}", ctx.Process.Id, ctx.Thread.Id);
            return 1;
        }
        return 1;
    }

    [VirtualApi("ntdll.dll", "LdrUnloadDll", ApiCategory.Library)]
    private static ulong LdrUnloadDll(ApiCallContext ctx)
    {
        if (ctx.Process.FindModule(ctx.Arg(0)) is null) return NtStatus.InvalidHandle;
        FreeLibrary(ctx);
        return NtStatus.Success;
    }

    [VirtualApi("kernel32.dll", "GetModuleFileNameA", ApiCategory.Library)]
    private static ulong GetModuleFileNameA(ApiCallContext ctx)
    {
        var size = (int)Math.Min(ctx.Arg32(2), int.MaxValue);
        var mapped = ctx.Arg(0) == 0 ? ctx.Process.Image : ctx.Process.FindModule(ctx.Arg(0));
        var value = ModuleGuestPath(ctx, mapped?.Image.Path ?? ctx.Process.ImagePath);
        return WriteAnsi(ctx, ctx.Arg(1), size, value);
    }

    private static string ModuleGuestPath(ApiCallContext c, string path)
    {
        foreach (var drive in c.Process.FileSystem.Drives.OrderByDescending(d => d.HostDirectory.Length))
        {
            var relative = Path.GetRelativePath(drive.HostDirectory, path);
            if (relative != ".." && !relative.StartsWith("..\\", StringComparison.Ordinal) && !Path.IsPathRooted(relative))
                return drive.RootPath + (relative == "." ? "" : relative);
        }
        return path;
    }

    private static string? ResolveManagedLibraryPath(ApiCallContext ctx, string name)
        => ctx.Process.FindLibraryPath(name, ctx.Process.FindModule(ctx.ReturnAddress)?.Image.Path,
            ctx.Runtime.Apis.IsPartiallyImagined(name));

    private static bool MatchesMainImage(ApiCallContext ctx, string name)
    {
        var image = ctx.Process.Image;
        if (image is null) return false;
        var fileName = Path.GetFileName(name);
        if (string.Equals(fileName, image.Image.FileName, StringComparison.OrdinalIgnoreCase)) return true;
        return string.Equals(name, ctx.Process.ImagePath, StringComparison.OrdinalIgnoreCase);
    }

    private static void WriteSystemTime(ApiCallContext ctx, ulong address, DateTime time)
    {
        if (address == 0) return;
        var values = new ushort[]
        {
            (ushort)time.Year, (ushort)time.Month, (ushort)time.DayOfWeek, (ushort)time.Day,
            (ushort)time.Hour, (ushort)time.Minute, (ushort)time.Second, (ushort)time.Millisecond
        };
        for (var i = 0; i < values.Length; i++) ctx.Memory.Write(address + (ulong)(i * 2), values[i]);
    }

    private static void WriteSystemInfo(ApiCallContext ctx, ulong address)
    {
        if (address == 0) return;
        ctx.Memory.Write(address, (ushort)9);                      // PROCESSOR_ARCHITECTURE_AMD64
        ctx.Memory.Write(address + 4, 0x1000u);                    // page size
        ctx.Memory.Write(address + 8, 0x0000_0000_0001_0000UL);    // minimum application address
        ctx.Memory.Write(address + 16, 0x0000_7FFF_FFFF_FFFFUL);   // maximum application address
        ctx.Memory.Write(address + 24, (ulong)Environment.ProcessorCount);
        ctx.Memory.Write(address + 32, (uint)Environment.ProcessorCount);
        ctx.Memory.Write(address + 36, 8664u);                     // processor type
        ctx.Memory.Write(address + 40, 0x10000u);                  // allocation granularity
        ctx.Memory.Write(address + 44, (ushort)6);
        ctx.Memory.Write(address + 46, (ushort)0);
    }
}
