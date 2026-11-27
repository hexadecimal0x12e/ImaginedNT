using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ImaginedNT.Core.Pe;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Runtime;
using ImaginedNT.Core.Security;
using ImaginedNT.AppShared.Gui;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal sealed partial class VirtualWindowsSystem
{
    internal bool UsesWindowsImages => _runtime.Installation is not null;

    internal Task StartSystemConsoleAsync(uint id, bool automatic = false)
    {
        if (!UsesWindowsImages) throw new NotSupportedException("系统控制台仅适用于 Windows 镜像会话。");
        VirtualInteractiveSession s;
        lock (_gate) s = _sessions.FirstOrDefault(s => s.Id == id) ?? throw new ArgumentException("会话不存在。");
        return EnqueueAsync(s.Commands, async (c, token) =>
        {
            if (s.State != VirtualSessionState.Active || s.Shell is not { ExitCode: null } shell ||
                s.UserToken is not { } userToken || _runtime.WindowStations.GetInputDesktop(id) != s.Desktop)
                throw new UnauthorizedAccessException("只能在当前交互桌面为已登录用户启动系统控制台。");

            lock (_gate)
                if (automatic && s.SystemConsoles.Count != 0) return;

            await StartUserProcessOnDesktopAsync(s, shell, userToken, Path.Combine(_runtime.Installation!.SystemDirectory, "cmd.exe"),
                "\"C:\\Windows\\System32\\cmd.exe\"", token);
        });
    }

    private bool ConnectChildConsole(ImaginedProcess parent, ImaginedThread main, bool newConsole, string? title)
    {
        if (!UsesWindowsImages) return false;
        VirtualInteractiveSession? session;
        lock (_gate)
        {
            session = _sessions.FirstOrDefault(s => s.Id == main.Process.SessionId &&
                s.State is (VirtualSessionState.Active or VirtualSessionState.Locked) &&
                s.UserToken?.AuthenticationId == main.Process.Token.AuthenticationId &&
                parent.Token.AuthenticationId == main.Process.Token.AuthenticationId &&
                parent.StartupDesktop == s.Desktop && IsUserDesktopProcess(s, main.Process, s.Desktop.WindowStation.UserAuthenticationId));
            if (session is not null)
                newConsole |= !session.SystemConsoles.Any(h => h.Clients.Contains(parent));
        }
        if (session is null) return false;

        var host = ConnectSystemConsoleAsync(session, parent, main, newConsole, title, _shutdown.Token)
            .GetAwaiter().GetResult();
        if (host is null) return false;
        if (newConsole) _ = ShowChildConsoleAsync(host.Server!);
        return true;
    }

    private async Task<SystemConsole?> ConnectSystemConsoleAsync(VirtualInteractiveSession s, ImaginedProcess parent,
        ImaginedThread main, bool newConsole, string? title, CancellationToken token)
    {
        var client = main.Process;
        SystemConsole? host;
        lock (_gate)
        {
            token.ThrowIfCancellationRequested();
            if (s.State is not (VirtualSessionState.Active or VirtualSessionState.Locked))
                throw new InvalidOperationException("交互会话已关闭。");
            host = newConsole ? new SystemConsole() : s.SystemConsoles.FirstOrDefault(h =>
                h.Server is { ExitCode: null, IsTerminating: false } && h.Clients.Contains(parent));
            if (host is null) return null;
            if (newConsole) s.SystemConsoles.Add(host);
            host.Clients.Add(client);
        }

        try
        {
            if (newConsole)
                await StartConhostAsync(parent, "WinSta0\\Default", host.Device, server =>
                {
                    lock (_gate) host.Server = server;
                }, token);
            using var device = new ConDrvFileObject(@"\Device\ConDrv", host.Device.DeviceControl);
            client.Handles.Seed(ConDrvFileObject.ServerHandle, device, 0x0012_019F);
            host.Device.ConnectConDrvClient(main, token, title);
            return host;
        }
        catch
        {
            bool closeHost;
            lock (_gate)
            {
                host.Clients.Remove(client);
                closeHost = host.Clients.Count == 0 && s.SystemConsoles.Remove(host);
            }
            host.Device.DisconnectConDrvClient(client);
            if (closeHost || newConsole)
            {
                host.Device.Complete();
                await StopProcessAsync(host.Server);
            }
            throw;
        }
    }

    private async Task ShowSystemConsoleAsync(ImaginedProcess server, CancellationToken token)
    {
        var manager = GuiLibrary.GetManager(_runtime);
        var window = await WaitForConhostWindowAsync(manager, server, token);
        if (!window.Maximized && !window.Minimized)
        {
            var positions = manager.Snapshot().Where(w => w.Handle != window.Handle && w.Desktop == window.Desktop &&
                !w.IsChild && !w.Minimized && w.ClassName.Equals("ConsoleWindowClass", StringComparison.OrdinalIgnoreCase))
                .Select(w => (w.Outer.X, w.Outer.Y)).ToHashSet();
            var rect = window.Outer;
            var offset = 0;
            while (rect.X + offset + 48 < manager.ScreenWidth && rect.Y + offset + 48 < manager.ScreenHeight &&
                positions.Contains((rect.X + offset, rect.Y + offset)))
                offset += 24;
            if (offset != 0)
                manager.MoveWindow(window.Handle, rect.X + offset, rect.Y + offset, rect.Width, rect.Height);
        }
        PresentSystemConsole(manager, window, initialize: true);
    }

    private async Task ShowChildConsoleAsync(ImaginedProcess server)
    {
        try { await ShowSystemConsoleAsync(server, _shutdown.Token); }
        catch (OperationCanceledException) when (_shutdown.IsCancellationRequested) { }
        catch (Exception ex)
        {
            if (server.ExitCode is null) _runtime.Trace.Warn($"system console window failed: {ex}", server.Id);
        }
    }

    private async Task<ImaginedProcess> StartConhostAsync(ImaginedProcess parent, string desktop,
        VirtualConsole console, Action<ImaginedProcess> register, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var path = Path.Combine(_runtime.Installation!.SystemDirectory, "conhost.exe");
        var process = _runtime.CreateProcess(new ProcessCreateOptions
        {
            ImagePath = path,
            CommandLine = "\"C:\\Windows\\System32\\conhost.exe\" --server 0x4344",
            CurrentDirectory = parent.CurrentDirectory,
            ParentId = parent.Id,
            SessionId = parent.SessionId,
            Desktop = desktop,
            SandboxRoot = parent.FileSystem.Root,
            Token = parent.Token,
            IsRoot = false,
            Environment = parent.GetEnvironmentVariables()
        });
        register(process);
        using (var device = new ConDrvFileObject(@"\Device\ConDrv", console.DeviceControl))
            process.Handles.Seed(ConDrvFileObject.ServerHandle, device, 0x0012_019F, inheritable: true);
        process.Handles.Close(0);
        process.Handles.Close(1);
        process.Handles.Close(2);
        await Task.Run(() => { token.ThrowIfCancellationRequested(); process.LoadImage(path); }, token);
        if (!process.EnsureMainThread().Start()) throw new InvalidOperationException("conhost 主线程未能启动。");
        if (!console.WaitForServer(token, TimeSpan.FromSeconds(10)))
            throw new TimeoutException("conhost.exe 未在 10 秒内注册 ConDrv 服务端。");
        if (process.ExitCode is int exit)
            throw new InvalidOperationException($"conhost.exe 已退出，退出码 0x{unchecked((uint)exit):X8}。");
        return process;
    }

    private static async Task<WindowSnapshot> WaitForConhostWindowAsync(WindowManager manager, ImaginedProcess process,
        CancellationToken token)
    {
        WindowSnapshot? window = null;
        for (var i = 0; i < 100 && process.ExitCode is null; i++)
        {
            token.ThrowIfCancellationRequested();
            window = FindSystemConsoleWindow(manager, process.Id);
            if (window is not null) break;
            await Task.Delay(100, token);
        }
        if (process.ExitCode is int exitCode)
            throw new InvalidOperationException($"conhost.exe 已退出，退出码 0x{unchecked((uint)exitCode):X8}。");
        if (window is null) throw new TimeoutException("conhost.exe 未在 10 秒内创建桌面窗口。");
        return window;
    }

    internal void EnsureLogonConhost(uint sessionId, bool reopen = false)
    {
        ImaginedProcess? running = null;
        lock (_gate)
        {
            if (IsStopping || !UsesWindowsImages) return;
            var s = _sessions.FirstOrDefault(s => s.Id == sessionId);
            if (s is null || s.LogonUI is not { ExitCode: null, IsTerminating: false } ||
                s.Console is not { ForLogonUi: true } console ||
                s.SessionHost?.MainThread is not { IsFinished: false } client) return;
            if (s.LogonConhostTask is { IsCompleted: false })
            {
                if (reopen) running = s.LogonConhost;
            }
            else if (reopen || s.LogonConhostSource != console)
            {
                s.LogonConhostSource = console;
                s.LogonConhostTask = Task.Run(() => RunLogonConhostAsync(s, client, console, _shutdown.Token));
            }
        }
        if (running is not { ExitCode: null, IsTerminating: false }) return;
        var manager = GuiLibrary.GetManager(_runtime);
        if (FindSystemConsoleWindow(manager, running.Id) is { } window)
            PresentSystemConsole(manager, window);
    }

    private async Task RunLogonConhostAsync(VirtualInteractiveSession s, ImaginedThread client,
        VirtualConsole source, CancellationToken token)
    {
        var console = new VirtualConsole();
        ImaginedProcess? process = null;
        try
        {
            _runtime.Trace.Info($"logon conhost starting: session={s.Id}, screenVersion={source.ScreenVersion}", client.Process.Id);
            process = await StartConhostAsync(client.Process, "WinSta0\\Winlogon", console, p =>
            {
                process = p;
                lock (_gate)
                {
                    s.LogonConhost = p;
                    s.LogonConhostDevice = console;
                }
            }, token);
            console.ConnectConDrvClient(client, token, "登录");
            var manager = GuiLibrary.GetManager(_runtime);
            var window = await WaitForConhostWindowAsync(manager, process, token);
            PresentSystemConsole(manager, window, initialize: true);
            _runtime.Trace.Info($"logon conhost started: session={s.Id}, hwnd=0x{window.Handle:X}", process.Id);
            long version = -1;
            while (process.ExitCode is null && !process.IsTerminating && !client.IsFinished && !token.IsCancellationRequested)
            {
                lock (_gate)
                    if (s.Console != source || s.State == VirtualSessionState.Stopped) break;

                var current = source.ScreenVersion;
                if (version != current)
                {
                    console.PresentConDrvScreen(client.Process, source, token);
                    version = current;
                }
                console.RelayConDrvKeys(client.Process, source, token);
                await Task.Delay(60, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested || process is { IsTerminating: true }) { }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"logon conhost failed: session={s.Id}: {ex}", process?.Id ?? client.Process.Id);
        }
        finally
        {
            console.Complete();
            try { await StopProcessAsync(process); }
            finally
            {
                lock (_gate)
                {
                    s.LogonConhost = null;
                    s.LogonConhostDevice = null;
                }
            }
        }
    }

    private static WindowSnapshot? FindSystemConsoleWindow(WindowManager manager, int processId) =>
        manager.Snapshot().FirstOrDefault(w => w.ProcessId == processId && !w.IsChild &&
            w.ClassName.Equals("ConsoleWindowClass", StringComparison.OrdinalIgnoreCase));

    private static void PresentSystemConsole(WindowManager manager, WindowSnapshot window, bool initialize = false)
    {
        if (window.Minimized) manager.ShowWindow(window.Handle, Win32.SW_RESTORE);
        else if (!window.Visible)
        {
            manager.SetVisible(window.Handle, true);
            manager.PostMessage(window.Handle, Win32.WM_SHOWWINDOW, 1, 0);
        }

        if (manager.GetWindowRect(window.Handle, out var rect, out _) &&
            (rect.Width <= 1 || rect.Height <= 1 || rect.Right <= 0 || rect.Bottom <= 0 ||
             rect.X >= manager.ScreenWidth || rect.Y >= manager.ScreenHeight))
        {
            manager.ResizeWindow(window.Handle, 0, 0,
                rect.Width > 1 ? rect.Width : Math.Min(800, manager.ScreenWidth),
                rect.Height > 1 ? rect.Height : Math.Min(480, manager.ScreenHeight));
        }
        manager.Activate(window.Handle);
        if (initialize && manager.GetWindowRect(window.Handle, out _, out var client))
        {
            manager.NotifyWindowResized(window.Handle);
            manager.PostMessage(window.Handle, Win32.WM_SIZE, Win32.SIZE_RESTORED, Win32.MakeSize(client.Width, client.Height));
        }
        manager.Drawing?.Invalidate(window.Handle, erase: true);
        manager.PostMessage(window.Handle, Win32.WM_PAINT, 0, 0);
    }

    private async Task BootWindowsImagesAsync()
    {
        await Task.Run(InspectWindowsImages, _shutdown.Token);
        _runtime.Trace.Info($"guest SAM account domain ready: {_runtime.Security.DomainSid}");

        await StartAsync("smss", null, 0, "WinSta0\\Default", async (c, token) =>
        {
            var station = _runtime.WindowStations.CreateStation(0, "Service-0x0-3e7$");
            _runtime.WindowStations.CreateDesktop(station, "Default");
            await StartCsrssAsync(c.Process, 0, "Service-0x0-3e7$\\Default", token);
            var wininit = await StartWindowsImageAsync("wininit.exe", c.Process, 0, "Service-0x0-3e7$\\Default", token);
            await WaitForWindowsLsaAsync(wininit, token);
            var serviceDesktop = "Service-0x0-3e7$\\Default";
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k DcomLaunch -p -s DcomLaunch", critical: false);
            // The image's RpcEpMap.dll and rpcss.dll share the RPCSS service host.
            var rpcMapper = await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k rpcss -p", critical: false);
            await WaitForServiceEndpointAsync(rpcMapper, @"\RPC Control\epmapper", wininit, token);
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k termsvcs -p -s TermService", critical: false, serviceAccount: "NETWORK SERVICE", serviceName: "TermService");
            // The interactive session and its CSRSS must exist before LSM starts: LSM issues
            // SmStartCsr for every session it knows about during service initialisation and stops
            // the session again when smss cannot report a CSRSS process.  Preparing the console
            // session first lets SmpStartCsr answer with the real CSRSS process identifiers.
            var console = await PrepareWindowsSessionAsync(c, token);
            // LSM queries the machine account through \RPC Control\NETLOGON_LRPC while it starts;
            // the netlogon service host has to be listening before LSM is launched.
            var netlogon = await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k netsvcs -p -s Netlogon", critical: false);
            try
            {
                await WaitForServiceEndpointAsync(netlogon, @"\RPC Control\NETLOGON_LRPC", wininit, token);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _runtime.Trace.Warn($"netlogon endpoint not ready, continuing with LSM start: {ex.Message}", netlogon.Id);
            }
            var lsm = await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k DcomLaunch -p -s LSM", critical: false);
            await WaitForServiceEndpointAsync(lsm, @"\RPC Control\LSMApi", wininit, token);
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k netsvcs -p -s ProfSvc", critical: false);
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k netsvcs -p -s SessionEnv", critical: false);
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k netsvcs -p -s gpsvc", critical: false);
            await CompleteWindowsSessionAsync(console, c, token);
        }, true, body: (c, token) => ReadCommandsAsync(_commands, c, token), ct: _shutdown.Token);
    }

    private async Task<ImaginedProcess> WaitForWindowsLsaAsync(ImaginedProcess wininit, CancellationToken token)
    {
        _runtime.Trace.Info("waiting for Windows LSA_RPC_SERVER_ACTIVE");
        var started = Environment.TickCount64;
        while (Environment.TickCount64 - started < 60000)
        {
            token.ThrowIfCancellationRequested();
            if (wininit.ExitCode is not null || _runtime.IsBugChecked) throw new InvalidOperationException("Windows system initialization stopped before LSA became ready.");
            var lsa = _runtime.Processes.FirstOrDefault(p => p.SessionId == 0 && Path.GetFileName(p.ImagePath).Equals("lsass.exe", StringComparison.OrdinalIgnoreCase));
            if (lsa?.ExitCode is not null) throw new InvalidOperationException($"LSASS exited before becoming ready: 0x{unchecked((uint)lsa.ExitCode.Value):X8}.");
            if (lsa is not null && _runtime.Objects.Open<EventObject>(@"\BaseNamedObjects\LSA_RPC_SERVER_ACTIVE") is { IsSignaled: true })
            {
                if (_lsass != lsa)
                {
                    _lsass = lsa;
                    _runtime.Trace.Info("Windows security services ready", lsa.Id);
                }
                return lsa;
            }
            await Task.Delay(100, token);
        }
        throw new TimeoutException("Windows LSA_RPC_SERVER_ACTIVE was not signaled within 60 seconds.");
    }

    private async Task WaitForServiceEndpointAsync(ImaginedProcess service, string endpoint,
        ImaginedProcess wininit, CancellationToken token)
    {
        _runtime.Trace.Info($"waiting for Windows service endpoint: {endpoint}", service.Id);
        var started = Environment.TickCount64;
        while (Environment.TickCount64 - started < 60000)
        {
            token.ThrowIfCancellationRequested();
            if (wininit.ExitCode is not null || _runtime.IsBugChecked)
                throw new InvalidOperationException("Windows system initialization stopped before RPC became ready.");
            lock (_runtime.StateGate)
                if (_runtime.AlpcPorts.Any(p => !p.IsDisconnected &&
                    string.Equals(p.FullPath, endpoint, StringComparison.OrdinalIgnoreCase)))
                {
                    _runtime.Trace.Info($"Windows service endpoint ready: {endpoint}", service.Id);
                    return;
                }
            if (service.ExitCode is { } exit)
            {
                // The endpoint may have been registered in the poll interval right before the
                // service host exited; give it one last look before failing the boot.
                lock (_runtime.StateGate)
                    if (_runtime.AlpcPorts.Any(p => !p.IsDisconnected &&
                        string.Equals(p.FullPath, endpoint, StringComparison.OrdinalIgnoreCase)))
                    {
                        _runtime.Trace.Info($"Windows service endpoint ready: {endpoint}", service.Id);
                        return;
                    }
                throw new InvalidOperationException($"RPC endpoint mapper exited before registering its endpoint: 0x{unchecked((uint)exit):X8}.");
            }
            await Task.Delay(100, token);
        }
        throw new TimeoutException($"Windows service endpoint {endpoint} was not registered within 60 seconds.");
    }

    private async Task<VirtualInteractiveSession> PrepareWindowsSessionAsync(ImaginedProcessContext c, CancellationToken token)
    {
        var s = new VirtualInteractiveSession(_runtime.CreateSession(name: "Console").Id);
        lock (_gate) _sessions.Add(s);
        try
        {
            var station = _runtime.WindowStations.FindStation(s.Id, "WinSta0")!;
            s.Desktop = _runtime.WindowStations.FindDesktop(station, "Default")!;
            s.SecureDesktop = _runtime.WindowStations.CreateDesktop(station, "Winlogon");
            _runtime.WindowStations.CreateDesktop(station, "Disconnect").Security = SystemSecurity();
            s.Console = new VirtualConsole(forLogonUi: true);
            SetDesktopSecurity(s);
            _runtime.WindowStations.SwitchDesktop(s.SecureDesktop);
            var commandHost = await StartAsync("sessionhost", c.Process, s.Id, "WinSta0\\Winlogon", EmptyAsync,
                body: (host, ct) => ReadCommandsAsync(s.Commands, host, ct), ct: token);
            lock (_gate) s.SessionHost = commandHost;
            _runtime.Trace.Info($"session command host ready: session={s.Id}, pid={commandHost.Id}");
            await StartCsrssAsync(c.Process, s.Id, "WinSta0\\Default", token);
            _runtime.Trace.Info($"interactive session prepared before LSM: session={s.Id}");
            return s;
        }
        catch
        {
            SetState(s, VirtualSessionState.Stopped);
            throw;
        }
    }

    private async Task CompleteWindowsSessionAsync(VirtualInteractiveSession s, ImaginedProcessContext c, CancellationToken token)
    {
        try
        {
            var winlogon = await StartWindowsImageAsync("winlogon.exe", c.Process, s.Id, "WinSta0\\Winlogon", token, critical: false);
            lock (_gate) s.Winlogon = winlogon;
            _runtime.SetActiveConsoleSession(s.Id);
            _runtime.Trace.Info($"Windows Winlogon started: session={s.Id}, pid={winlogon.Id}");
            if (int.TryParse(Environment.GetEnvironmentVariable("IMAGINEDNT_LOGONUI_START_DELAY_MS"), out var logonDelay) &&
                logonDelay > 0)
            {
                _runtime.Trace.Info($"delaying LogonUI start by {logonDelay}ms for session initialization");
                await Task.Delay(logonDelay, token);
            }
            if (Environment.GetEnvironmentVariable("IMAGINEDNT_SKIP_HARNESS_LOGONUI") != "1")
                s.LogonUiStartup = StartWindowsLogonUiAsync(s, winlogon, _shutdown.Token);
        }
        catch
        {
            SetState(s, VirtualSessionState.Stopped);
            throw;
        }
    }

    private async Task<ImaginedProcess> StartWindowsImageAsync(string name, ImaginedProcess parent, uint sessionId,
        string desktop, CancellationToken token, string arguments = "", bool critical = true, string? serviceAccount = null,
        string? serviceName = null)
    {
        var path = Path.Combine(_runtime.Installation!.SystemDirectory, name);
        var groups = new List<SecurityPrincipal>
        {
            new("Everyone", "S-1-1-0"), new("Authenticated Users", "S-1-5-11"),
            new("Network Service", "S-1-5-20"), new("Service", "S-1-5-6"), new("All Services", "S-1-5-80-0")
        };
        if (serviceName is not null) groups.Add(new($"NT SERVICE\\{serviceName}", GetServiceSid(serviceName)));
        var processToken = serviceAccount is null ? _runtime.Security.SystemToken : new AccessToken(
            new SecurityPrincipal(serviceAccount, "S-1-5-20"),
            groups,
            ["SeChangeNotifyPrivilege", "SeImpersonatePrivilege", "SeCreateGlobalPrivilege"]);
        var process = _runtime.CreateProcess(new ProcessCreateOptions
        {
            ImagePath = path, CommandLine = $"\"C:\\Windows\\System32\\{name}\" {arguments}".TrimEnd(), CurrentDirectory = @"C:\Windows\System32",
            ParentId = parent.Id, SessionId = sessionId, Desktop = desktop, IsRoot = false, Token = processToken
        });
        try
        {
            _runtime.Trace.Info($"system component load begin: image={name}, path={path}, session={sessionId}, desktop={desktop}, account={serviceAccount ?? "SYSTEM"}", process.Id);
            await Task.Run(() => { token.ThrowIfCancellationRequested(); process.LoadImage(path); }, token);
            _runtime.Trace.Info($"system component load completed: image={name}, entry=0x{process.Image!.EntryPoint:X16}", process.Id);
            if (critical) lock (_gate) _critical.Add(process);
            if (!process.EnsureMainThread().Start()) throw new InvalidOperationException($"无法启动 {name}。");
            _runtime.Trace.Info($"system component thread started: image={name}, session={sessionId}", process.Id);
            return process;
        }
        catch
        {
            lock (_gate) _critical.Remove(process);
            await StopProcessAsync(process);
            throw;
        }
    }

    private static string GetServiceSid(string name)
    {
        var hash = SHA1.HashData(Encoding.Unicode.GetBytes(name.ToUpperInvariant()));
        return "S-1-5-80-" + string.Join('-', Enumerable.Range(0, 5)
            .Select(i => BinaryPrimitives.ReadUInt32LittleEndian(hash.AsSpan(i * 4, 4))));
    }

    private void RefreshWindowsSessions()
    {
        if (IsStopping) return;
        var processes = _runtime.Processes.Where(p => !p.IsTerminating && p.ExitCode is null).ToArray();
        foreach (var s in _sessions.Where(s => s.Winlogon is not null && s.State != VirtualSessionState.Stopped))
        {
            if (s.State == VirtualSessionState.SigningOut) continue;
            if (s.Winlogon!.ExitCode is not null)
            {
                s.LogonUI = s.Shell = null;
                s.UserToken = null;
                ResetSystemConsoles(s);
                SetState(s, VirtualSessionState.Stopped);
                continue;
            }

            s.LogonUI = processes.FirstOrDefault(p => p.SessionId == s.Id && IsImage(p, "LogonUI.exe"));
            var stationLogon = s.Desktop.WindowStation.UserAuthenticationId;
            var inputDesktop = _runtime.WindowStations.GetInputDesktop(s.Id);
            var candidate = processes.FirstOrDefault(p => p == s.Shell && IsUserDesktopProcess(s, p, stationLogon)) ??
                processes.FirstOrDefault(p => IsUserDesktopProcess(s, p, stationLogon) &&
                    (IsImage(p, "cmd.exe") || IsImage(p, "explorer.exe")));
            var shell = candidate?.MainThread is { HasStarted: true, IsFinished: false } ? candidate : null;
            if (shell is not null && s.Shell != shell)
                _runtime.Trace.Info($"Windows user shell ready: session={s.Id}, user={shell.Token.User.Name}, image={Path.GetFileName(shell.ImagePath)}", shell.Id);
            s.Shell = shell;
            if (shell is not null) s.UserToken = shell.Token;
            else if (s.UserToken is { } previous && stationLogon != previous.AuthenticationId &&
                (stationLogon != 0 || inputDesktop != s.Desktop)) s.UserToken = null;

            if (s.UserToken is null && candidate is null)
                ResetSystemConsoles(s);
            var state = s.State;
            if (s.UserToken is not null)
                state = inputDesktop == s.Desktop ? VirtualSessionState.Active : VirtualSessionState.Locked;
            else if (stationLogon is not (0 or 0x3E7))
                state = VirtualSessionState.SigningIn;
            else if (s.LogonUI is not null || state != VirtualSessionState.Starting)
                state = VirtualSessionState.SignedOut;
            if (s.State != state) SetState(s, state);
        }
    }

    private static bool IsImage(ImaginedProcess p, string image) =>
        Path.GetFileName(p.ImagePath).Equals(image, StringComparison.OrdinalIgnoreCase);

    private static bool IsUserDesktopProcess(VirtualInteractiveSession s, ImaginedProcess p, ulong stationLogon) =>
        p.SessionId == s.Id && p.StartupDesktop == s.Desktop && !p.Token.IsSystem &&
        p.Token.Match("S-1-5-4") >= 0 && (stationLogon is 0 or 0x3E7 || stationLogon == p.Token.AuthenticationId);

    private static void ResetSystemConsoles(VirtualInteractiveSession s)
    {
        foreach (var host in s.SystemConsoles) host.Device.Complete();
        s.SystemConsoles.Clear();
    }

    private static VirtualConsole? GetImageProcessConsole(VirtualInteractiveSession s, ImaginedProcess p)
    {
        if (p.Token.IsSystem && p.StartupDesktop == s.SecureDesktop) return s.Console;
        return s.SystemConsoles.FirstOrDefault(h => h.Server == p || h.Clients.Contains(p))?.Device;
    }

    private async Task StartWindowsLogonUiAsync(VirtualInteractiveSession s, ImaginedProcess winlogon, CancellationToken token)
    {
        try
        {
            if (!_runtime.LsmSessionNegotiated.IsCompleted)
            {
                _runtime.Trace.Info("waiting for LSMApi session negotiation before starting LogonUI");
                await Task.WhenAny(_runtime.LsmSessionNegotiated, Task.Delay(TimeSpan.FromSeconds(30), token));
            }
            for (var waited = 0; waited < 40_000 && winlogon.ExitCode is null; waited += 500)
            {
                var existing = FindWindowsLogonUi(s);
                if (existing is not null)
                {
                    lock (_gate) s.LogonUI = existing;
                    _runtime.Trace.Info($"guest Winlogon started LogonUI: session={s.Id}, pid={existing.Id}", existing.Id);
                    return;
                }
                await Task.Delay(500, token);
            }
            for (var attempt = 0; attempt < 6 && winlogon.ExitCode is null && FindWindowsLogonUi(s) is null; attempt++)
            {
                token.ThrowIfCancellationRequested();
                if (!s.AutoLogonAttempted && await TryAutoLogonAsync(s, token)) return;
                var logonUi = await StartWindowsImageAsync("LogonUI.exe", winlogon, s.Id, "WinSta0\\Winlogon", token,
                    $"/flags:0x0 /state0:0x0 /state1:0x0 /testclientprocessid:{winlogon.Id}", critical: false);
                lock (_gate) s.LogonUI = logonUi;
                _runtime.Trace.Info($"Windows LogonUI started: session={s.Id}, attempt={attempt + 1}", logonUi.Id);
                while (logonUi.ExitCode is null && winlogon.ExitCode is null) await Task.Delay(500, token);
                await Task.Delay(1500, token);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"Windows LogonUI failed to start: session={s.Id}: {ex}", winlogon.Id);
        }
    }

    private ImaginedProcess? FindWindowsLogonUi(VirtualInteractiveSession s) =>
        _runtime.Processes.FirstOrDefault(p => p.SessionId == s.Id && p.ExitCode is null && IsImage(p, "LogonUI.exe"));

    private async Task<bool> TryAutoLogonAsync(VirtualInteractiveSession s, CancellationToken token)
    {
        s.AutoLogonAttempted = true;
        if (!VirtualSessionApis.TryGetWindowsAutoLogon(_runtime, s.Id, out var user, out var password, out var domain)) return false;
        AccessToken userToken;
        try { userToken = _runtime.Security.Logon(domain.Length == 0 || domain == "." ? user : $"{domain}\\{user}", password); }
        catch (UnauthorizedAccessException)
        {
            _runtime.Trace.Warn($"Windows automatic logon rejected: session={s.Id}, user={user}");
            return false;
        }
        userToken.SessionId = s.Id;
        s.UserToken = userToken;
        SetDesktopSecurity(s);
        try
        {
            await EnqueueAsync(s.Commands, async (c, ct) =>
            {
                SwitchDesktop(c, s.Desktop);
                await StopProcessAsync(s.LogonUI);
                s.LogonUI = null;
                await StartShellAsync(s, c, ct);
                _runtime.SetActiveConsoleSession(s.Id);
            });
            SetState(s, VirtualSessionState.Active);
            _runtime.Trace.Info($"Windows automatic logon completed: session={s.Id}, user={userToken.User.Name}");
            return true;
        }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"Windows automatic logon failed: session={s.Id}: {ex}");
            await Task.WhenAll(_runtime.Processes.Where(p => p.SessionId == s.Id && p.Token.AuthenticationId == userToken.AuthenticationId)
                .Select(StopProcessAsync));
            s.UserToken = null;
            SetDesktopSecurity(s);
            if (s.Winlogon is { ExitCode: null } winlogon)
            {
                _runtime.WindowStations.SwitchDesktop(s.SecureDesktop);
                var logon = await StartWindowsImageAsync("LogonUI.exe", winlogon, s.Id, "WinSta0\\Winlogon", token,
                    $"/flags:0x0 /state0:0x0 /state1:0x0 /testclientprocessid:{winlogon.Id}", critical: false);
                lock (_gate) s.LogonUI = logon;
            }
            if (token.IsCancellationRequested) throw;
            return false;
        }
    }

    internal Task SignOutWindowsSessionAsync(uint id)
    {
        VirtualInteractiveSession s;
        lock (_gate) s = _sessions.FirstOrDefault(s => s.Id == id) ?? throw new ArgumentException("会话不存在。");
        return EnqueueAsync(s.Commands, async (c, token) =>
        {
            if (s.State is not (VirtualSessionState.Active or VirtualSessionState.Locked)) return;
            SetState(s, VirtualSessionState.SigningOut);
            var userLogon = s.UserToken?.AuthenticationId;
            lock (_gate)
                foreach (var host in s.SystemConsoles) host.Device.Complete();
            foreach (var process in _runtime.Processes.Reverse().Where(p => p.SessionId == id &&
                !p.Token.IsSystem && p.Token.AuthenticationId == userLogon))
                await StopProcessAsync(process);
            await StopProcessAsync(s.LogonUI);
            ClearUser(s);
            lock (_gate)
            {
                ResetSystemConsoles(s);
                s.Console?.Complete();
                s.Console = new VirtualConsole(forLogonUi: true);
            }
            _runtime.WindowStations.SwitchDesktop(s.SecureDesktop);
            if (s.Winlogon is { ExitCode: null } winlogon)
            {
                var logon = await StartWindowsImageAsync("LogonUI.exe", winlogon, s.Id, "WinSta0\\Winlogon", token,
                    $"/flags:0x0 /state0:0x0 /state1:0x0 /testclientprocessid:{winlogon.Id}", critical: false);
                lock (_gate) s.LogonUI = logon;
            }
            SetState(s, VirtualSessionState.SignedOut);
        });
    }

    private void InspectWindowsImages()
    {
        var installation = _runtime.Installation!;
        var images = new[] { "wininit.exe", "winlogon.exe", "LogonUI.exe", "logoncontroller.dll", "userinit.exe", "lsass.exe", "authui.dll" }
            .Select(name =>
            {
                var image = PeImage.Load(Path.Combine(installation.SystemDirectory, name));
                if (image.Machine != PeMachine.Amd64) throw new BadImageFormatException($"系统组件必须为 AMD64：{image.Path}");
                return new
                {
                    Image = name,
                    Version = PeVersionResource.ReadFileVersion(image)?.ToString(),
                    Imports = image.Imports.Select(i => new
                    {
                        Module = i.ModuleName, Export = i.DisplayName, i.IsDelayLoad,
                        ResolvedModule = installation.Resolve(i.ModuleName, image.Path),
                        Managed = _runtime.Apis.TryGet(installation.Resolve(i.ModuleName, image.Path), i.DisplayName, out _)
                    }).ToArray()
                };
            }).ToArray();
        var directory = Path.GetDirectoryName(_runtime.Options.RegistryOverlayRoot!)!;
        Directory.CreateDirectory(directory);
        var report = Path.Combine(directory, "windows-images.json");
        File.WriteAllText(report, JsonSerializer.Serialize(new { installation.Root, Images = images },
            new JsonSerializerOptions { WriteIndented = true }));
        var store = RegistryStore.Get(_runtime, installation.Root);
        lock (store.Gate)
        {
            foreach (var (path, name) in new[]
            {
                ("SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", "EnableVirtualizationBasedSecurity"),
                ("SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\CredentialGuard", "Enabled"),
                ("SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity", "Enabled"),
                ("SYSTEM\\CurrentControlSet\\Control\\Lsa", "LsaCfgFlags"),
                ("SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "EnableVirtualizationBasedSecurity"),
                ("SOFTWARE\\Policies\\Microsoft\\Windows\\DeviceGuard", "LsaCfgFlags")
            })
            {
                var key = RegistryStore.Find(store.Root(0x80000002), path) ??
                    store.Create(store.Root(0x80000002), path, "", out _);
                store.SetValue(key, name, 4, BitConverter.GetBytes(0u));
            }
            var lsm = store.Create(store.Root(0x80000002), @"SYSTEM\CurrentControlSet\Services\LSM\Parameters", "", out _);
            if (!lsm.Values.ContainsKey("ServiceDll"))
                store.SetValue(lsm, "ServiceDll", 2, Encoding.Unicode.GetBytes("%SystemRoot%\\System32\\lsm.dll\0"));
            foreach (var (service, dll) in new[]
            {
                ("DcomLaunch", "rpcss.dll"), ("RpcEptMapper", "RpcEpMap.dll"), ("RpcSs", "rpcss.dll")
            })
            {
                var parameters = store.Create(store.Root(0x80000002), $@"SYSTEM\CurrentControlSet\Services\{service}\Parameters", "", out _);
                if (!parameters.Values.ContainsKey("ServiceDll"))
                    store.SetValue(parameters, "ServiceDll", 2, Encoding.Unicode.GetBytes($"%SystemRoot%\\System32\\{dll}\0"));
            }
            _runtime.Trace.Info("virtual Windows registry disables VBS, Credential Guard, and HVCI");

            var version = RegistryStore.Find(store.Root(0x80000002), @"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (version is not null && version.Values.TryGetValue("CurrentBuildNumber", out var build) &&
                version.Values.TryGetValue("UBR", out var revision) && revision.Type == 4 && revision.Data.Length == 4 &&
                int.TryParse(Encoding.Unicode.GetString(build.Data).TrimEnd('\0'), out var number))
                _runtime.Options.SimulatedWindowsVersion ??= new Version(10, 0, number, checked((int)BitConverter.ToUInt32(revision.Data)));
        }
        _runtime.Trace.Info($"Windows installation: root={installation.Root}, version={_runtime.Options.SimulatedWindowsVersion}, imports={report}");
    }
}
