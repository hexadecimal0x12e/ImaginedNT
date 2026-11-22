using System.Diagnostics;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ImaginedNT.Core.Pe;
using ImaginedNT.Core.Objects;
using ImaginedNT.Core.Runtime;
using ImaginedNT.Core.Security;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal sealed partial class VirtualWindowsSystem
{
    internal bool UsesWindowsImages => _runtime.Installation is not null;

    private async Task BootWindowsImagesAsync()
    {
        await Task.Run(InspectWindowsImages, _shutdown.Token);
        EnsureImageAccounts();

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
            if (s.ConsoleShell is not null || s.LogonUI?.IsImaginedProcess == true ||
                s.State == VirtualSessionState.SigningOut) continue;
            if (s.Winlogon!.ExitCode is not null)
            {
                s.LogonUI = s.Shell = null;
                s.UserToken = null;
                ResetUserConsole(s);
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

            if (s.UserToken is null && candidate is null && s.UserConsole is not null && stationLogon != s.UserConsoleLogon)
                ResetUserConsole(s);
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

    private static void ResetUserConsole(VirtualInteractiveSession s)
    {
        s.UserConsole?.Complete();
        s.UserConsole = null;
        s.UserConsoleLogon = 0;
    }

    private VirtualConsole? GetImageProcessConsole(VirtualInteractiveSession s, ImaginedProcess p)
    {
        if (p.Token.IsSystem && p.StartupDesktop == s.SecureDesktop) return s.Console;
        if (s.Desktop is null || !IsUserDesktopProcess(s, p, s.Desktop.WindowStation.UserAuthenticationId)) return null;
        if (s.UserConsoleLogon == p.Token.AuthenticationId) return s.UserConsole;
        if (!IsImage(p, "cmd.exe")) return null;
        ResetUserConsole(s);
        s.UserConsoleLogon = p.Token.AuthenticationId;
        return s.UserConsole = new VirtualConsole();
    }

    internal const string ConsoleLogonUser = "void";

    private void EnsureImageAccounts()
    {
        if (_runtime.Security.FindUser(ConsoleLogonUser) is not null)
        {
            _runtime.Trace.Info($"console logon account '{ConsoleLogonUser}' is available");
            return;
        }
        var registry = RegistryStore.Get(_runtime, _runtime.Installation!.Root);
        var user = _runtime.Security.CreateImageUser(ConsoleLogonUser, registry.ReadImageAccount(ConsoleLogonUser));
        _runtime.Security.SetGroupMembership(ConsoleLogonUser, "Administrators");
        _runtime.Trace.Info($"provisioned console logon account '{user.Name}' SID={user.Sid}");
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

    /// <summary>
    /// Starts the managed LogonUI console TUI.  The real LogonUI is a GUI process and this
    /// Windows image has no guest GDI text stack, so the login experience is provided as a
    /// Server Core style console process instead of a window.
    /// </summary>
    private Task StartConsoleLogonAsync(VirtualInteractiveSession s)
    {
        if (s.LogonUI is { ExitCode: null }) return Task.CompletedTask;
        var console = s.Console ??= new VirtualConsole();
        var path = Path.Combine(_runtime.Installation!.SystemDirectory, "LogonUI.exe");
        var process = _runtime.CreateImaginedProcess(new ProcessCreateOptions
        {
            ImagePath = path,
            CommandLine = "\"C:\\Windows\\System32\\LogonUI.exe\" /console",
            CurrentDirectory = @"C:\Windows\System32",
            ParentId = s.Winlogon?.Id,
            SessionId = s.Id,
            Desktop = "WinSta0\\Winlogon",
            IsRoot = false,
            Token = _runtime.Security.SystemToken,
            StandardInput = console.InputStream,
            StandardOutput = console.OutputStream,
            StandardError = console.OutputStream
        }, (context, token) => RunConsoleLogonAsync(s, context, token));
        s.LogonUI = process;
        try
        {
            if (!process.EnsureMainThread().Start()) throw new InvalidOperationException("无法启动登录控制台。");
            _runtime.Trace.Info($"console LogonUI TUI started: session={s.Id}, pid={process.Id}");
        }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"console LogonUI failed to start: session={s.Id}: {ex}", process.Id);
        }
        return Task.CompletedTask;
    }

    private async Task<int> RunConsoleLogonAsync(VirtualInteractiveSession s, ImaginedProcessContext c, CancellationToken token)
    {
        var console = s.Console ?? throw new InvalidOperationException("会话没有控制台。");
        try
        {
            console.MaskInput = false;
            console.Write(BuildLogonBanner());
            while (!token.IsCancellationRequested)
            {
                console.MaskInput = false;
                console.Write("用户名: ");
                var user = await console.ReadLineAsync(token);
                if (user is null) break;
                user = user.Trim();
                if (user.Length == 0) continue;
                console.MaskInput = true;
                console.Write("密码: ");
                var password = await console.ReadLineAsync(token);
                console.MaskInput = false;
                if (password is null) break;
                try
                {
                    var userToken = await AuthenticateAsync(user, password);
                    console.Write($"\r\n登录成功：{userToken.User.Name} ({userToken.User.Sid})\r\n正在启动命令提示符...\r\n");
                    await SignInConsoleAsync(s, c, userToken, token);
                    return 0;
                }
                catch (UnauthorizedAccessException)
                {
                    console.Write("\r\n用户名或密码不正确，请重试。\r\n");
                    _runtime.Trace.Warn($"console logon denied: session={s.Id}, user={user}", c.Process.Id);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    console.Write($"\r\n登录失败：{ex.Message}\r\n");
                    _runtime.Trace.Error($"console logon failed: session={s.Id}, user={user}: {ex}", c.Process.Id);
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"console LogonUI TUI failed: session={s.Id}: {ex}", c.Process.Id);
            console.Write($"\r\n登录控制台发生错误：{ex.Message}\r\n");
        }
        finally { console.MaskInput = false; }
        return 0;
    }

    private string BuildLogonBanner()
    {
        var version = _runtime.Options.SimulatedWindowsVersion ?? new Version(10, 0, 19041, 0);
        return "\r\n" +
            $"  Microsoft Windows [Version {version.Major}.{version.Minor}.{Math.Max(version.Build, 0)}.{Math.Max(version.Revision, 0)}]\r\n" +
            "  (c) ImaginedNT Project.  All rights reserved.\r\n\r\n" +
            "  ImaginedNT 虚拟会话登录（Server Core 风格）\r\n" +
            "  输入用户名后按 Enter；无密码账户直接按 Enter 跳过密码。\r\n\r\n";
    }

    private async Task SignInConsoleAsync(VirtualInteractiveSession s, ImaginedProcessContext c,
        AccessToken userToken, CancellationToken token)
    {
        SetState(s, VirtualSessionState.SigningIn);
        lock (_gate)
        {
            s.UserToken = userToken;
            s.Shell = null;
        }
        SetDesktopSecurity(s);
        var shell = StartSandboxConsoleShell(s, userToken.User.Name);
        lock (_gate) s.ConsoleShell = shell;
        SwitchDesktop(c, s.Desktop);
        _runtime.SetActiveConsoleSession(s.Id);
        SetState(s, VirtualSessionState.Active);
        _runtime.Trace.Info($"console user signed in: session={s.Id}, user={userToken.User.Name}, cmdPid={shell.ProcessId}");
    }

    private ExternalConsoleShell StartSandboxConsoleShell(VirtualInteractiveSession s, string userName)
    {
        var console = s.Console ?? throw new InvalidOperationException("会话没有控制台。");
        var shell = ExternalConsoleShell.Start(userName, console,
            (exited, code) => OnConsoleShellExited(s, exited, code));
        _runtime.Trace.Info($"console shell started: hostPid={shell.ProcessId}, image=cmd.exe, session={s.Id}");
        return shell;
    }

    private void OnConsoleShellExited(VirtualInteractiveSession s, ExternalConsoleShell shell, int exitCode)
    {
        var removed = false;
        lock (_gate)
        {
            if (s.ConsoleShell == shell)
            {
                s.ConsoleShell = null;
                removed = true;
            }
        }
        _runtime.Trace.Info($"console shell exited: session={s.Id}, pid={shell.ProcessId}, exit=0x{unchecked((uint)exitCode):X8}");
        if (!removed || _shutdown.IsCancellationRequested || IsStopping) return;
        _ = Task.Run(async () =>
        {
            try
            {
                ClearUser(s);
                SetDesktopSecurity(s);
                _runtime.WindowStations.SwitchDesktop(s.SecureDesktop);
                s.Console?.Complete();
                s.Console = new VirtualConsole();
                SetState(s, VirtualSessionState.SignedOut);
                await StartConsoleLogonAsync(s);
            }
            catch (Exception ex)
            {
                _runtime.Trace.Error($"console logon restart after cmd exit failed: session={s.Id}: {ex}");
            }
        });
    }

    internal async Task SignOutConsoleSessionAsync(uint id)
    {
        VirtualInteractiveSession s;
        lock (_gate) s = _sessions.FirstOrDefault(s => s.Id == id) ?? throw new ArgumentException("会话不存在。");
        if (s.State is not (VirtualSessionState.Active or VirtualSessionState.Locked or VirtualSessionState.SigningOut)) return;
        SetState(s, VirtualSessionState.SigningOut);
        var shell = s.Shell;
        ExternalConsoleShell? sandbox;
        lock (_gate)
        {
            s.Shell = null;
            sandbox = s.ConsoleShell;
            s.ConsoleShell = null;
        }
        if (sandbox is not null) await sandbox.StopAsync();
        await StopProcessAsync(shell);
        var logonUi = s.LogonUI;
        lock (_gate) s.LogonUI = null;
        await StopProcessAsync(logonUi);
        ClearUser(s);
        SetDesktopSecurity(s);
        s.Console?.Complete();
        s.Console = new VirtualConsole();
        _runtime.WindowStations.SwitchDesktop(s.SecureDesktop);
        _runtime.Trace.Info($"console user signed out: session={s.Id}");
        SetState(s, VirtualSessionState.SignedOut);
        await StartConsoleLogonAsync(s);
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
                    Version = FileVersionInfo.GetVersionInfo(image.Path).FileVersion,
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
