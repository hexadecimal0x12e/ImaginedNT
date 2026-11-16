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
            var rpcMapper = await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k RPCSS -p -s RpcEptMapper", critical: false, serviceAccount: "NETWORK SERVICE", serviceName: "RpcEptMapper");
            await WaitForServiceEndpointAsync(rpcMapper, @"\RPC Control\epmapper", wininit, token);
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k rpcss -p -s RpcSs", critical: false);
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k termsvcs -p -s TermService", critical: false, serviceAccount: "NETWORK SERVICE", serviceName: "TermService");
            await StartWindowsImageAsync("svchost.exe", wininit, 0, serviceDesktop, token,
                "-k DcomLaunch -p -s LSM", critical: false);
            await CreateWindowsSessionAsync(c, token);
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
                throw new InvalidOperationException($"RPC endpoint mapper exited before registering its endpoint: 0x{unchecked((uint)exit):X8}.");
            await Task.Delay(100, token);
        }
        throw new TimeoutException($"Windows service endpoint {endpoint} was not registered within 60 seconds.");
    }

    private async Task CreateWindowsSessionAsync(ImaginedProcessContext c, CancellationToken token)
    {
        var s = new VirtualInteractiveSession(_runtime.CreateSession(name: "Console").Id);
        lock (_gate) _sessions.Add(s);
        try
        {
            var station = _runtime.WindowStations.FindStation(s.Id, "WinSta0")!;
            s.Desktop = _runtime.WindowStations.FindDesktop(station, "Default")!;
            s.SecureDesktop = _runtime.WindowStations.CreateDesktop(station, "Winlogon");
            _runtime.WindowStations.CreateDesktop(station, "Disconnect").Security = SystemSecurity();
            SetDesktopSecurity(s);
            _runtime.WindowStations.SwitchDesktop(s.SecureDesktop);
            var commandHost = await StartAsync("sessionhost", c.Process, s.Id, "WinSta0\\Winlogon", EmptyAsync,
                body: (host, ct) => ReadCommandsAsync(s.Commands, host, ct), ct: token);
            _runtime.Trace.Info($"session command host ready: session={s.Id}, pid={commandHost.Id}");
            await StartCsrssAsync(c.Process, s.Id, "WinSta0\\Default", token);
            s.Winlogon = await StartWindowsImageAsync("winlogon.exe", c.Process, s.Id, "WinSta0\\Winlogon", token, critical: false);
            _runtime.SetActiveConsoleSession(s.Id);
            _runtime.Trace.Info($"Windows Winlogon started: session={s.Id}, pid={s.Winlogon.Id}");
            await StartWindowsLogonUiAsync(s);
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
        var processes = _runtime.Processes.Where(p => p.ExitCode is null).ToArray();
        foreach (var s in _sessions.Where(s => s.Winlogon is not null && s.State != VirtualSessionState.Stopped))
        {
            s.LogonUI = processes.FirstOrDefault(p => p.SessionId == s.Id &&
                Path.GetFileName(p.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase));
            s.Shell = processes.FirstOrDefault(p => p.SessionId == s.Id && !p.Token.IsSystem &&
                p.StartupDesktop == s.Desktop && Path.GetFileName(p.ImagePath).Equals("explorer.exe", StringComparison.OrdinalIgnoreCase));
            if (s.Shell is { } shell)
            {
                s.UserToken = shell.Token;
                var state = _runtime.WindowStations.GetInputDesktop(s.Id) == s.Desktop
                    ? VirtualSessionState.Active : VirtualSessionState.Locked;
                if (s.State != state) SetState(s, state);
            }
            else if (s.LogonUI is not null && s.State != VirtualSessionState.SignedOut)
            {
                s.UserToken = null;
                SetState(s, VirtualSessionState.SignedOut);
            }
            else if (s.Winlogon is { ExitCode: not null } && s.State == VirtualSessionState.Starting)
            {
                SetState(s, VirtualSessionState.SignedOut);
            }
        }
    }

    private async Task StartWindowsLogonUiAsync(VirtualInteractiveSession s)
    {
        try
        {
            await EnqueueAsync(s.Commands, async (c, token) =>
            {
                if (s.LogonUI is { ExitCode: null }) return;
                var logonUi = await StartWindowsImageAsync("LogonUI.exe", s.Winlogon ?? c.Process, s.Id,
                    "WinSta0\\Winlogon", token, "/flags:0x0 /state0:0x0 /state1:0x0", critical: false);
                s.LogonUI = logonUi;
                _runtime.Trace.Info($"Windows LogonUI started: session={s.Id}", logonUi.Id);
            });
        }
        catch (Exception ex)
        {
            _runtime.Trace.Error($"Windows LogonUI failed to start: session={s.Id}: {ex}", s.Winlogon?.Id ?? 0);
        }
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
