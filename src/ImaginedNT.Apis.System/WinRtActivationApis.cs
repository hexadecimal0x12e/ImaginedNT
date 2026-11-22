using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Pe;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// WinRT activation for the logon controller, implemented on the managed side.
///
/// The initial logoncontroller.dll activations are matched by call site. ConsoleLogon.dll can
/// also activate registered logon controller classes by their guest HSTRING names.
/// The return address of the activation and the return
/// addresses the guest pushed on its stack between the API call and the controller function that asked
/// for the object are both checked, outermost frame first, so the controller's own call site wins over
/// the shared <c>Windows::Foundation::ActivateInstance</c> templates (several instantiations are folded
/// into a handful of identical bodies).
///
/// Two sites are answered with the no-op object from <see cref="WinRtNoOpClass"/>:
/// <c>_EnsureFSIA</c> (call at logoncontroller+0x68243, <c>FirstSignInAnimation</c>) and
/// <c>_EnsureSystemCredentialManager</c> (call at +0x44701, <c>SystemManagedAccountCredential</c>).
///
/// The other activations look up the class name under
/// <c>HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId</c>, the registered
/// <c>DllPath</c> is loaded into the guest process, and the object is created through that DLL's
/// <c>DllGetActivationFactory</c>.  This is what makes <c>_EnsureLogonUX</c> work: the modern
/// <c>…LogonUX</c> class stays hidden (see RegistryKeyPolicy), the controller falls back to
/// <c>…ConsoleLogonUX</c>, and that class is served by the in-box <c>ConsoleLogon.dll</c> — the
/// text-mode logon UI of this image (<c>_EnsureLockHost</c> has the same
/// <c>LockScreenHost</c>/<c>ConsoleLockScreen</c> pair).
///
/// Calling the guest combase instead is not an option in this runtime: its export address table is
/// redirected to these very shims, so <c>combase!RoActivateInstance</c> re-enters the managed
/// implementation and recurses without bound.
/// </summary>
public static partial class WinRtActivationApis
{
    private const uint ClassNotRegistered = 0x80040154;
    private const uint Succeeded = 0;

    private const string ActivatableClassIdRoot = @"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId\";
    private const string LogonControllerClassPrefix = "Windows.Internal.UI.Logon.Controller.";

    /// <summary>
    /// One guest call site that leads to a WinRT activation.  <paramref name="ClassName"/> is the
    /// full WinRT class name of the object the controller asks for at that site (empty when the site
    /// is a shared template that several classes go through), and <paramref name="Stub"/> marks the
    /// sites answered with <see cref="WinRtNoOpClass"/>.
    /// </summary>
    private readonly record struct ActivationSite(string Image, uint Rva, string Class, string ClassName,
        string CallSite, bool Stub);

    private static readonly ActivationSite[] ActivationSites =
    [
        // CLogonController::_EnsureFSIA: call at logoncontroller+0x68243 -> return address 0x68248,
        // then Windows::Foundation::ActivateInstance<ComPtr<IFirstSignInAnimation>> (+0x5A2DC),
        // which issues RoActivateInstance at +0x5A311 (return address +0x5A318).
        new("logoncontroller.dll", 0x68248, "FirstSignInAnimation",
            "Windows.Internal.UI.Logon.Controller.FirstSignInAnimation",
            "CLogonController::_EnsureFSIA (call at +0x68243)", Stub: true),
        new("logoncontroller.dll", 0x5A318, "FirstSignInAnimation",
            "Windows.Internal.UI.Logon.Controller.FirstSignInAnimation",
            "ActivateInstance<ComPtr<IFirstSignInAnimation>> (+0x5A2DC)", Stub: true),

        // CLogonController::_EnsureSystemCredentialManager: call at +0x44701 -> return address
        // 0x44706, then ActivateInstance<ComPtr<ISystemManagedAccountCredential>> (+0x5A4E4),
        // which issues RoActivateInstance at +0x5A519 (return address +0x5A520).
        new("logoncontroller.dll", 0x44706, "SystemManagedAccountCredential",
            "Windows.Internal.SystemManagedAccount.Logon.SystemManagedAccountCredential",
            "CLogonController::_EnsureSystemCredentialManager (call at +0x44701)", Stub: true),
        new("logoncontroller.dll", 0x5A520, "SystemManagedAccountCredential",
            "Windows.Internal.SystemManagedAccount.Logon.SystemManagedAccountCredential",
            "ActivateInstance<ComPtr<ISystemManagedAccountCredential>> (+0x5A4E4)", Stub: true),

        // Real activations.  The modern logon UX is hidden by RegistryKeyPolicy, so its activation
        // returns REGDB_E_CLASSNOTREG and _EnsureLogonUX takes the console fallback right below.
        //   _EnsureLogonUX  -> LogonUX (direct, +0x11AD6), fallback ConsoleLogonUX (+0x3E01C), and a
        //                      PPI variant (+0x3DFB9); the last two share
        //                      ActivateInstance<ILogonUX> (+0x5A43C), so the caller frame is what tells
        //                      them apart.
        //   _EnsureLockHost -> LockScreenHost (direct, +0x14BBD) and ConsoleLockScreen
        //                      (+0x40663 via ActivateInstance<ILockScreenHost> +0x5A394).
        new("logoncontroller.dll", 0x11ADD, "LogonUX",
            "Windows.Internal.UI.Logon.Controller.LogonUX",
            "CLogonController::_EnsureLogonUX (call at +0x11AD6)", Stub: false),
        new("logoncontroller.dll", 0x3E021, "ConsoleLogonUX",
            "Windows.Internal.UI.Logon.Controller.ConsoleLogonUX",
            "CLogonController::_EnsureLogonUX console fallback (call at +0x3E01C)", Stub: false),
        new("logoncontroller.dll", 0x3DFBE, "PPILogonUX",
            "Windows.Internal.UI.Logon.Controller.PPILogonUX",
            "CLogonController::_EnsureLogonUX PPI variant (call at +0x3DFB9)", Stub: false),
        new("logoncontroller.dll", 0x5A467, "ILogonUX (PPILogonUX or ConsoleLogonUX)", "",
            "ActivateInstance<ComPtr<ILogonUX>> (+0x5A43C)", Stub: false),
        new("logoncontroller.dll", 0x14BC4, "LockScreenHost",
            "Windows.Internal.UI.Logon.Controller.LockScreenHost",
            "CLogonController::_EnsureLockHost (call at +0x14BBD)", Stub: false),
        new("logoncontroller.dll", 0x40668, "ConsoleLockScreen",
            "Windows.Internal.UI.Logon.Controller.ConsoleLockScreen",
            "CLogonController::_EnsureLockHost console fallback (call at +0x40663)", Stub: false),
        new("logoncontroller.dll", 0x5A3BF, "LockScreenHost/ConsoleLockScreen", "",
            "ActivateInstance<ComPtr<ILockScreenHost>> (+0x5A394)", Stub: false),
        new("logoncontroller.dll", 0x10B29, "SystemManagedAccountCredential",
            "Windows.Internal.SystemManagedAccount.Logon.SystemManagedAccountCredential",
            "CLogonController::_IsSystemManagedAutologonSet (call at +0x10B22)", Stub: false),

        // ConsoleLogon.dll activations.  The text-mode logon UI builds its credential provider data
        // model (registered to %SystemRoot%\.system32\CredProvDataModel.dll) before it paints; a
        // failed activation aborts the UI, so this site is mapped too.
        new("ConsoleLogon.dll", 0x2AA67, "CredProvDataModel",
            "Windows.Internal.UI.Logon.CredProvData.CredProvDataModel",
            "ConsoleLogon credential provider data model (RoGetActivationFactory at +0x2AA60)", Stub: false),
        new("ConsoleLogon.dll", 0x233C7, "RequestCredentialsData",
            "Windows.Internal.UI.Logon.Controller.RequestCredentialsData",
            "LogonViewManager credential submission (RoGetActivationFactory at +0x233C0)", Stub: false),
    ];

    /// <summary>Where a call-stack scan found the site, for the trace.</summary>
    private readonly record struct SiteHit(int Index, ActivationSite Site, ulong Address, int Depth)
    {
        public string Location => $"{Site.Image}+0x{Site.Rva:X} ({Site.CallSite})";

        public string Where => Depth == 0 ? "return address" : $"stack frame {Depth}";
    }

    private const int StackFramesScanned = 16;
    private static readonly object LogGate = new();
    private static readonly Dictionary<int, int> SiteHits = [];

    /// <summary>
    /// Scratch memory for out parameters handed to guest code: [0..15] IID_IActivationFactory
    /// ({00000035-0000-0000-C000-000000000046}), [16..23] the factory/instance out slot.
    /// </summary>
    [ThreadStatic] private static IntPtr _activationScratch;

    /// <summary>Set while this thread runs a managed activation, so a re-entrant one cannot recurse.</summary>
    [ThreadStatic] private static bool _activating;

    private static IntPtr ActivationScratch
    {
        get
        {
            var scratch = _activationScratch;
            if (scratch != IntPtr.Zero) return scratch;
            scratch = _activationScratch = Marshal.AllocHGlobal(32);
            ReadOnlySpan<byte> iid = [0x35, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
            Marshal.Copy(iid.ToArray(), 0, scratch, 16);
            Marshal.WriteIntPtr(scratch, 16, IntPtr.Zero);
            return scratch;
        }
    }

    [VirtualApi("combase.dll", "RoGetActivationFactory", ApiCategory.System)]
    [VirtualApi("api-ms-win-core-winrt-l1-1-0.dll", "RoGetActivationFactory", ApiCategory.System)]
    private static ulong GetActivationFactory(ApiCallContext c)
    {
        var hit = DetectSite(c);
        if (hit is { Site.Stub: true } factoryStub)
        {
            var factory = WinRtNoOpClass.ActivationFactory;
            c.Write(c.Arg(2), (ulong)factory);
            LogStub(c, nameof(GetActivationFactory), factoryStub, "activation factory", factory);
            return Succeeded;
        }
        var result = ActivateManaged(c, hit, requestedIid: c.Arg(1), outPtr: c.Arg(2), activateInstance: false);
        NoteSite(c, nameof(GetActivationFactory), hit, result);
        return result;
    }

    [VirtualApi("combase.dll", "RoActivateInstance", ApiCategory.System)]
    [VirtualApi("api-ms-win-core-winrt-l1-1-0.dll", "RoActivateInstance", ApiCategory.System)]
    private static ulong ActivateInstance(ApiCallContext c)
    {
        var hit = DetectSite(c);
        if (hit is { Site.Stub: true } instanceStub)
        {
            var instance = WinRtNoOpClass.Instance;
            c.Write(c.Arg(1), (ulong)instance);
            LogStub(c, nameof(ActivateInstance), instanceStub, "instance", instance);
            return Succeeded;
        }
        var result = ActivateManaged(c, hit, requestedIid: 0, outPtr: c.Arg(1), activateInstance: true);
        NoteSite(c, nameof(ActivateInstance), hit, result);
        return result;
    }

    /// <summary>
    /// Creates the object through its registered DLL on the calling guest thread.
    /// </summary>
    private static ulong ActivateManaged(ApiCallContext c, SiteHit? hit, ulong requestedIid, ulong outPtr,
        bool activateInstance)
    {
        var className = hit?.Site.ClassName;
        if (string.IsNullOrEmpty(className)) className = GetConsoleControllerClass(c);
        if (className is null)
        {
            NoteUnknownActivation(c);
            return ClassNotRegistered;
        }
        if (_activating)
        {
            c.Runtime.Trace.Info($"WinRT activation of {className} re-entered; answering REGDB_E_CLASSNOTREG",
                c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        var location = hit?.Location ?? c.Process.DescribeAddress(c.ReturnAddress);
        _activating = true;
        try
        {
            if (outPtr != 0) c.Write(outPtr, 0UL);
            var hr = CreateFactory(c, className, location, out var factory);
            if ((uint)hr != Succeeded || factory == IntPtr.Zero)
            {
                c.Runtime.Trace.Info($"WinRT activation of {className} failed: hr=0x{(uint)hr:X8}; " +
                    $"site={location}", c.Process.Id, c.Thread.Id);
                return hr == Succeeded ? ClassNotRegistered : (uint)hr;
            }
            var slot = activateInstance ? 6 : 0; // IActivationFactory::ActivateInstance / IUnknown::QueryInterface
            var arguments = activateInstance
                ? new[] { (ulong)factory, outPtr }
                : [(ulong)factory, requestedIid, outPtr];
            return InvokeSlot(c, factory, slot, arguments);
        }
        catch (Exception ex) when (IsRecoverable(ex))
        {
            c.Runtime.Trace.Warn($"WinRT activation of {className} could not be performed: " +
                $"{ex.GetType().Name}: {ex.Message}", c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        finally
        {
            _activating = false;
        }
    }

    private static string? GetConsoleControllerClass(ApiCallContext c)
    {
        var caller = c.Process.FindModule(c.ReturnAddress);
        if (caller is null || !caller.Image.FileName.Equals("ConsoleLogon.dll", StringComparison.OrdinalIgnoreCase))
            return null;
        var name = WinRtStrings.TryDecode(c, c.Arg(0), out _);
        return name is not null && name.StartsWith(LogonControllerClassPrefix, StringComparison.Ordinal) &&
            name.AsSpan(LogonControllerClassPrefix.Length).IndexOfAny('\\', '/') < 0 ? name : null;
    }

    /// <summary>
    /// Failures of the managed activation machinery itself, which are reported to the guest as
    /// REGDB_E_CLASSNOTREG.  Everything else (guest faults, thread exits) must keep propagating.
    /// </summary>
    private static bool IsRecoverable(Exception ex) => ex is InvalidOperationException or BadImageFormatException or
        IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException or
        NotImplementedException or ArgumentException or OverflowException;

    /// <summary>
    /// Looks the class up in <c>ActivatableClassId</c>, loads the registered DLL into the guest
    /// process and calls its <c>DllGetActivationFactory</c> with the HSTRING the caller passed in.
    /// </summary>
    private static ulong CreateFactory(ApiCallContext c, string className, string location, out IntPtr factory)
    {
        factory = IntPtr.Zero;
        RegistryKeySnapshot? key;
        try { key = ImaginedRegistry.GetSnapshot(c.Runtime, c.Process.FileSystem.Root, ActivatableClassIdRoot + className); }
        catch (Exception ex)
        {
            c.Runtime.Trace.Warn($"activation registry lookup for {className} failed: {ex.Message}", c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        if (key is null)
        {
            c.Runtime.Trace.Info($"WinRT class {className} is not registered (ActivatableClassId)", c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        var dllPath = ReadStringValue(key, "DllPath");
        if (dllPath is null)
        {
            c.Runtime.Trace.Info($"WinRT class {className} has no DllPath registration", c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        dllPath = ExpandVariables(c, dllPath);
        if (c.Process.FileSystem.TryMapNativePath(dllPath, "\\", read: true, write: false, out var hostPath) != 0)
        {
            c.Runtime.Trace.Info($"WinRT class {className} is registered to {dllPath}, which is not in this image",
                c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        PeMappedImage? module;
        try { module = c.Process.LoadManagedLibrary(hostPath); }
        catch (Exception ex)
        {
            c.Runtime.Trace.Warn($"could not load {hostPath} for WinRT class {className}: {ex.GetType().Name}: {ex.Message}",
                c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        if (module is null) return ClassNotRegistered;
        var export = module.Image.Exports.FirstOrDefault(e => e.Name == "DllGetActivationFactory");
        if (export is null || export.Forwarder is not null)
        {
            c.Runtime.Trace.Warn($"{module.Image.FileName} has no DllGetActivationFactory; WinRT class {className} cannot be activated",
                c.Process.Id, c.Thread.Id);
            return ClassNotRegistered;
        }
        var scratch = ActivationScratch;
        Marshal.WriteIntPtr(scratch, 16, IntPtr.Zero);
        var hr = c.Thread.InvokeGuest(module.BaseAddress + export.Rva, [c.Arg(0), (ulong)(scratch + 16)]);
        if ((uint)hr != Succeeded) return (uint)hr;
        factory = Marshal.ReadIntPtr(scratch, 16);
        if (factory == IntPtr.Zero) return ClassNotRegistered;
        c.Runtime.Trace.Info($"WinRT class {className} activated from {module.Image.FileName}@0x{module.BaseAddress:X} " +
            $"(factory=0x{factory:X}); site={location}", c.Process.Id, c.Thread.Id);
        return Succeeded;
    }

    private static ulong InvokeSlot(ApiCallContext c, IntPtr instance, int slot, ulong[] arguments)
    {
        var vtable = Marshal.ReadIntPtr(instance);
        if (vtable == IntPtr.Zero) return ClassNotRegistered;
        var entry = Marshal.ReadIntPtr(vtable, slot * IntPtr.Size);
        if (entry == IntPtr.Zero) return ClassNotRegistered;
        return c.Thread.InvokeGuest((ulong)entry, arguments);
    }

    private static string? ReadStringValue(RegistryKeySnapshot key, string name)
    {
        foreach (var value in key.Values)
        {
            if (!string.Equals(value.Name, name, StringComparison.OrdinalIgnoreCase)) continue;
            if (value.Type is not (1 or 2)) return null; // REG_SZ / REG_EXPAND_SZ
            return Encoding.Unicode.GetString(value.Data).TrimEnd('\0');
        }
        return null;
    }

    private static string ExpandVariables(ApiCallContext c, string path)
    {
        if (!path.Contains('%')) return path;
        var result = new StringBuilder(path.Length);
        for (var i = 0; i < path.Length; i++)
        {
            if (path[i] != '%') { result.Append(path[i]); continue; }
            var end = path.IndexOf('%', i + 1);
            if (end < 0) { result.Append(path[i..]); break; }
            var name = path[(i + 1)..end];
            string? value = null;
            foreach (var variable in c.Process.EnvironmentVariables)
                if (string.Equals(variable.Key, name, StringComparison.OrdinalIgnoreCase)) { value = variable.Value; break; }
            result.Append(value ?? path[i..(end + 1)]);
            i = end;
        }
        return result.ToString();
    }

    /// <summary>
    /// Finds the activation site of the current call.  The stack is scanned from the outermost frame
    /// down to the immediate return address, so a controller function that called a shared
    /// <c>ActivateInstance</c> template is reported instead of the template itself.
    /// </summary>
    private static SiteHit? DetectSite(ApiCallContext c)
    {
        if (c.ReturnAddressSlot != 0)
        {
            for (var depth = StackFramesScanned; depth >= 1; depth--)
            {
                ulong frame;
                try { frame = c.Memory.Read<ulong>(c.ReturnAddressSlot + (ulong)(depth * 8)); }
                catch { return null; }
                if (frame == 0) continue;
                if (MatchSite(c, frame) is { } outer) return new SiteHit(outer, ActivationSites[outer], frame, depth);
            }
        }
        if (MatchSite(c, c.ReturnAddress) is { } direct) return new SiteHit(direct, ActivationSites[direct], c.ReturnAddress, 0);
        return null;
    }

    private static int? MatchSite(ApiCallContext c, ulong address)
    {
        if (address == 0) return null;
        var module = c.Process.FindModule(address);
        if (module is null) return null;
        var rva = (uint)(address - module.BaseAddress);
        for (var index = 0; index < ActivationSites.Length; index++)
        {
            var site = ActivationSites[index];
            if (rva == site.Rva &&
                module.Image.FileName.Equals(site.Image, StringComparison.OrdinalIgnoreCase))
                return index;
        }
        return null;
    }

    /// <summary>
    /// Logs unresolved activations once per process and call site.
    /// </summary>
    private static void NoteUnknownActivation(ApiCallContext c)
    {
        var caller = c.Process.DescribeAddress(c.ReturnAddress);
        var key = $"{c.Process.Id}|{caller}";
        lock (LogGate)
        {
            if (!UnknownActivations.Add(key)) return;
        }
        var className = WinRtStrings.TryDecode(c, c.Arg(0), out var probe);
        c.Runtime.Trace.Info($"WinRT activation from an unknown call site: caller={caller}, " +
            $"hstring=0x{c.Arg(0):X}, class={(className is null ? "?" : $"'{className}'")} ({probe}), pid={c.Process.Id}; " +
            "answering REGDB_E_CLASSNOTREG (add the controller/DLL call site to ActivationSites to name the class)",
            c.Process.Id, c.Thread.Id);
    }

    private static readonly HashSet<string> UnknownActivations = [];

    private static void LogStub(ApiCallContext c, string api, SiteHit hit, string kind, IntPtr stub) =>
        c.Runtime.Trace.Info($"{api} at {hit.Site.Class} call site -> no-op {kind} 0x{stub:X}; " +
            $"site={hit.Location}, matched {hit.Where} (0x{hit.Address:X16})", c.Process.Id, c.Thread.Id);

    /// <summary>
    /// Traces activations that are not stubbed.  The controller can retry the same activation
    /// thousands of times per run, so only the first few and every 256th hit are reported.
    /// </summary>
    private static void NoteSite(ApiCallContext c, string api, SiteHit? hit, ulong result)
    {
        if (hit is not { } site) return;
        int count;
        lock (LogGate)
        {
            SiteHits.TryGetValue(site.Index, out count);
            SiteHits[site.Index] = ++count;
        }
        if (count > 4 && count % 256 != 0) return;
        c.Runtime.Trace.Info($"{api} at {site.Site.Class} call site (hit #{count}) -> hr=0x{result & 0xFFFFFFFF:X8}; " +
            $"site={site.Location}, matched {site.Where} (0x{site.Address:X16})", c.Process.Id, c.Thread.Id);
    }
}
