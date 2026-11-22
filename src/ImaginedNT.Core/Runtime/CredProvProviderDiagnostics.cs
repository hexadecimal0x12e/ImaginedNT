using System.Globalization;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Runtime instrumentation for the credential provider objects the logon UI's credential provider
/// framework activates inside the guest.
///
/// The framework creates each provider through its CLSID (<c>InprocServer32</c> names the guest DLL),
/// so the resulting <c>ICredentialProvider</c> pointer is a guest object whose vtable lives in that
/// DLL.  When <c>provider-probe.txt</c> sits next to the trace file, every matching provider object is
/// inspected and probes are armed on the interesting vtable slots:
/// <list type="bullet">
///   <item><c>GetCredentialCount</c> (slot 9) — the number of credentials the provider offers, plus
///     default/auto-logon out parameters, reported on return.</item>
///   <item><c>GetCredentialAt</c> (slot 10) — called once per credential; reports the credential
///     pointer it returned and that credential's vtable.</item>
///   <item><c>SetUsageScenario</c> (slot 3) — proves the framework actually initialised the provider.</item>
///   <item><c>Advise</c> (slot 5) — proves the provider got an events sink.</item>
/// </list>
/// The marker file lists the provider CLSIDs to watch (one per line, <c>*</c> for every provider):
/// <code>
/// 60b78e88-ead8-445c-9cfd-0b87f74ea6cd   # Windows password provider (credprovs.dll)
/// max=1                                  # objects to instrument per CLSID (default 1)
/// </code>
/// </summary>
internal static class CredProvProviderDiagnostics
{
    /// <summary>IID {d27c3481-5a1c-45b2-8aaa-c20ebbe8229e} = <c>ICredentialProvider</c>.</summary>
    private static readonly Guid CredentialProviderIid = new("d27c3481-5a1c-45b2-8aaa-c20ebbe8229e");

    private const string ConfigName = "provider-probe.txt";

    /// <summary>ICredentialProvider slots (after IUnknown): slot, name, follow the call, out-kind, priority.</summary>
    private static readonly (int Slot, string Name, bool Follow, int OutKind, int Priority)[] ProbedSlots =
    [
        (9, "GetCredentialCount", true, 3, 0),
        (10, "GetCredentialAt", true, 2, 1),
        (3, "SetUsageScenario", true, 0, 2),
        (5, "Advise", false, 0, 3),
    ];

    private static readonly object Gate = new();
    private static readonly Dictionary<string, int> InstrumentedPerClass = new(StringComparer.Ordinal);
    private static readonly HashSet<string> Reported = new(StringComparer.Ordinal);
    private static bool _warned;

    /// <summary>
    /// Called by <see cref="ImaginedNT.Core.Com.ComRuntime"/> after a guest in-process server produced
    /// an interface pointer.  Cheap unless <c>provider-probe.txt</c> exists.
    /// </summary>
    internal static void OnObjectCreated(ImaginedRuntime runtime, ImaginedThread thread, Guid classId,
        Guid interfaceId, ulong pointer)
    {
        if (pointer < 0x10000) return;
        // The same DLLs also serve ICredentialProviderFilter; filters never enumerate credentials, so
        // instrumenting them would only burn debug-register slots.
        if (interfaceId != CredentialProviderIid) return;
        try
        {
            var directory = Path.GetDirectoryName(runtime.Options.TraceFile);
            if (directory is null) return;
            if (!TryLoadConfig(directory, out var wanted, out var max)) return;
            if (!wanted(classId)) return;
            var process = thread.Process;
            var key = string.Create(CultureInfo.InvariantCulture, $"{process.Id}:{classId:B}");
            lock (Gate)
            {
                InstrumentedPerClass.TryGetValue(key, out var count);
                if (max > 0 && count >= max) return;
                InstrumentedPerClass[key] = count + 1;
            }

            var memory = process.Memory;
            var vtable = memory.Read<ulong>(pointer);
            if (vtable < 0x10000) return;
            runtime.Trace.Info($"provider probe: object clsid={classId:B} iid={interfaceId:B} ptr=0x{pointer:X} " +
                $"vtable={process.DescribeAddress(vtable)}", process.Id, thread.Id);

            foreach (var slot in ProbedSlots)
            {
                var address = memory.Read<ulong>(vtable + (ulong)(slot.Slot * 8));
                if (address < 0x10000) continue;
                var module = process.FindModule(address);
                var label = module is null
                    ? $"0x{address:X16}:{slot.Name}"
                    : $"{module.Image.FileName}+0x{address - module.BaseAddress:X}:{slot.Name}";
                runtime.Trace.Info($"provider probe: slot {slot.Slot} {slot.Name} -> {process.DescribeAddress(address)}" +
                    (slot.Follow ? " (follows the call to report its result)" : ""), process.Id, thread.Id);
                GuestBreakpoints.ArmDynamic((uint)process.Id, address, label, slot.Follow, slot.OutKind, slot.Priority);
            }

            lock (Gate)
            {
                if (Reported.Add($"{process.Id}:{classId:B}"))
                    runtime.Trace.Info($"provider probe: watching {classId:B}, {ProbedSlots.Length} vtable slots armed " +
                        "for the next API call on the activating thread", process.Id, thread.Id);
            }
        }
        catch (Exception ex)
        {
            lock (Gate)
            {
                if (_warned) return;
                _warned = true;
            }
            runtime.Trace.Warn($"provider probe failed: {ex.GetType().Name}: {ex.Message}", thread.Process.Id, thread.Id);
        }
    }

    /// <summary>
    /// Reads <c>provider-probe.txt</c>.  Returns false when the file is absent or lists nothing, which
    /// keeps the probe completely inactive by default.
    /// </summary>
    private static bool TryLoadConfig(string directory, out Func<Guid, bool> wanted, out int max)
    {
        wanted = static _ => false;
        max = 1;
        var path = Path.Combine(directory, ConfigName);
        if (!File.Exists(path)) return false;
        var classes = new HashSet<Guid>();
        var all = false;
        var configuredMax = -1;
        foreach (var raw in File.ReadAllLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;
            if (line.StartsWith("max=", StringComparison.OrdinalIgnoreCase))
            {
                if (int.TryParse(line[4..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value))
                    configuredMax = value;
                continue;
            }
            if (line is "*" or "all") { all = true; continue; }
            if (Guid.TryParse(line.Trim('{', '}'), out var classId)) classes.Add(classId);
        }
        if (!all && classes.Count == 0) return false;
        wanted = classId => all || classes.Contains(classId);
        max = configuredMax;
        return true;
    }
}
