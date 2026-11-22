using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Diagnostic hardware breakpoints (DR0..DR3) on guest code.  The marker file
/// <c>guest-breakpoints.txt</c> next to the trace file lists probes and memory samples:
/// <code>
/// winlogon.exe+0x1E95F             # one probe per line, at most four per thread
/// logoncontroller.dll+0x72A20!
/// credprovs.dll+0x7990!>3          # '!' repeat, '>' follow the call, '>N' sample out params
/// mem=winlogon.exe+0xD0578:u32     # sampled on every hit
/// mem=winlogon.exe+0xD0FE0:u64
/// </code>
/// The first API call a guest thread makes installs the probes on that thread; a hit logs the whole
/// register file plus the memory samples and then disables its own slot, so every probe fires once
/// and the guest keeps running undisturbed.  With <c>&gt;</c> the slot is repointed at the call's
/// return address and a second <c>guest breakpoint return:</c> line reports the call's result, with
/// <c>&gt;1</c> = u32 at rdx, <c>&gt;2</c> = pointer at r8, <c>&gt;3</c> = u32 at rdx/r8/r9.
/// </summary>
internal static class GuestBreakpoints
{
    // x64: CONTEXT_AMD64 (0x00100000) | CONTEXT_DEBUG_REGISTERS (0x10).
    private const uint ContextDebugRegisters = 0x00100010;
    private const uint StatusSingleStep = 0x80000004;
    private const string MarkerName = "guest-breakpoints.txt";

    /// <summary>One probe line from the marker.  A trailing <c>!</c> keeps the breakpoint armed.</summary>
    private sealed record ProbeSpec(string Module, ulong Rva, string Label, bool Repeat, bool Follow, int OutKind);
    private sealed record SampleSpec(string Module, ulong Rva, int Size, string Label, string? Register, long Offset,
        bool Deref, bool Text = false);

    /// <summary>
    /// A probe installed by managed code (not by the marker) at a guest address that is only known at
    /// runtime, such as a method taken from a COM vtable of an object the guest just created.
    /// </summary>
    /// <param name="Follow">On a hit, move the slot to the call's return address and log the result.</param>
    /// <param name="OutKind">0=none, 1=u32 at rdx, 2=*(r8) pointer, 3=u32 at rdx/r8/r9.</param>
    internal sealed record PendingProbe(uint ProcessId, ulong Address, string Label, bool Follow, int OutKind,
        int Priority);

    private sealed record Probe(int Slot, ulong Address, string Label, bool Repeat, bool Follow, int OutKind);
    private sealed record FollowState(ulong Entry, ulong ReturnAddress, string Label, int OutKind, ulong Rdx, ulong R8,
        ulong R9, bool Repeat);

    private static readonly object Gate = new();
    private static readonly ConcurrentDictionary<uint, Probe[]> Armed = new();
    private static readonly ConcurrentDictionary<uint, ConcurrentDictionary<string, byte>> Installed = new();
    private static readonly ConcurrentDictionary<uint, long> NextRetry = new();
    private static readonly ConcurrentDictionary<uint, bool> ReportedFailure = new();
    private static readonly ConcurrentDictionary<string, PendingProbe> Dynamic = new();
    private static readonly ConcurrentDictionary<(uint NativeId, int Slot), FollowState> Follow = new();
    private static ProbeSpec[] _probes = [];
    private static SampleSpec[] _samples = [];
    private static DateTime _stamp;
    private static bool _loaded;
    private static int _repeatHits;
    private static readonly ConcurrentDictionary<(ulong Address, ulong Rsp), int> _repeatAt = new();

    /// <summary>
    /// Registers a probe on a runtime-discovered guest address.  The probe is armed by the next managed
    /// API call the owning thread makes (that is the only point where its debug registers can be set).
    /// </summary>
    internal static void ArmDynamic(uint processId, ulong address, string label, bool follow, int outKind,
        int priority = 100)
    {
        if (address < 0x10000) return;
        Dynamic[$"{processId}:{label}"] = new PendingProbe(processId, address, label, follow, outKind, priority);
    }

    /// <summary>
    /// Installs the marker's probes on the calling guest thread.  A probe whose module is not
    /// loaded yet is retried on the next API call, so probes can target modules that a thread
    /// loads later (e.g. the credential data model created after the console UI thread starts).
    /// </summary>
    internal static void TryInstall(ImaginedRuntime runtime, ImaginedProcess process, ImaginedThread thread)
    {
        var nativeId = (uint)thread.NativeId;
        if (nativeId == 0) return;
        var installed = Installed.GetOrAdd(nativeId, _ => new(StringComparer.Ordinal));
        // Retrying an unresolved probe costs a marker stat per API call; 100 ms is plenty for a
        // module that loads later while keeping the normal API path free of file I/O.
        var now = Environment.TickCount64;
        if (NextRetry.TryGetValue(nativeId, out var next) && now < next) return;
        NextRetry[nativeId] = now + 100;
        if (!Load(runtime)) return;
        var dynamicProbes = Dynamic.Values
            .Where(p => p.ProcessId == (uint)process.Id)
            .OrderBy(p => p.Priority)
            .ThenBy(p => p.Label, StringComparer.Ordinal)
            .ToArray();
        if (_probes.Length == 0 && dynamicProbes.Length == 0) return;
        if (installed.Count >= _probes.Length + dynamicProbes.Length) return;
        Armed.TryGetValue(nativeId, out var armed);
        var used = new HashSet<int>(armed?.Select(p => p.Slot) ?? []);
        if (used.Count >= 4) return;

        var probes = new List<Probe>(4);
        foreach (var spec in dynamicProbes)
        {
            if (used.Count >= 4) break;
            if (installed.ContainsKey(spec.Label)) continue;
            var slot = 0;
            while (used.Contains(slot)) slot++;
            used.Add(slot);
            // A runtime probe keeps reporting every call; the return probe re-arms the entry point.
            probes.Add(new Probe(slot, spec.Address, spec.Label, true, spec.Follow, spec.OutKind));
            installed[spec.Label] = 1;
        }
        foreach (var spec in _probes)
        {
            if (used.Count >= 4) break;
            if (installed.ContainsKey(spec.Label)) continue;
            if (Resolve(process, spec.Module, spec.Rva) is not { } address) continue;
            var slot = 0;
            while (used.Contains(slot)) slot++;
            used.Add(slot);
            probes.Add(new Probe(slot, address, spec.Label, spec.Repeat, spec.Follow, spec.OutKind));
            installed[spec.Label] = 1;
        }
        if (probes.Count == 0) return;

        // CONTEXT must be 16-byte aligned; the JIT does not guarantee that for a managed local, and
        // GetThreadContext then fails with ERROR_NOACCESS (998).  Use an aligned native buffer.
        var contextSize = Marshal.SizeOf<SyscallInterceptor.CONTEXT>();
        var raw = Marshal.AllocHGlobal(contextSize + 16);
        var aligned = (nint)((raw.ToInt64() + 15) & ~15L);
        var current = GetCurrentThread();
        try
        {
            var context = new SyscallInterceptor.CONTEXT { ContextFlags = ContextDebugRegisters };
            Marshal.StructureToPtr(context, aligned, false);
            if (!GetThreadContext(current, aligned))
            {
                ReportFailure(runtime, process, $"guest breakpoints: GetThreadContext failed ({Marshal.GetLastWin32Error()})");
                return;
            }
            context = Marshal.PtrToStructure<SyscallInterceptor.CONTEXT>(aligned);
            var dr0 = context.Dr0;
            var dr1 = context.Dr1;
            var dr2 = context.Dr2;
            var dr3 = context.Dr3;
            var dr7 = context.Dr7;
            foreach (var probe in probes)
            {
                Follow.TryRemove((nativeId, probe.Slot), out _);
                // Execution breakpoint: RWn = 00, LENn = 00; Ln lives at bit 2n of DR7.
                dr7 |= 1UL << (probe.Slot * 2);
                switch (probe.Slot)
                {
                    case 0: dr0 = probe.Address; break;
                    case 1: dr1 = probe.Address; break;
                    case 2: dr2 = probe.Address; break;
                    default: dr3 = probe.Address; break;
                }
            }
            context.Dr0 = dr0;
            context.Dr1 = dr1;
            context.Dr2 = dr2;
            context.Dr3 = dr3;
            context.Dr7 = dr7;
            context.ContextFlags = ContextDebugRegisters;
            Marshal.StructureToPtr(context, aligned, false);
            if (!SetThreadContext(current, aligned))
            {
                ReportFailure(runtime, process, $"guest breakpoints: SetThreadContext failed ({Marshal.GetLastWin32Error()})");
                return;
            }
            var verify = new SyscallInterceptor.CONTEXT { ContextFlags = ContextDebugRegisters };
            Marshal.StructureToPtr(verify, aligned, false);
            if (GetThreadContext(current, aligned))
            {
                verify = Marshal.PtrToStructure<SyscallInterceptor.CONTEXT>(aligned);
                runtime.Trace.Info($"guest breakpoints read-back: dr0=0x{verify.Dr0:X}, dr1=0x{verify.Dr1:X}, " +
                    $"dr2=0x{verify.Dr2:X}, dr3=0x{verify.Dr3:X}, dr7=0x{verify.Dr7:X}", process.Id, thread.Id);
            }
            else
                runtime.Trace.Warn($"guest breakpoints read-back failed ({Marshal.GetLastWin32Error()})", process.Id, thread.Id);
        }
        finally { Marshal.FreeHGlobal(raw); }
        Armed[nativeId] = (armed ?? []).Concat(probes).ToArray();
        runtime.Trace.Info($"guest breakpoints armed: thread={thread.Id}, probes=[{string.Join(", ", probes.Select(p => $"{p.Label}@0x{p.Address:X}"))}]",
            process.Id, thread.Id);
    }

    /// <summary>
    /// Handles a debug exception raised by one of the probes.  Returns true when the exception was
    /// consumed (the caller then continues execution at the instrumented instruction).
    /// </summary>
    internal static unsafe bool TryHandle(ImaginedRuntime runtime, SyscallInterceptor.EXCEPTION_POINTERS* pointers)
    {
        var record = pointers->ExceptionRecord;
        var context = pointers->ContextRecord;
        if (record is null || context is null || record->ExceptionCode != StatusSingleStep) return false;
        var address = (ulong)record->ExceptionAddress;
        var thread = runtime.GetCurrentThread();
        var process = thread?.Process;
        if (thread is null || process is null) return false;
        if (!Armed.TryGetValue((uint)thread.NativeId, out var probes)) return false;

        // A call-following probe reports its result when execution reaches the call's return address.
        // The slot has been moved there by the entry hit below, so this check must come first.
        for (var slot = 0; slot < 4; slot++)
        {
            if (!Follow.TryGetValue(((uint)thread.NativeId, slot), out var state)) continue;
            if (state.ReturnAddress != address) continue;
            Follow.TryRemove(((uint)thread.NativeId, slot), out _);
            LogReturn(runtime, process, thread, context, state);
            if (state.Repeat) SetDebugRegister(context, slot, state.Entry);
            else context->Dr7 &= ~(1UL << (slot * 2));
            return true;
        }

        Probe? hit = null;
        foreach (var probe in probes)
            if (probe.Address == address) { hit = probe; break; }
        if (hit is null) return false;

        // Follow mode: log the entry, then repoint this slot at the return address so the result of
        // the call (HRESULT plus the out parameters named by OutKind) is reported as well.
        if (hit.Follow && TryReadReturnAddress(process, context->Rsp, out var returnAddress))
        {
            Follow[((uint)thread.NativeId, hit.Slot)] = new FollowState(hit.Address, returnAddress, hit.Label,
                hit.OutKind, context->Rdx, context->R8, context->R9, hit.Repeat);
            SetDebugRegister(context, hit.Slot, returnAddress);
        }
        else if (hit.Repeat)
        {
            // One shot by default: drop the slot so the instrumented instruction executes normally.
            // A probe whose marker line ends with '!' stays armed, and every hit is traced (capped), which
            // is how a work-item or page-transition loop is followed.
            // Keep the slot armed, but tell the CPU to resume past this execution of the instruction:
            // without the resume flag the same breakpoint faults again before the instruction runs.
            context->EFlags |= 0x10000; // EFLAGS.RF
            var key = (address, context->Rsp);
            var stuck = _repeatAt.TryGetValue(key, out var seen) ? ++seen : 1;
            _repeatAt[key] = stuck;
            if (stuck > 32)
            {
                // The same instruction faulted without advancing: stop repeating so the guest is not
                // trapped in the exception handler.
                context->Dr7 &= ~(1UL << (hit.Slot * 2));
                var left = probes.Where(p => p.Slot != hit.Slot).ToArray();
                if (left.Length == 0) Armed.TryRemove((uint)thread.NativeId, out _);
                else Armed[(uint)thread.NativeId] = left;
                runtime.Trace.Warn($"guest breakpoint {hit.Label} repeated at the same rsp=0x{context->Rsp:X}; " +
                    "disarming the repeating probe", process.Id, thread.Id);
            }
            var saw = Interlocked.Increment(ref _repeatHits);
            if (saw > 400) return true;
        }
        else
        {
            context->Dr7 &= ~(1UL << (hit.Slot * 2));
            var remaining = probes.Where(p => p.Slot != hit.Slot).ToArray();
            if (remaining.Length == 0) Armed.TryRemove((uint)thread.NativeId, out _);
            else Armed[(uint)thread.NativeId] = remaining;
        }

        var caller = 0UL;
        try { caller = process.Memory.Read<ulong>(context->Rsp); } catch { }
        var samples = new System.Text.StringBuilder();
        if (_loaded)
        {
            foreach (var spec in _samples)
            {
                ulong sampleAddress;
                if (spec.Register is { } register)
                {
                    var baseValue = register switch
                    {
                        "rax" => context->Rax, "rbx" => context->Rbx, "rcx" => context->Rcx, "rdx" => context->Rdx,
                        "rsi" => context->Rsi, "rdi" => context->Rdi, "rbp" => context->Rbp, "rsp" => context->Rsp,
                        "r8" => context->R8, "r9" => context->R9, "r10" => context->R10, "r11" => context->R11,
                        "r12" => context->R12, "r13" => context->R13, "r14" => context->R14, "r15" => context->R15,
                        _ => 0UL
                    };
                    if (baseValue == 0) continue;
                    sampleAddress = (ulong)((long)baseValue + spec.Offset);
                    if (spec.Deref)
                    {
                        // '@@reg+off': follow one pointer, so the sample can report the vtable of an
                        // object the register points at without knowing its address in advance.
                        try { sampleAddress = process.Memory.Read<ulong>(sampleAddress); }
                        catch { continue; }
                        if (sampleAddress < 0x10000) continue;
                    }
                }
                else
                {
                    if (Resolve(process, spec.Module, spec.Rva) is not { } address2) continue;
                    sampleAddress = address2;
                }
                if (spec.Text)
                {
                    samples.Append($" {spec.Label}=\"{ReadWideString(process, sampleAddress)}\"");
                    continue;
                }
                try
                {
                    var value = spec.Size == 4 ? process.Memory.Read<uint>(sampleAddress) : process.Memory.Read<ulong>(sampleAddress);
                    samples.Append($" {spec.Label}=0x{value:X}");
                }
                catch { }
            }
        }
        runtime.Trace.Info($"guest breakpoint hit: {hit.Label} at 0x{address:X16}, " +
            $"rax=0x{context->Rax:X} rbx=0x{context->Rbx:X} rcx=0x{context->Rcx:X} rdx=0x{context->Rdx:X} " +
            $"rsi=0x{context->Rsi:X} rdi=0x{context->Rdi:X} rbp=0x{context->Rbp:X} rsp=0x{context->Rsp:X} " +
            $"r8=0x{context->R8:X} r9=0x{context->R9:X} r10=0x{context->R10:X} r11=0x{context->R11:X} " +
            $"r12=0x{context->R12:X} r13=0x{context->R13:X} r14=0x{context->R14:X} r15=0x{context->R15:X} " +
            $"caller={process.DescribeAddress(caller)}{samples}",
            process.Id, thread.Id);

        // The credential data model is the object behind several well-known probe sites; remember it
        // so the diagnostics/fixups do not need a heap scan when a probe already found it.
        var model = hit.Label switch
        {
            var label when label.EndsWith("+0xE09B", StringComparison.OrdinalIgnoreCase) => context->Rsi,
            var label when label.EndsWith("+0x5C62", StringComparison.OrdinalIgnoreCase) => context->Rsi,
            var label when label.EndsWith("+0x8BBC", StringComparison.OrdinalIgnoreCase) => context->Rcx,
            var label when label.EndsWith("+0x21248", StringComparison.OrdinalIgnoreCase) => context->Rbx,
            _ => 0UL
        };
        if (model != 0) CredProvModelDiagnostics.RecordModel(process.Id, model);
        return true;
    }

    /// <summary>The call's return address lives at the top of the guest stack on entry.</summary>
    private static bool TryReadReturnAddress(ImaginedProcess process, ulong rsp, out ulong returnAddress)
    {
        returnAddress = 0;
        try
        {
            returnAddress = process.Memory.Read<ulong>(rsp);
            return returnAddress >= 0x10000;
        }
        catch
        {
            return false;
        }
    }

    private static unsafe void SetDebugRegister(SyscallInterceptor.CONTEXT* context, int slot, ulong address)
    {
        switch (slot)
        {
            case 0: context->Dr0 = address; break;
            case 1: context->Dr1 = address; break;
            case 2: context->Dr2 = address; break;
            default: context->Dr3 = address; break;
        }
        context->Dr7 |= 1UL << (slot * 2);
    }

    /// <summary>
    /// Reports what a followed call returned.  <c>OutKind</c> selects the out parameters that were
    /// captured from the entry registers (rdx/r8/r9), which is how a probe can read e.g. the count a
    /// credential provider wrote after <c>GetCredentialCount</c> returned.
    /// </summary>
    private static unsafe void LogReturn(ImaginedRuntime runtime, ImaginedProcess process, ImaginedThread thread,
        SyscallInterceptor.CONTEXT* context, FollowState state)
    {
        var extra = new System.Text.StringBuilder();
        switch (state.OutKind)
        {
            case 1:
                extra.Append($" out32=0x{ReadU32(process, state.Rdx):X}");
                break;
            case 2:
                var pointer = ReadU64(process, state.R8);
                extra.Append($" out=0x{pointer:X}");
                if (pointer >= 0x10000)
                {
                    var vtable = ReadU64(process, pointer);
                    extra.Append($" outVt=0x{vtable:X} ({process.DescribeAddress(vtable)})");
                }
                break;
            case 3:
                extra.Append($" count=0x{ReadU32(process, state.Rdx):X} default=0x{ReadU32(process, state.R8):X} " +
                    $"autologon=0x{ReadU32(process, state.R9):X}");
                break;
        }
        runtime.Trace.Info($"guest breakpoint return: {state.Label} -> rax=0x{context->Rax:X}{extra} " +
            $"(ret={process.DescribeAddress(state.ReturnAddress)})", process.Id, thread.Id);
    }

    private static uint ReadU32(ImaginedProcess process, ulong address)
    {
        if (address < 0x10000) return 0;
        try { return process.Memory.Read<uint>(address); } catch { return 0; }
    }

    private static ulong ReadU64(ImaginedProcess process, ulong address)
    {
        if (address < 0x10000) return 0;
        try { return process.Memory.Read<ulong>(address); } catch { return 0; }
    }

    /// <summary>Renders a guest UTF-16 string (at most 128 characters) for a <c>str=</c> sample.</summary>
    private static string ReadWideString(ImaginedProcess process, ulong address)
    {
        if (address < 0x10000) return string.Empty;
        var buffer = new byte[256];
        try
        {
            if (!process.Memory.TryRead(address, buffer.AsSpan())) return string.Empty;
        }
        catch
        {
            return string.Empty;
        }
        var chars = new char[128];
        var count = 0;
        for (var i = 0; i + 1 < buffer.Length && count < chars.Length; i += 2)
        {
            var character = (char)(buffer[i] | (buffer[i + 1] << 8));
            if (character == '\0') break;
            chars[count++] = character is >= ' ' and < '\u3000' ? character : '.';
        }
        return new string(chars, 0, count);
    }

    private static void ReportFailure(ImaginedRuntime runtime, ImaginedProcess process, string message)
    {
        if (process.Id != 0 && !ReportedFailure.TryAdd((uint)process.Id, true)) return;
        runtime.Trace.Warn(message, process.Id);
    }

    private static ulong? Resolve(ImaginedProcess process, string module, ulong rva)
    {
        var image = process.FindModuleByName(module) ?? (process.Image is { } own &&
            own.Image.FileName.Equals(module, StringComparison.OrdinalIgnoreCase) ? own : null);
        return image is null ? null : image.BaseAddress + rva;
    }

    private static bool Load(ImaginedRuntime runtime)
    {
        lock (Gate)
        {
            try
            {
                var directory = Path.GetDirectoryName(runtime.Options.TraceFile);
                if (directory is not { Length: > 0 }) return false;
                var marker = Path.Combine(directory, MarkerName);
                if (!File.Exists(marker))
                {
                    if (_loaded) runtime.Trace.Info("guest breakpoints: marker removed; keeping the current probes");
                    // Runtime probes (ArmDynamic) do not need the marker file.
                    return true;
                }
                var stamp = File.GetLastWriteTimeUtc(marker);
                if (_loaded && stamp == _stamp) return true;
                var probes = new List<ProbeSpec>();
                var samples = new List<SampleSpec>();
                foreach (var raw in File.ReadAllLines(marker))
                {
                    var line = raw.Trim();
                    if (line.Length == 0 || line.StartsWith('#')) continue;
                    if (line.StartsWith("str=", StringComparison.OrdinalIgnoreCase))
                    {
                        // A UTF-16 string at a register: 'str=@rcx' renders the SID/name a probe
                        // received, which is how the credential tile's user key becomes visible.
                        var body = line[4..].Trim();
                        if (TryParseRegisterSample(body, out var register, out var offset))
                        {
                            var deref = body.StartsWith("@@", StringComparison.Ordinal);
                            samples.Add(new SampleSpec("", 0, 0, body, register, offset, deref, Text: true));
                        }
                        continue;
                    }
                    if (line.StartsWith("mem=", StringComparison.OrdinalIgnoreCase))
                    {
                        var body = line[4..];
                        var colon = body.LastIndexOf(':');
                        var size = 4;
                        if (colon > 0)
                        {
                            var suffix = body[(colon + 1)..].Trim();
                            if (suffix.Equals("u64", StringComparison.OrdinalIgnoreCase)) size = 8;
                            body = body[..colon];
                        }
                        if (TryParseRegisterSample(body, out var register, out var offset))
                        {
                            var deref = body.StartsWith("@@", StringComparison.Ordinal);
                            samples.Add(new SampleSpec("", 0, size, body, register, offset, deref));
                            continue;
                        }
                        if (ParseAddress(body) is not { } sample) continue;
                        samples.Add(new SampleSpec(sample.Module, sample.Rva, size, body, null, 0, false));
                        continue;
                    }
                    // Suffixes control the probe: '!' keeps it armed, '>' follows the call to report
                    // the result, and '>0..3' also selects which out parameters to sample on return.
                    // Both '!>3' and '>3!' are accepted.
                    var repeat = false;
                    var follow = false;
                    var outKind = 0;
                    for (var changed = true; changed;)
                    {
                        changed = false;
                        if (line.EndsWith('!'))
                        {
                            repeat = true;
                            line = line[..^1].TrimEnd();
                            changed = true;
                        }
                        else if (line.EndsWith('>'))
                        {
                            follow = true;
                            line = line[..^1].TrimEnd();
                            changed = true;
                        }
                        else if (line.Length > 1 && line[^1] is >= '0' and <= '3' && line[^2] == '>')
                        {
                            follow = true;
                            outKind = line[^1] - '0';
                            line = line[..^2].TrimEnd();
                            changed = true;
                        }
                    }
                    if (ParseAddress(line) is { } probe)
                        probes.Add(new ProbeSpec(probe.Module, probe.Rva, line, repeat, follow, outKind));
                }
                _probes = probes.ToArray();
                _samples = samples.ToArray();
                _stamp = stamp;
                _loaded = true;
                runtime.Trace.Info($"guest breakpoints: marker loaded, probes={_probes.Length}, samples={_samples.Length} " +
                    $"({string.Join(", ", _probes.Select(p => p.Label))})");
                return true;
            }
            catch (Exception ex)
            {
                runtime.Trace.Warn($"guest breakpoints: marker load failed: {ex.Message}");
                return false;
            }
        }
    }

    /// <summary>
    /// Parses a register-relative sample: <c>@rbx</c>, <c>@rbx+8</c>, <c>@rcx-0x10</c>.  This is how a
    /// probe reports the object it stopped in (its vtable pointer, its first fields) without knowing
    /// the object's address in advance.
    /// </summary>
    private static bool TryParseRegisterSample(string text, out string? register, out long offset)
    {
        register = null;
        offset = 0;
        if (!text.StartsWith('@')) return false;
        var name = text.TrimStart('@').Trim().ToLowerInvariant();
        var split = name.IndexOfAny(['+', '-']);
        var sign = 1L;
        if (split > 0)
        {
            sign = name[split] == '-' ? -1 : 1;
            var digits = name[(split + 1)..].Trim().Replace("0x", "", StringComparison.OrdinalIgnoreCase);
            if (!long.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out offset)) return false;
            offset *= sign;
            name = name[..split];
        }
        if (name is not ("rax" or "rbx" or "rcx" or "rdx" or "rsi" or "rdi" or "rbp" or "rsp" or
            "r8" or "r9" or "r10" or "r11" or "r12" or "r13" or "r14" or "r15")) return false;
        register = name;
        return true;
    }

    private static (string Module, ulong Rva)? ParseAddress(string text)
    {
        var plus = text.LastIndexOf('+');
        if (plus <= 0) return null;
        var module = text[..plus].Trim();
        var digits = text[(plus + 1)..].Trim().Replace("0x", "", StringComparison.OrdinalIgnoreCase);
        if (module.Length == 0 || digits.Length == 0) return null;
        if (!ulong.TryParse(digits, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var rva)) return null;
        return (module, rva);
    }

    [DllImport("kernel32.dll", EntryPoint = "GetCurrentThread")]
    private static extern IntPtr GetCurrentThread();

    [DllImport("kernel32.dll", EntryPoint = "GetThreadContext", SetLastError = true)]
    private static extern bool GetThreadContext(IntPtr thread, nint context);

    [DllImport("kernel32.dll", EntryPoint = "SetThreadContext", SetLastError = true)]
    private static extern bool SetThreadContext(IntPtr thread, nint context);
}


