using System.Runtime.InteropServices;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Instrumentation for <c>CCredProvDataModel</c> (CredProvDataModel.dll) during the logon UI.
///
/// The 19044 data model keeps its user tiles in the observable vector at <c>[model+0x80]</c>, but the
/// "selected user" (<c>[model+0x88]</c>) is only derived from the legacy <c>Users</c> vector at
/// <c>[model+0x78]</c>, which nothing in the binary ever populates.  Without a selected user the
/// credential view never appears and the credential providers enumerate no tiles.  These helpers
/// locate the live model object, dump its state and (behind a file switch) seed the selected user
/// from the first enumerated tile so the logon flow can be studied end to end.
///
/// Marker files next to <see cref="RuntimeOptions.TraceFile"/> (the app's LocalState directory):
/// <list type="bullet">
///   <item><c>model-scan-request</c> — locate the model object with a heap scan.</item>
///   <item><c>model-state-request</c> — write <c>model-state.txt</c> with the model's collections.</item>
///   <item><c>guest-patch-selected-user</c> — QI the first tile to <c>IUser</c> and call
///     <c>CCredProvDataModel::_SetSelectedUser</c> (RVA 0x21B8) on the model's UI thread.</item>
/// </list>
/// The hook entry point is called from a frequently used virtualized API (kernel32!GetCurrentThreadId)
/// so it runs on the guest thread that owns the model.
/// </summary>
internal static class CredProvModelDiagnostics
{
    private const string ModuleName = "CredProvDataModel.dll";
    private const ulong ModelVtableRva = 0x6E638;
    private const ulong SetSelectedUserRva = 0x21B8;

    /// <summary>IID {837c3232-b75b-4f12-bf4c-d85f57d3882f} (the model's selected-user interface).</summary>
    private static readonly byte[] UserIid =
    [
        0x32, 0x32, 0x7c, 0x83, 0x5b, 0xb7, 0x12, 0x4f,
        0xbf, 0x4c, 0xd8, 0x5f, 0x57, 0xd3, 0x88, 0x2f
    ];

    /// <summary>Interfaces the tile/group data may implement; only used for the QI report.</summary>
    private static readonly byte[] GroupIid =
    [
        0xf5, 0x72, 0x6e, 0xba, 0x7d, 0xf4, 0xad, 0x4a,
        0x8b, 0xb6, 0x1b, 0xba, 0x3a, 0x75, 0x0e, 0x9f
    ];

    private static readonly byte[] VisibilityIid =
    [
        0x94, 0x20, 0xc1, 0x3e, 0x52, 0x49, 0xc9, 0x4d,
        0xb9, 0xc7, 0x5e, 0x14, 0xd8, 0x97, 0x20, 0xdb
    ];

    private static readonly byte[] TileIid =
    [
        0x29, 0xb8, 0xdc, 0x74, 0xe1, 0x3e, 0x2c, 0x4e,
        0xb9, 0x72, 0xe9, 0x4b, 0xea, 0x18, 0xf1, 0xb2
    ];

    private static readonly object Gate = new();
    private static ulong _model;
    private static int _pid;
    private static long _nextTick;
    private static bool _patched;
    private static ulong _pendingUser;
    private static bool _scanFailed;
    private static bool _warned;
    private static string? _directory;

    /// <summary>Records a model pointer observed by a guest breakpoint (no heap scan needed).</summary>
    internal static void RecordModel(int pid, ulong model)
    {
        if (model < 0x10000) return;
        lock (Gate)
        {
            if (_pid == pid && _model != 0) return;
            _pid = pid;
            _model = model;
            _patched = false;
            _scanFailed = false;
        }
    }

    /// <summary>Per-API-call hook body; cheap when no marker file is present.</summary>
    internal static void OnApiCall(ApiCallContext c)
    {
        var now = Environment.TickCount64;
        if (now < Volatile.Read(ref _nextTick)) return;
        Volatile.Write(ref _nextTick, now + 250);
        try
        {
            var directory = _directory ??= Path.GetDirectoryName(c.Runtime.Options.TraceFile);
            if (directory is null) return;
            var scan = File.Exists(Path.Combine(directory, "model-scan-request"));
            var dump = File.Exists(Path.Combine(directory, "model-state-request"));
            var patch = File.Exists(Path.Combine(directory, "guest-patch-selected-user"));
            if (!scan && !dump && !patch && _model == 0) return;
            if (_model == 0 || _pid != c.Process.Id)
            {
                if (c.Process.FindModuleByName(ModuleName) is null) return;
                if (c.Process.Id != _pid) { _pid = c.Process.Id; _model = 0; _patched = false; }
                var found = ScanForModel(c);
                if (found == 0)
                {
                    if (!_scanFailed)
                    {
                        _scanFailed = true;
                        c.Runtime.Trace.Warn($"credprov model scan: no CCredProvDataModel object found in pid={c.Process.Id}", c.Process.Id, c.Thread.Id);
                    }
                    return;
                }
                _scanFailed = false;
                RecordModel(c.Process.Id, found);
                c.Runtime.Trace.Info($"credprov model scan: CCredProvDataModel at 0x{found:X} (pid={c.Process.Id})", c.Process.Id, c.Thread.Id);
            }
            if (c.Process.Id != _pid || _model == 0) return;
            Observe(c);
            if (dump) DumpState(c, directory);
            // Keep the selection seeded across model resets: StartCredProvsIfNecessary calls
            // ResetAsync when the credential request arrives, which clears the selected user and
            // rebuilds the tile collection a few seconds later.
            var groupsSize = ReadU32(c, ReadU64(c, _model + 0x80) + 0x58);
            var selectedNow = ReadU64(c, _model + 0x88);
            if (patch && selectedNow == 0)
            {
                if (groupsSize > 0) PatchSelectedUser(c, directory);
                else if (_pendingUser != 0)
                {
                    // The model's ResetAsync (triggered by the credential request) clears the selected
                    // user before the tiles are re-enumerated.  We hold a reference to the previously
                    // seeded IUser, so restore it immediately instead of waiting for the new tiles.
                    c.Write(_model + 0x88, _pendingUser);
                    c.Runtime.Trace.Info($"credprov selected-user patch: restored retained user 0x{_pendingUser:X} after reset", c.Process.Id, c.Thread.Id);
                }
            }
            if (_pendingUser != 0) ApplySelectionOnUiThread(c, directory);
        }
        catch (Exception ex)
        {
            if (_warned) return;
            _warned = true;
            c.Runtime.Trace.Warn($"credprov model diagnostics failed: {ex.GetType().Name}: {ex.Message}", c.Process.Id, c.Thread.Id);
        }
    }

    // -----------------------------------------------------------------------------------------
    // Heap scan
    // -----------------------------------------------------------------------------------------

    private static ulong ScanForModel(ApiCallContext c)
    {
        var module = c.Process.FindModuleByName(ModuleName);
        if (module is null) return 0;
        var vtable = module.BaseAddress + ModelVtableRva;
        var buffer = new byte[256 * 1024];
        ulong address = 0x10000;
        const ulong limit = 0x00007FFF_FFFE0000;
        while (address < limit)
        {
            var query = c.Memory.Query(address);
            if (query is null) { address += 0x1000; continue; }
            var region = query.BaseAddress;
            var size = query.RegionSize == 0 ? 0x1000UL : query.RegionSize;
            address = region + size;
            if (query.State != MemoryState.Commit || query.Type != MemoryType.Private) continue;
            if (query.Protection is not (MemoryProtection.ReadWrite or MemoryProtection.ExecuteReadWrite or
                MemoryProtection.WriteCopy or MemoryProtection.ExecuteWriteCopy)) continue;
            for (ulong offset = 0; offset + 8 <= size; offset += (ulong)buffer.Length)
            {
                var length = (int)Math.Min((ulong)buffer.Length, size - offset);
                if (!c.Memory.TryRead(region + offset, buffer.AsSpan(0, length))) break;
                for (var index = 0; index + 8 <= length; index += 8)
                {
                    if (BitConverter.ToUInt64(buffer, index) != vtable) continue;
                    var candidate = region + offset + (ulong)index;
                    if (LooksLikeModel(c, candidate)) return candidate;
                }
            }
        }
        return 0;
    }

    private static bool LooksLikeModel(ApiCallContext c, ulong candidate)
    {
        try
        {
            if (!c.Memory.IsReadable(candidate, 0x2B0)) return false;
            var mode = c.Memory.Read<uint>(candidate + 0x21C);
            if (mode is 0 or > 8) return false;
            var state = c.Memory.Read<uint>(candidate + 0x1F0);
            if (state > 3) return false;
            var users = c.Memory.Read<ulong>(candidate + 0x78);
            var groups = c.Memory.Read<ulong>(candidate + 0x80);
            if (users == 0 || groups == 0) return false;
            if (!c.Memory.IsReadable(users, 0x70) || !c.Memory.IsReadable(groups, 0x70)) return false;
            return true;
        }
        catch
        {
            return false;
        }
    }

    // -----------------------------------------------------------------------------------------
    // State observation
    // -----------------------------------------------------------------------------------------

    private static long _observed;
    private static uint _lastState = uint.MaxValue;
    private static uint _lastGroups;
    private static uint _lastCredentials;
    private static ulong _lastSelected;

    /// <summary>Logs the collections' transitions (tiles appearing, selection changing) at most once
    /// per sample, so the next boot shows when the model state actually moves.</summary>
    private static void Observe(ApiCallContext c)
    {
        var now = Environment.TickCount64;
        if (now - Interlocked.Read(ref _observed) < 1000) return;
        Interlocked.Exchange(ref _observed, now);
        var model = _model;
        var state = ReadU32(c, model + 0x1F0);
        var groups = ReadU32(c, ReadU64(c, model + 0x80) + 0x58);
        var credentials = ReadU32(c, CredentialVector(c, model) + 0x58);
        var selected = ReadU64(c, model + 0x88);
        if (state == _lastState && groups == _lastGroups && credentials == _lastCredentials &&
            selected == _lastSelected) return;
        var users = ReadU32(c, ReadU64(c, model + 0x78) + 0x58);
        _lastState = state;
        _lastGroups = groups;
        _lastCredentials = credentials;
        _lastSelected = selected;
        c.Runtime.Trace.Info($"credprov model observe: state={state} mode={ReadU32(c, model + 0x21C)} users={users} " +
            $"groups={groups} credentials={credentials} selectedUser=0x{selected:X}",
            c.Process.Id, c.Thread.Id);
    }

    /// <summary>
    /// The V1 credential collection: <c>[model+0xA8]</c> is the aggregate vector whose
    /// <c>[+0x68]</c> member is the <c>Vector&lt;Credential*&gt;</c> filled by the framework's
    /// per-provider tile enumeration.
    /// </summary>
    private static ulong CredentialVector(ApiCallContext c, ulong model) =>
        ReadU64(c, ReadU64(c, model + 0xA8) + 0x68);

    // -----------------------------------------------------------------------------------------
    // State dump
    // -----------------------------------------------------------------------------------------

    private static void DumpState(ApiCallContext c, string directory)
    {
        var model = _model;
        var lines = new List<string>
        {
            $"ts={DateTimeOffset.Now:O}",
            $"model=0x{model:X} pid={c.Process.Id}",
            $"vtable=0x{ReadU64(c, model):X}",
            $"mode=0x{ReadU32(c, model + 0x21C):X} state=0x{ReadU32(c, model + 0x1F0):X} uiThread={ReadU32(c, model + 0x2AC)}",
            $"users.vec=0x{ReadU64(c, model + 0x78):X} groups.vec=0x{ReadU64(c, model + 0x80):X}",
            $"selectedUser[+88]=0x{ReadU64(c, model + 0x88):X} aggregate[+A8]=0x{ReadU64(c, model + 0xA8):X} framework[+228]=0x{ReadU64(c, model + 0x228):X}",
            $"userArray[+2A0]=0x{ReadU64(c, model + 0x2A0):X} self[+290]=0x{ReadU64(c, model + 0x290):X}",
        };
        DumpVector(c, lines, "users", ReadU64(c, model + 0x78), 8);
        DumpVector(c, lines, "groups", ReadU64(c, model + 0x80), 16);
        DumpVector(c, lines, "credentials", CredentialVector(c, model), 8);
        try
        {
            File.WriteAllLines(Path.Combine(directory, "model-state.txt"), lines);
        }
        catch (Exception ex)
        {
            c.Runtime.Trace.Warn($"credprov model state dump failed: {ex.Message}", c.Process.Id, c.Thread.Id);
        }
        c.Runtime.Trace.Info($"credprov model state: {string.Join(" | ", lines.Skip(1).Take(4))}", c.Process.Id, c.Thread.Id);
    }

    private static void DumpVector(ApiCallContext c, List<string> lines, string label, ulong vector, int stride)
    {
        if (vector == 0) { lines.Add($"{label}: <null>"); return; }
        var size = ReadU32(c, vector + 0x58);
        var data = ReadU64(c, vector + 0x68);
        lines.Add($"{label}: vtable=0x{ReadU64(c, vector):X} size={size} data=0x{data:X}");
        if (data == 0 || size == 0 || size > 64) return;
        for (var index = 0u; index < size; index++)
        {
            var entry = data + index * (ulong)stride;
            var pointer = ReadU64(c, entry);
            var extra = stride == 16 ? $" flag={ReadU64(c, entry + 8)}" : string.Empty;
            var vtable = pointer != 0 ? $" vt=0x{ReadU64(c, pointer):X}" : string.Empty;
            lines.Add($"  {label}[{index}]=0x{pointer:X}{vtable}{extra}");
        }
    }

    // -----------------------------------------------------------------------------------------
    // Selected-user injection
    // -----------------------------------------------------------------------------------------

    private static unsafe void PatchSelectedUser(ApiCallContext c, string directory)
    {
        var model = _model;
        var groups = ReadU64(c, model + 0x80);
        if (groups == 0) return;
        var size = ReadU32(c, groups + 0x58);
        var data = ReadU64(c, groups + 0x68);
        if (size == 0 || data == 0)
        {
            c.Runtime.Trace.Info("credprov selected-user patch: waiting for the first tile", c.Process.Id, c.Thread.Id);
            return;
        }
        var entry = ReadU64(c, data);
        if (entry == 0) return;

        // The tile vector holds GroupWithVisibility wrappers; the wrapped group (the CUserData the
        // framework built from the user tile) sits at wrapper+0x70 (GroupWithVisibility::get_GroupData
        // QIs that member).  Prefer the wrapped object, then QI it to the model's user interface.
        var wrapped = ReadU64(c, entry + 0x70);
        var target = wrapped != 0 && ReadU64(c, wrapped) > 0x10000 ? wrapped : entry;
        var vtable = ReadU64(c, target);
        if (vtable == 0) return;

        // QI the tile to the model's user interface; the scratch buffer lives on the host heap, which
        // is the same address space the guest runs in.
        var scratch = HostLocalAlloc(0x40 /* LPTR */, 0x40);
        if (scratch == 0) return;
        try
        {
            var address = (ulong)scratch;
            c.Write(address, 0UL);
            c.WriteBytes(address + 16, UserIid);
            var queryInterface = ReadU64(c, vtable);
            var hr = (int)c.Thread.InvokeGuest(queryInterface, [target, address + 16, address]);
            var user = ReadU64(c, address);
            if (hr < 0 || user == 0)
            {
                // Report which of the related interfaces the tile data implements; that identifies the
                // exact interface the model's selected-user slot expects.
                foreach (var candidate in new[] { ("user", UserIid), ("group", GroupIid), ("visibility", VisibilityIid), ("tile", TileIid) })
                {
                    c.Write(address, 0UL);
                    c.WriteBytes(address + 16, candidate.Item2);
                    var probeHr = (int)c.Thread.InvokeGuest(queryInterface, [target, address + 16, address]);
                    c.Runtime.Trace.Info($"credprov selected-user patch: QI {candidate.Item1} -> hr=0x{probeHr:X8} ptr=0x{ReadU64(c, address):X}", c.Process.Id, c.Thread.Id);
                }
                c.Runtime.Trace.Warn($"credprov selected-user patch: QI to IUser failed hr=0x{hr:X8} (wrapper=0x{entry:X} target=0x{target:X})", c.Process.Id, c.Thread.Id);
                return;
            }

            // Run the model's own _SetSelectedUser even when we are not on its UI thread: the event it
            // raises is what makes the credential framework enumerate the provider tiles for the
            // account.  If it fails, fall back to the raw ComPtr assignment (the view only needs the
            // pointer); the QI reference keeps the object alive.
            var uiThread = ReadU32(c, model + 0x2AC);
            c.Write(address + 24, 0UL);
            var setSelected = c.Process.FindModuleByName(ModuleName)!.BaseAddress + SetSelectedUserRva;
            var result = (int)c.Thread.InvokeGuest(setSelected, [model, user, address + 24]);
            if (result < 0)
            {
                c.Write(model + 0x88, user);
                _pendingUser = user;
            }
            _patched = true;
            c.Runtime.Trace.Info($"credprov selected-user patch: model=0x{model:X} tile=0x{entry:X} user=0x{user:X} thread={c.Thread.Id} uiThread={uiThread} hr=0x{result:X8} deferred={_pendingUser != 0}",
                c.Process.Id, c.Thread.Id);
            DumpState(c, directory);
        }
        finally
        {
            HostLocalFree(scratch);
        }
    }

    /// <summary>
    /// Repeats the selection through the model's own <c>_SetSelectedUser</c> once the hook happens to
    /// run on the model's UI thread.  The event it raises is what makes the credential framework
    /// enumerate the provider tiles for the newly selected account.
    /// </summary>
    private static unsafe void ApplySelectionOnUiThread(ApiCallContext c, string directory)
    {
        var model = _model;
        var uiThread = ReadU32(c, model + 0x2AC);
        if (uiThread == 0) return;
        var user = _pendingUser;
        var scratch = HostLocalAlloc(0x40 /* LPTR */, 0x10);
        if (scratch == 0) return;
        try
        {
            var address = (ulong)scratch;
            c.Write(address, 0UL);
            var setSelected = c.Process.FindModuleByName(ModuleName)!.BaseAddress + SetSelectedUserRva;
            var result = (int)c.Thread.InvokeGuest(setSelected, [model, user, address]);
            if (result < 0)
            {
                _pendingUser = 0;
                c.Runtime.Trace.Warn($"credprov selected-user patch: deferred _SetSelectedUser hr=0x{result:X8}", c.Process.Id, c.Thread.Id);
                return;
            }
            _pendingUser = 0;
            c.Runtime.Trace.Info($"credprov selected-user patch: _SetSelectedUser on the model UI thread -> changed={ReadU64(c, address)}", c.Process.Id, c.Thread.Id);
            DumpState(c, directory);
        }
        finally
        {
            HostLocalFree(scratch);
        }
    }

    private static ulong ReadU64(ApiCallContext c, ulong address)
    {
        try { return c.Memory.Read<ulong>(address); } catch { return 0; }
    }

    private static uint ReadU32(ApiCallContext c, ulong address)
    {
        try { return c.Memory.Read<uint>(address); } catch { return 0; }
    }

    [DllImport("kernel32.dll", EntryPoint = "LocalAlloc", SetLastError = true)]
    private static extern nint HostLocalAlloc(uint flags, nuint size);

    [DllImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    private static extern nint HostLocalFree(nint memory);
}
