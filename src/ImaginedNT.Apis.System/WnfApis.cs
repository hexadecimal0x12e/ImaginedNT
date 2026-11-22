using System.Runtime.CompilerServices;
using System.Security.AccessControl;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;
using ImaginedNT.Core.Objects;
using AccessRule = ImaginedNT.Core.Security.AccessRule;

namespace ImaginedNT.Core.Runtime;

public static class WnfApis
{
    private sealed class StateStore
    {
        internal readonly Dictionary<(ulong Name, string Scope), (uint Stamp, byte[] Data)> Values = new();
        internal readonly List<Subscription> Subscriptions = new();
        internal readonly Dictionary<ImaginedProcess, EventObject?> Events = new();
        internal readonly HashSet<ulong> Created = new();
        internal ulong NextId;
    }
    private sealed class Subscription(ImaginedProcess owner, ulong name, string scope, ulong id)
    {
        internal readonly ImaginedProcess Owner = owner;
        internal readonly ulong Name = name, Id = id;
        internal readonly string Scope = scope;
        internal bool Pending, InFlight;
    }
    private static readonly ConditionalWeakTable<ImaginedRuntime, StateStore> Stores = new();
    private static readonly string[] RegistrationPaths =
    [
        @"SYSTEM\CurrentControlSet\Control\Notifications",
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Notifications",
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\VolatileNotifications"
    ];

    /// <summary>
    /// "No event yet" payloads for well-known states whose contract defines a value even before any
    /// publisher runs.  Currently only the NGC PIN-reset scenario state that credprovs queries while
    /// building the password field (0 = no PIN reset in progress).
    /// </summary>
    private static readonly Dictionary<ulong, byte[]> DefaultStatePayloads = new()
    {
        [0x41850923A3BC4035UL] = [0, 0, 0, 0]
    };

    private static uint Resolve(ApiCallContext c, ulong explicitScope, uint access, out ulong name, out string scope)
    {
        name = c.Read<ulong>(c.Arg(0));
        scope = "";
        var decoded = name ^ 0x41C64E6DA3BC0074UL;
        var lifetime = (int)((decoded >> 4) & 3);
        var dataScope = (int)((decoded >> 6) & 15);
        if ((decoded & 15) != 1 || dataScope > 4) return NtStatus.InvalidParameter;
        if (explicitScope != 0)
        {
            c.Runtime.Trace.Warn($"WNF explicit scope is unsupported: name=0x{name:X16}, explicitScope=0x{explicitScope:X}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotSupported;
        }
        // Persistent state names keep their payload in the registry on a real system; the
        // virtual registry already gives the state a process-independent lifetime, so accept
        // the persistence flag instead of failing LogonUI's logon-notification state.
        if ((decoded & 0x400) != 0)
            c.Runtime.Trace.Info($"WNF persistent state accepted: name=0x{name:X16}", c.Process.Id, c.Thread.Id);
        if (lifetime == 3) return NtStatus.ObjectNameNotFound;
        var registry = RegistryStore.Get(c.Runtime, c.Process.FileSystem.Root);
        byte[]? descriptor;
        lock (registry.Gate)
        {
            var key = RegistryStore.Find(registry.Root(0x80000002), RegistrationPaths[lifetime]);
            descriptor = key is not null && key.Values.TryGetValue(name.ToString("X16"), out var value) && value.Type == 3 ? value.Data : null;
        }
        if (descriptor is null)
        {
            // States created at run time through NtCreateWnfStateName have no registry
            // registration; the creator's security descriptor is authoritative.
            var store = Stores.GetValue(c.Runtime, _ => new());
            lock (store)
            {
                if (!store.Created.Contains(name))
                {
                    c.Runtime.Trace.Warn($"WNF state is not registered: name=0x{name:X16}, lifetime={lifetime}, scope={dataScope}", c.Process.Id, c.Thread.Id);
                    return NtStatus.ObjectNameNotFound;
                }
            }
        }
        else
        {
            try
            {
                var sd = new RawSecurityDescriptor(descriptor, 0);
                if (sd.DiscretionaryAcl is { } acl)
                {
                    var rules = new List<AccessRule>();
                    var conditional = 0;
                    var skipped = 0;
                    foreach (GenericAce ace in acl)
                    {
                        if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                        // Conditional (callback) ACEs carry a binary condition this runtime cannot
                        // evaluate, and object ACEs are not modelled.  Failing the whole state on
                        // them breaks logoncontroller: it publishes WNF_SHEL_LOCKSCREEN_ACTIVE
                        // through a descriptor whose first ACE is a callback allow for Everyone,
                        // and treats STATUS_NOT_SUPPORTED as fatal.  Apply the ACE's base allow or
                        // deny mask instead, and ignore ACE shapes we cannot represent.
                        if (ace is not CommonAce a) { skipped++; continue; }
                        if (a.AceType is not (AceType.AccessAllowed or AceType.AccessDenied or
                                AceType.AccessAllowedCallback or AceType.AccessDeniedCallback))
                        {
                            skipped++;
                            continue;
                        }
                        if (a.IsCallback) conditional++;
                        var mask = unchecked((uint)a.AccessMask);
                        if ((mask & 0x90000000) != 0) mask |= 1;
                        if ((mask & 0x50000000) != 0) mask |= 2;
                        var allowed = a.AceType is AceType.AccessAllowed or AceType.AccessAllowedCallback;
                        rules.Add(new(a.SecurityIdentifier.Value, mask, allowed));
                    }
                    if (conditional > 0)
                        c.Runtime.Trace.Info($"WNF state 0x{name:X16}: applied {conditional} conditional ACE(s) without their condition",
                            c.Process.Id, c.Thread.Id);
                    if (skipped > 0)
                        c.Runtime.Trace.Warn($"WNF state 0x{name:X16}: ignored {skipped} unsupported ACE(s)",
                            c.Process.Id, c.Thread.Id);
                    if (!new ResourceSecurity(rules).Allows(c.Thread.EffectiveToken, access)) return NtStatus.AccessDenied;
                }
            }
            catch (ArgumentException) { return NtStatus.InvalidParameter; }
        }
        scope = dataScope switch
        {
            1 => "session:" + c.Process.SessionId,
            2 => "user:" + c.Thread.EffectiveToken.User.Sid,
            3 => "process:" + c.Process.Id,
            _ => ""
        };
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtCreateWnfStateName", ApiCategory.System, "ntdll!ZwCreateWnfStateName")]
    private static ulong CreateStateName(ApiCallContext c)
    {
        if (c.Arg(0) == 0 || !c.Memory.IsWritable(c.Arg(0), 8)) return NtStatus.AccessViolation;
        var lifetime = c.Arg32(1);
        var dataScope = c.Arg32(2);
        var maxSize = c.Arg32(4);
        if (lifetime is < 1 or > 4 || dataScope > 4 || maxSize > 4096) return NtStatus.InvalidParameter;
        var store = Stores.GetValue(c.Runtime, _ => new());
        ulong name;
        lock (store)
        {
            var serial = ++store.NextId;
            // Version 1 in the low nibble, data scope in bits 6-9, serial in the high bits.
            // The lifetime nibble is left as "well known" because the name is tracked in the
            // run-time created set instead of a registry registration.
            var decoded = 1UL | ((ulong)(dataScope & 15) << 6) | (serial << 10);
            name = decoded ^ 0x41C64E6DA3BC0074UL;
            store.Created.Add(name);
        }
        c.Write(c.Arg(0), name);
        c.Runtime.Trace.Info($"NtCreateWnfStateName: lifetime={lifetime}, scope={dataScope}, persist={c.ArgBool(3)}, " +
            $"maxSize={maxSize} -> 0x{name:X16}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQueryWnfStateData", ApiCategory.System, "ntdll!ZwQueryWnfStateData")]
    private static ulong Query(ApiCallContext c)
    {
        // NtQueryWnfStateData(StateName, TypeId, ExplicitScope, ChangeStamp, Buffer, BufferSize)
        if (c.Arg(1) != 0)
            c.Runtime.Trace.Info($"NtQueryWnfStateData: typeId=0x{c.Arg(1):X} ignored", c.Process.Id, c.Thread.Id);
        if (!c.Memory.IsWritable(c.Arg(3), 4) || !c.Memory.IsReadable(c.Arg(5), 4) || !c.Memory.IsWritable(c.Arg(5), 4))
            return NtStatus.AccessViolation;
        var status = Resolve(c, c.Arg(2), 1, out var name, out var scope);
        if (status != NtStatus.Success) return status;
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            // Registered states begin with no payload until a guest publisher updates them.
            var value = store.Values.GetValueOrDefault((name, scope), (Stamp: 0u, Data: Array.Empty<byte>()));
            // A few system states never get a publisher inside the virtual session, yet their
            // "nothing has happened" value is part of the contract.  credprovs reads
            // WNF_NGC_PIN_RESET_SCENARIO_STATE_CHANGE while composing the password field; a real
            // machine answers with a 4-byte state, and returning an empty payload instead pushes
            // the provider into its WNF subscription path for no benefit.
            if (value.Data.Length == 0 && DefaultStatePayloads.TryGetValue(name, out var defaultPayload))
                value = (Stamp: 1u, Data: defaultPayload);
            var capacity = c.Read<uint>(c.Arg(5));
            c.Write(c.Arg(3), value.Stamp);
            c.Write(c.Arg(5), (uint)value.Data.Length);
            c.Runtime.Trace.Info($"NtQueryWnfStateData: name=0x{name:X16}, scope='{scope}', stamp={value.Stamp}, " +
                $"length={value.Data.Length}, capacity={capacity}, data={Convert.ToHexString(value.Data)}",
                c.Process.Id, c.Thread.Id);
            if (capacity < value.Data.Length) return NtStatus.BufferTooSmall;
            if (!c.Memory.IsWritable(c.Arg(4), (ulong)value.Data.Length)) return NtStatus.AccessViolation;
            c.WriteBytes(c.Arg(4), value.Data);
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtUpdateWnfStateData", ApiCategory.System, "ntdll!ZwUpdateWnfStateData")]
    private static ulong Update(ApiCallContext c)
    {
        // NtUpdateWnfStateData(StateName, Buffer, Length, MatchingValue, MatchingValueLength,
        //                      TypeId, ExplicitScope).  The number of arguments the guest ntdll
        // wrapper forwards varies between call sites, so only the first four are trusted here:
        // a matching value is honoured when it is a readable buffer, and explicit scopes are
        // resolved from the state name itself (the virtual store is per runtime).
        var length = c.Arg32(2);
        if (length > 4096) return NtStatus.InvalidParameter;
        if (length != 0 && !c.Memory.IsReadable(c.Arg(1), length)) return NtStatus.AccessViolation;
        var status = Resolve(c, 0, 2, out var name, out var scope);
        if (status != NtStatus.Success)
        {
            c.Runtime.Trace.Warn($"NtUpdateWnfStateData: name=0x{(c.Arg(0) != 0 ? c.Read<ulong>(c.Arg(0)) : 0):X16}, length={length}, " +
                $"args=[0x{c.Arg(3):X},0x{c.Arg(4):X},0x{c.Arg(5):X},0x{c.Arg(6):X}] -> 0x{status:X8}",
                c.Process.Id, c.Thread.Id);
            return status;
        }
        var data = length == 0 ? [] : c.ReadBytes(c.Arg(1), (int)length);
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            var previous = store.Values.GetValueOrDefault((name, scope));
            var matchingLength = c.Arg32(4);
            if (c.Arg(3) != 0 && matchingLength != 0 && matchingLength <= 4096 &&
                c.Memory.IsReadable(c.Arg(3), matchingLength))
            {
                var matches = matchingLength == previous.Data.Length &&
                    c.ReadBytes(c.Arg(3), (int)matchingLength).AsSpan().SequenceEqual(previous.Data.AsSpan());
                if (!matches)
                {
                    c.Runtime.Trace.Info($"NtUpdateWnfStateData: name=0x{name:X16}, matching value did not match " +
                        $"(stamp={previous.Stamp}) -> STATUS_UNSUCCESSFUL", c.Process.Id, c.Thread.Id);
                    return 0xC0000001;
                }
            }
            store.Values[(name, scope)] = (unchecked(previous.Stamp + 1), data);
            var frames = string.Empty;
            if (length == 4 && data.Length == 4 && data[0] == 0 &&
                Path.GetFileName(c.Process.ImagePath).Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase) &&
                c.ReturnAddressSlot != 0)
            {
                // Publishing zero ends the logon session.  The guest stack is not unwound here, so
                // scan it for return addresses into winlogon itself: they name the shutdown caller
                // (WluiShutdown from WinMain vs the cold path inside WluiiWaitForServer).
                var builder = new System.Text.StringBuilder();
                var image = c.Process.Image;
                for (ulong offset = 8; offset < 0x1000; offset += 8)
                {
                    ulong frame;
                    try { frame = c.Memory.Read<ulong>(c.ReturnAddressSlot + offset); }
                    catch { break; }
                    if (frame == 0 || c.Process.FindModule(frame) is null) continue;
                    if (image is null || frame < image.BaseAddress || frame >= image.BaseAddress + image.Image.SizeOfImage) continue;
                    builder.Append(' ').Append(c.Process.DescribeAddress(frame));
                    if (builder.Length > 300) break;
                }
                frames = $", caller stack:{builder}";
            }
            c.Runtime.Trace.Info($"NtUpdateWnfStateData: name=0x{name:X16}, scope='{scope}', length={length}, " +
                $"data={Convert.ToHexString(data)}, args=[0x{c.Arg(3):X},0x{c.Arg(4):X},0x{c.Arg(5):X},0x{c.Arg(6):X}] " +
                $"-> stamp={unchecked(previous.Stamp + 1)}, {WinlogonStageProbe.Describe(c)}{WinlogonStageProbe.DescribeStateMachine(c)}, " +
                $"caller={c.Process.DescribeAddress(c.ReturnAddress)}{frames}",
                c.Process.Id, c.Thread.Id);
            foreach (var s in store.Subscriptions.Where(s => s.Name == name && s.Scope == scope && !s.Owner.IsTerminating))
            {
                s.Pending = true;
                store.Events.GetValueOrDefault(s.Owner)?.Set();
            }
        }
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtDeleteWnfStateName", ApiCategory.System, "ntdll!ZwDeleteWnfStateName")]
    private static ulong DeleteStateName(ApiCallContext c)
    {
        // NtDeleteWnfStateName(StateName)
        var name = c.Read<ulong>(c.Arg(0));
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            if (!store.Created.Remove(name)) return NtStatus.ObjectNameNotFound;
            foreach (var key in store.Values.Keys.Where(k => k.Name == name).ToArray()) store.Values.Remove(key);
            foreach (var s in store.Subscriptions.Where(s => s.Name == name).ToArray()) store.Subscriptions.Remove(s);
        }
        c.Runtime.Trace.Info($"NtDeleteWnfStateName: name=0x{name:X16} -> STATUS_SUCCESS", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtDeleteWnfStateData", ApiCategory.System, "ntdll!ZwDeleteWnfStateData")]
    private static ulong Delete(ApiCallContext c)
    {
        var status = Resolve(c, c.Arg(1), 0, out var name, out var scope);
        if (status != NtStatus.Success) return status;
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            if (!store.Values.Remove((name, scope))) return NtStatus.Success;
            foreach (var s in store.Subscriptions.Where(s => s.Name == name && s.Scope == scope && !s.Owner.IsTerminating))
            {
                s.Pending = true;
                store.Events.GetValueOrDefault(s.Owner)?.Set();
            }
        }
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtSetWnfProcessNotificationEvent", ApiCategory.System, "ntdll!ZwSetWnfProcessNotificationEvent")]
    private static ulong SetNotificationEvent(ApiCallContext c)
    {
        EventObject? ev = null;
        if (c.Arg(0) != 0)
        {
            var status = c.Handles.TryGet(c.Arg(0), 2, out var obj);
            if (status != NtStatus.Success) return status;
            if (obj is not EventObject e) return NtStatus.ObjectTypeMismatch;
            ev = e;
        }
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            if (c.Process.IsTerminating) return NtStatus.ProcessIsTerminating;
            if (!store.Events.ContainsKey(c.Process))
                c.Process.Disposing += () =>
                {
                    lock (store)
                    {
                        store.Subscriptions.RemoveAll(s => s.Owner == c.Process);
                        if (store.Events.Remove(c.Process, out var previous)) previous?.Release();
                    }
                };
            ev?.AddRef();
            store.Events.GetValueOrDefault(c.Process)?.Release();
            store.Events[c.Process] = ev;
            if (store.Subscriptions.Any(s => s.Owner == c.Process && s.Pending)) ev?.Set();
            c.Runtime.Trace.Info($"NtSetWnfProcessNotificationEvent: handle=0x{c.Arg(0):X}, " +
                $"event={(ev is null ? "none" : "set")}, subscriptions={store.Subscriptions.Count(s => s.Owner == c.Process)}, " +
                $"pending={store.Subscriptions.Count(s => s.Owner == c.Process && s.Pending)}",
                c.Process.Id, c.Thread.Id);
        }
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtSubscribeWnfStateChange", ApiCategory.System, "ntdll!ZwSubscribeWnfStateChange")]
    private static ulong Subscribe(ApiCallContext c)
    {
        var mask = c.Arg32(2);
        if ((mask & ~0x11u) != 0)
        {
            c.Runtime.Trace.Warn($"WNF subscription mask is unsupported: mask=0x{mask:X}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotSupported;
        }
        // A zero mask is accepted by the kernel as the default "all state changes" subscription;
        // LogonUI uses it while setting up its logon notification listener.
        if (mask == 0) mask = 1;
        if (c.Arg(3) != 0 && !c.Memory.IsWritable(c.Arg(3), 8)) return NtStatus.AccessViolation;
        var status = Resolve(c, 0, 1, out var name, out var scope);
        if (status != NtStatus.Success) return status;
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            // RtlSubscribeWnfStateChangeNotification installs its own notification event, but the
            // order of NtSubscribeWnfStateChange / NtSetWnfProcessNotificationEvent is not
            // guaranteed; create a manual-reset event lazily so the subscription can be signalled.
            if (!store.Events.ContainsKey(c.Process))
            {
                c.Process.Disposing += () =>
                {
                    lock (store)
                    {
                        store.Subscriptions.RemoveAll(s => s.Owner == c.Process);
                        if (store.Events.Remove(c.Process, out var previous)) previous?.Release();
                    }
                };
                store.Events[c.Process] = new EventObject(manualReset: true, initialState: false);
            }
            var s = store.Subscriptions.Find(s => s.Owner == c.Process && s.Name == name);
            if (s is null)
            {
                s = new(c.Process, name, scope, ++store.NextId);
                store.Subscriptions.Add(s);
            }
            s.Pending |= store.Values.GetValueOrDefault((name, scope)).Stamp != c.Arg32(1);
            if (s.Pending) store.Events.GetValueOrDefault(c.Process)?.Set();
            if (c.Arg(3) != 0) c.Write(c.Arg(3), s.Id);
            c.Runtime.Trace.Info($"NtSubscribeWnfStateChange: name=0x{name:X16}, scope='{scope}', mask=0x{mask:X}, " +
                $"stamp={c.Arg32(1)}, id={s.Id}, pending={s.Pending} -> STATUS_SUCCESS", c.Process.Id, c.Thread.Id);
        }
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtUnsubscribeWnfStateChange", ApiCategory.System, "ntdll!ZwUnsubscribeWnfStateChange")]
    private static ulong Unsubscribe(ApiCallContext c)
    {
        var name = c.Read<ulong>(c.Arg(0));
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            if (store.Subscriptions.RemoveAll(s => s.Owner == c.Process && s.Name == name) == 0) return NtStatus.ObjectNameNotFound;
            if (!store.Subscriptions.Any(s => s.Owner == c.Process && s.Pending)) store.Events.GetValueOrDefault(c.Process)?.Reset();
        }
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtGetCompleteWnfStateSubscription", ApiCategory.System, "ntdll!ZwGetCompleteWnfStateSubscription")]
    private static ulong CompleteSubscription(ApiCallContext c)
    {
        if (c.Arg32(5) != 0 && (c.Arg32(5) < 0x1030 || (c.Arg(4) & 7) != 0)) return NtStatus.InvalidParameter;
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            if (c.Arg(0) != 0 && c.Arg(1) != 0 && c.Arg32(2) != 0)
            {
                var name = c.Read<ulong>(c.Arg(0));
                var id = c.Read<ulong>(c.Arg(1));
                var old = store.Subscriptions.Find(s => s.Owner == c.Process && s.Name == name && s.Id == id);
                if (old is not null)
                {
                    if (c.Arg32(3) is not (0 or 0xC000022D)) return NtStatus.InvalidParameter;
                    old.InFlight = false;
                    if (c.Arg32(3) != 0) old.Pending = true;
                    if (old.Pending) store.Events.GetValueOrDefault(c.Process)?.Set();
                }
            }
            if (c.Arg32(5) == 0) return NtStatus.Success;
            var next = store.Subscriptions.Find(s => s.Owner == c.Process && s.Pending && !s.InFlight);
            if (next is null)
            {
                store.Events.GetValueOrDefault(c.Process)?.Reset();
                return 0x8000001A;
            }
            var value = store.Values.GetValueOrDefault((next.Name, next.Scope), (Stamp: 0u, Data: Array.Empty<byte>()));
            if (!c.Memory.IsWritable(c.Arg(4), (ulong)(48 + value.Data.Length))) return NtStatus.AccessViolation;
            c.WriteBytes(c.Arg(4), new byte[48]);
            c.Write(c.Arg(4), next.Id);
            c.Write(c.Arg(4) + 8, next.Name);
            c.Write(c.Arg(4) + 16, value.Stamp);
            c.Write(c.Arg(4) + 20, (uint)value.Data.Length);
            c.Write(c.Arg(4) + 24, 1u);
            c.Write(c.Arg(4) + 44, 48u);
            c.WriteBytes(c.Arg(4) + 48, value.Data);
            next.Pending = false;
            next.InFlight = true;
            c.Runtime.Trace.Info($"NtGetCompleteWnfStateSubscription: delivered name=0x{next.Name:X16}, " +
                $"id={next.Id}, stamp={value.Stamp}, data={Convert.ToHexString(value.Data)}", c.Process.Id, c.Thread.Id);
            return NtStatus.Success;
        }
    }
}
