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

    private static uint Resolve(ApiCallContext c, ulong explicitScope, uint access, out ulong name, out string scope)
    {
        name = c.Read<ulong>(c.Arg(0));
        scope = "";
        var decoded = name ^ 0x41C64E6DA3BC0074UL;
        var lifetime = (int)((decoded >> 4) & 3);
        var dataScope = (int)((decoded >> 6) & 15);
        if ((decoded & 15) != 1 || dataScope > 4) return NtStatus.InvalidParameter;
        if (explicitScope != 0 || (decoded & 0x400) != 0)
        {
            c.Runtime.Trace.Warn($"WNF scope/persistence is unsupported: name=0x{name:X16}, explicitScope=0x{explicitScope:X}, persistent={(decoded & 0x400) != 0}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotSupported;
        }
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
            c.Runtime.Trace.Warn($"WNF state is not registered: name=0x{name:X16}, lifetime={lifetime}, scope={dataScope}", c.Process.Id, c.Thread.Id);
            return NtStatus.ObjectNameNotFound;
        }
        try
        {
            var sd = new RawSecurityDescriptor(descriptor, 0);
            if (sd.DiscretionaryAcl is { } acl)
            {
                var rules = new List<AccessRule>();
                foreach (GenericAce ace in acl)
                {
                    if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                    if (ace is not CommonAce a || a.IsCallback || a.AceQualifier is not (AceQualifier.AccessAllowed or AceQualifier.AccessDenied))
                        return NtStatus.NotSupported;
                    var mask = unchecked((uint)a.AccessMask);
                    if ((mask & 0x90000000) != 0) mask |= 1;
                    if ((mask & 0x50000000) != 0) mask |= 2;
                    rules.Add(new(a.SecurityIdentifier.Value, mask, a.AceQualifier == AceQualifier.AccessAllowed));
                }
                if (!new ResourceSecurity(rules).Allows(c.Thread.EffectiveToken, access)) return NtStatus.AccessDenied;
            }
        }
        catch (ArgumentException) { return NtStatus.InvalidParameter; }
        scope = dataScope switch
        {
            1 => "session:" + c.Process.SessionId,
            2 => "user:" + c.Thread.EffectiveToken.User.Sid,
            3 => "process:" + c.Process.Id,
            _ => ""
        };
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtQueryWnfStateData", ApiCategory.System, "ntdll!ZwQueryWnfStateData")]
    private static ulong Query(ApiCallContext c)
    {
        if (c.Arg(1) != 0) return NtStatus.NotSupported;
        if (!c.Memory.IsWritable(c.Arg(3), 4) || !c.Memory.IsReadable(c.Arg(5), 4) || !c.Memory.IsWritable(c.Arg(5), 4))
            return NtStatus.AccessViolation;
        var status = Resolve(c, c.Arg(2), 1, out var name, out var scope);
        if (status != NtStatus.Success) return status;
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            // Registered states begin with no payload until a guest publisher updates them.
            var value = store.Values.GetValueOrDefault((name, scope), (Stamp: 0u, Data: Array.Empty<byte>()));
            var capacity = c.Read<uint>(c.Arg(5));
            c.Write(c.Arg(3), value.Stamp);
            c.Write(c.Arg(5), (uint)value.Data.Length);
            if (capacity < value.Data.Length) return NtStatus.BufferTooSmall;
            if (!c.Memory.IsWritable(c.Arg(4), (ulong)value.Data.Length)) return NtStatus.AccessViolation;
            c.WriteBytes(c.Arg(4), value.Data);
            return NtStatus.Success;
        }
    }

    [VirtualApi("ntdll.dll", "NtUpdateWnfStateData", ApiCategory.System, "ntdll!ZwUpdateWnfStateData")]
    private static ulong Update(ApiCallContext c)
    {
        if (c.Arg(3) != 0) return NtStatus.NotSupported;
        if (c.Arg32(2) > 4096) return NtStatus.InvalidParameter;
        var status = Resolve(c, c.Arg(4), 2, out var name, out var scope);
        if (status != NtStatus.Success) return status;
        var data = c.ReadBytes(c.Arg(1), (int)c.Arg32(2));
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            var previous = store.Values.GetValueOrDefault((name, scope));
            if (c.ArgBool(6) && c.Arg32(5) != previous.Stamp) return 0xC0000001;
            store.Values[(name, scope)] = (unchecked(previous.Stamp + 1), data);
            foreach (var s in store.Subscriptions.Where(s => s.Name == name && s.Scope == scope && !s.Owner.IsTerminating))
            {
                s.Pending = true;
                store.Events.GetValueOrDefault(s.Owner)?.Set();
            }
        }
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
        }
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtSubscribeWnfStateChange", ApiCategory.System, "ntdll!ZwSubscribeWnfStateChange")]
    private static ulong Subscribe(ApiCallContext c)
    {
        if ((c.Arg32(2) & ~0x11u) != 0 || (c.Arg32(2) & 1) == 0)
        {
            c.Runtime.Trace.Warn($"WNF subscription mask is unsupported: mask=0x{c.Arg32(2):X}", c.Process.Id, c.Thread.Id);
            return NtStatus.NotSupported;
        }
        if (c.Arg(3) != 0 && !c.Memory.IsWritable(c.Arg(3), 8)) return NtStatus.AccessViolation;
        var status = Resolve(c, 0, 1, out var name, out var scope);
        if (status != NtStatus.Success) return status;
        var store = Stores.GetValue(c.Runtime, _ => new());
        lock (store)
        {
            if (!store.Events.ContainsKey(c.Process)) return NtStatus.InvalidParameter;
            var s = store.Subscriptions.Find(s => s.Owner == c.Process && s.Name == name);
            if (s is null)
            {
                s = new(c.Process, name, scope, ++store.NextId);
                store.Subscriptions.Add(s);
            }
            s.Pending |= store.Values.GetValueOrDefault((name, scope)).Stamp != c.Arg32(1);
            if (s.Pending) store.Events.GetValueOrDefault(c.Process)?.Set();
            if (c.Arg(3) != 0) c.Write(c.Arg(3), s.Id);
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
            return NtStatus.Success;
        }
    }
}
