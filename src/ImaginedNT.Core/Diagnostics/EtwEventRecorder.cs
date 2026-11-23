namespace ImaginedNT.Core.Diagnostics;

public sealed record EtwEventRecord(
    DateTimeOffset Timestamp,
    Guid ProviderId,
    int ProcessId,
    int ThreadId,
    Guid ActivityId,
    Guid RelatedActivityId,
    ushort EventId,
    byte Version,
    byte Level,
    byte Opcode,
    ushort Task,
    ulong Keyword,
    byte[] Payload)
{
    public byte Channel { get; init; }
    public ushort EventProperty { get; init; }
    public ushort HeaderFlags { get; init; } = 0x40;
    public byte[] EventMetadata { get; init; } = [];
    public byte[] ProviderTraits { get; init; } = [];
}

public sealed record EtwSessionInfo(Guid Id, ulong Handle, string Name, bool IsActive, long EventsWritten);

public sealed class EtwEventRecorder
{
    private sealed class Session(string name, bool enableAllProviders)
    {
        public Guid Id { get; } = Guid.NewGuid();
        public ulong Handle { get; set; }
        public string Name { get; } = name;
        public bool EnableAllProviders { get; } = enableAllProviders;
        public bool IsActive { get; set; } = true;
        public long EventsWritten { get; set; }
        public Dictionary<Guid, (byte Level, ulong AnyKeyword, ulong AllKeyword)> EnabledProviders { get; } = new();
        public HashSet<Guid> DisabledProviders { get; } = new();
    }

    private sealed record Provider(Guid Id, int ProcessId, byte[] Traits)
    {
        public bool UseDescriptorType { get; init; }
    }

    private readonly object _gate = new();
    private readonly Dictionary<Guid, Session> _sessions = new();
    private readonly Dictionary<ulong, Provider> _providers = new();
    private readonly Dictionary<Guid, byte[]> _providerTraits = new();
    private readonly List<EtwEventRecord> _events = new();
    private readonly bool _verboseMode;
    private ulong _nextHandle = 0x10000;

    public EtwEventRecorder() : this(true) { }

    internal EtwEventRecorder(bool verboseMode)
    {
        _verboseMode = verboseMode;
        StartSession("ImaginedNT Event Recorder", true);
    }

    public bool ShouldCollect(ulong handle, int processId, byte level, ulong keyword)
    {
        if (_verboseMode || level <= 3) return true;
        lock (_gate)
        {
            if (!_providers.TryGetValue(handle, out var provider) || provider.ProcessId != processId) return false;
            foreach (var session in _sessions.Values)
                if (CanCollect(session, provider.Id, level, keyword)) return true;
            return false;
        }
    }

    public ulong RegisterProvider(Guid id, int processId)
    {
        lock (_gate)
        {
            var handle = ++_nextHandle;
            var traits = _providerTraits.GetValueOrDefault(id) ?? [];
            _providers.Add(handle, new(id, processId, traits) { UseDescriptorType = traits.Length != 0 });
            return handle;
        }
    }

    public bool UnregisterProvider(ulong handle, int processId)
    {
        lock (_gate)
            return _providers.TryGetValue(handle, out var provider) && provider.ProcessId == processId && _providers.Remove(handle);
    }

    public bool IsProviderRegistered(ulong handle, int processId)
    {
        lock (_gate) return _providers.TryGetValue(handle, out var provider) && provider.ProcessId == processId;
    }

    public bool IsProviderEnabled(ulong handle, int processId, byte level, ulong keyword)
    {
        lock (_gate)
        {
            if (!_providers.TryGetValue(handle, out var provider) || provider.ProcessId != processId) return false;
            return _sessions.Values.Any(s => s.IsActive && IsEnabled(s, provider.Id, level, keyword));
        }
    }

    public bool SetProviderTraits(ulong handle, int processId, byte[] traits)
    {
        lock (_gate)
        {
            if (!_providers.TryGetValue(handle, out var provider) || provider.ProcessId != processId) return false;
            _providers[handle] = provider with { Traits = traits, UseDescriptorType = true };
            return true;
        }
    }

    public void SetProviderTraits(Guid id, byte[] traits)
    {
        lock (_gate)
        {
            _providerTraits[id] = traits;
            foreach (var (handle, provider) in _providers.Where(p => p.Value.Id == id).ToArray())
                _providers[handle] = provider with { Traits = traits, UseDescriptorType = true };
        }
    }

    public bool SetUseDescriptorType(ulong handle, int processId, bool enabled)
    {
        lock (_gate)
        {
            if (!_providers.TryGetValue(handle, out var provider) || provider.ProcessId != processId) return false;
            _providers[handle] = provider with { UseDescriptorType = enabled };
            return true;
        }
    }

    public bool UsesDescriptorType(ulong handle, int processId)
    {
        lock (_gate) return _providers.TryGetValue(handle, out var provider) &&
            provider.ProcessId == processId && provider.UseDescriptorType;
    }

    public bool Write(ulong handle, int processId, int threadId, Guid activityId, Guid relatedActivityId,
        ushort eventId, byte version, byte level, byte opcode, ushort task, ulong keyword, byte[] payload,
        byte channel = 0, byte[]? eventMetadata = null, byte[]? providerTraits = null, ushort headerFlags = 0x40, ushort eventProperty = 0)
    {
        lock (_gate)
        {
            if (!_providers.TryGetValue(handle, out var provider) || provider.ProcessId != processId) return false;
            var sessions = _sessions.Values.Where(s => CanCollect(s, provider.Id, level, keyword)).ToArray();
            if (sessions.Length == 0) return false;
            _events.Add(new(DateTimeOffset.Now, provider.Id, processId, threadId, activityId, relatedActivityId,
                eventId, version, level, opcode, task, keyword, payload)
            {
                Channel = channel, HeaderFlags = headerFlags, EventProperty = eventProperty,
                EventMetadata = eventMetadata ?? [],
                ProviderTraits = provider.Traits.Length != 0 ? provider.Traits : providerTraits ?? []
            });
            foreach (var session in sessions) session.EventsWritten++;
            if (_events.Count > 10000) _events.RemoveRange(0, _events.Count - 10000);
            return true;
        }
    }

    public ulong StartSession(string name)
        => StartSession(name, false);

    public bool HasActiveSession(string name)
    {
        lock (_gate) return _sessions.Values.Any(s => s.IsActive && string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase));
    }

    private ulong StartSession(string name, bool enableAllProviders)
    {
        lock (_gate)
        {
            var session = new Session(string.IsNullOrWhiteSpace(name) ? "ImaginedNT Event Recorder" : name, enableAllProviders);
            session.Handle = ++_nextHandle;
            _sessions.Add(session.Id, session);
            return session.Handle;
        }
    }

    public bool StopSession(ulong handle)
    {
        lock (_gate)
        {
            var session = _sessions.Values.FirstOrDefault(s => s.Handle == handle);
            if (session is null) return false;
            session.IsActive = false;
            return true;
        }
    }

    public EtwSessionInfo? FindSession(ulong handle)
    {
        lock (_gate)
            return _sessions.Values.FirstOrDefault(s => s.Handle == handle) is { } session
                ? new(session.Id, session.Handle, session.Name, session.IsActive, session.EventsWritten)
                : null;
    }

    public bool EnableProvider(ulong sessionHandle, Guid providerId, byte level, ulong anyKeyword, ulong allKeyword, bool enabled)
    {
        lock (_gate)
        {
            var session = _sessions.Values.FirstOrDefault(s => s.Handle == sessionHandle && s.IsActive);
            if (session is null) return false;
            if (enabled)
            {
                session.EnabledProviders[providerId] = (level, anyKeyword, allKeyword);
                session.DisabledProviders.Remove(providerId);
            }
            else
            {
                session.EnabledProviders.Remove(providerId);
                session.DisabledProviders.Add(providerId);
            }
            return true;
        }
    }

    public IReadOnlyList<EtwSessionInfo> SnapshotSessions()
    {
        lock (_gate) return _sessions.Values.Select(s => new EtwSessionInfo(s.Id, s.Handle, s.Name, s.IsActive, s.EventsWritten)).ToArray();
    }

    public IReadOnlyList<Guid> SnapshotProviders()
    {
        lock (_gate) return _providers.Values.Select(p => p.Id).Distinct().ToArray();
    }

    public IReadOnlyList<EtwEventRecord> SnapshotEvents()
    {
        lock (_gate) return _events.ToArray();
    }

    private bool CanCollect(Session session, Guid providerId, byte level, ulong keyword) =>
        session.IsActive && (_verboseMode || level <= 3 || !session.EnableAllProviders) &&
        IsEnabled(session, providerId, level, keyword);

    private static bool IsEnabled(Session session, Guid providerId, byte level, ulong keyword)
    {
        if (session.EnabledProviders.TryGetValue(providerId, out var filter))
            return (filter.Level == 0 || level <= filter.Level) &&
                (keyword == 0 || filter.AnyKeyword == 0 || (keyword & filter.AnyKeyword) != 0) &&
                (filter.AllKeyword == 0 || (keyword & filter.AllKeyword) == filter.AllKeyword);
        if (session.DisabledProviders.Contains(providerId)) return false;
        return session.EnableAllProviders;
    }
}
