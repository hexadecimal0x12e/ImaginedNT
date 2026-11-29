using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace ImaginedNT.Core.Diagnostics;

public enum TraceKind
{
    Info,
    Warning,
    Error,
    Image,
    Import,
    Api,
    Syscall,
    Memory,
    Object,
    File,
    Thread,
    Process,
    Wait,
    Security
}

public readonly record struct TraceEvent(
    DateTimeOffset Timestamp,
    TraceKind Kind,
    int ProcessId,
    int ThreadId,
    string Message);

/// <summary>
/// A thread-safe, in-memory and optionally on-disk trace of everything the NT layer observed.
/// The host turns this into a human-readable log; tests assert against <see cref="Snapshot"/>.
/// </summary>
[DebuggerNonUserCode]
public sealed class TraceLog : IDisposable
{
    private readonly object _gate = new();
    private const int EventCapacity = 16_384;
    private const long FileCapacity = 32 * 1024 * 1024;
    private readonly Queue<TraceEvent> _events = new();
    private TraceEvent _latest;
    private readonly TextWriter? _console;
    private StreamWriter? _file;
    private bool _disposed;
    private long _sequence;
    public string? FilePath { get; }
    public event Action<TraceEvent>? EventWritten;

    public bool VerboseMode { get; }

    public TraceLog(TextWriter? console = null, string? filePath = null) : this(console, filePath, true) { }

    public TraceLog(TextWriter? console, string? filePath, bool verboseMode)
    {
        VerboseMode = verboseMode;
        _console = console;
        if (!string.IsNullOrWhiteSpace(filePath))
        {
            var full = Path.GetFullPath(filePath);
            FilePath = full;
            var dir = Path.GetDirectoryName(full);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            if (File.Exists(full)) File.Move(full, full + ".previous", overwrite: true);
            _file = new StreamWriter(new FileStream(full, FileMode.Create, System.IO.FileAccess.Write, FileShare.Read))
            {
                AutoFlush = true
            };
        }
    }

    public int Count
    {
        get { lock (_gate) return _events.Count; }
    }

    public bool TryGetLatest(out TraceEvent latest)
    {
        lock (_gate)
        {
            if (_events.Count == 0)
            {
                latest = default;
                return false;
            }

            latest = _latest;
            return true;
        }
    }

    private bool IsEnabled(TraceKind kind) => VerboseMode ||
        kind is TraceKind.Warning or TraceKind.Error or TraceKind.Process or TraceKind.Security;

    public void Emit(TraceKind kind, [InterpolatedStringHandlerArgument("", nameof(kind))] ref MessageHandler message,
        int processId = 0, int threadId = 0)
    {
        if (IsEnabled(kind)) Emit(kind, message.GetMessage(), processId, threadId);
    }

    public void Emit(TraceKind kind, string message, int processId = 0, int threadId = 0)
    {
        if (!IsEnabled(kind)) return;
        var ev = new TraceEvent(DateTimeOffset.Now, kind, processId, threadId, message);
        lock (_gate)
        {
            if (_disposed) return;
            var sequence = ++_sequence;
            if (_events.Count == EventCapacity) _events.Dequeue();
            _events.Enqueue(ev);
            _latest = ev;
            _console?.WriteLine($"{ev.Timestamp:HH:mm:ss.fff} [p{ev.ProcessId}:t{ev.ThreadId}] {kind,-9} {message}");
            if (_file is not null)
            {
                if (_file.BaseStream.Position >= FileCapacity)
                {
                    _file.Dispose();
                    _file = null;
                    File.Move(FilePath!, FilePath + ".previous", overwrite: true);
                    _file = new StreamWriter(new FileStream(FilePath!, FileMode.Create, System.IO.FileAccess.Write, FileShare.Read))
                    {
                        AutoFlush = true
                    };
                }
                _file.WriteLine($"{{\"ts\":\"{ev.Timestamp:O}\",\"seq\":{sequence},\"hostPid\":{Environment.ProcessId},\"managedTid\":{Environment.CurrentManagedThreadId},\"pid\":{ev.ProcessId},\"tid\":{ev.ThreadId},\"kind\":\"{kind}\",\"msg\":{JsonEscape(message)}}}");
            }
            if (Debugger.IsAttached)
            {
                Debug.WriteLine($"[p{ev.ProcessId}:t{ev.ThreadId}] {kind,-9} {message}");
            }
        }

        EventWritten?.Invoke(ev);
    }

    public void Info([InterpolatedStringHandlerArgument("")] ref MessageHandler message, int pid = 0, int tid = 0)
        => Emit(TraceKind.Info, ref message, pid, tid);

    [InterpolatedStringHandler]
    public ref struct MessageHandler
    {
        private DefaultInterpolatedStringHandler _message;

        public MessageHandler(int literalLength, int formattedCount, TraceLog log, out bool enabled)
            : this(literalLength, formattedCount, log, TraceKind.Info, out enabled) { }

        public MessageHandler(int literalLength, int formattedCount, TraceLog log, TraceKind kind, out bool enabled)
        {
            enabled = log.IsEnabled(kind);
            _message = enabled ? new(literalLength, formattedCount) : default;
        }

        public void AppendLiteral(string value) => _message.AppendLiteral(value);
        public void AppendFormatted<T>(T value, int alignment = 0, string? format = null)
            => _message.AppendFormatted(value, alignment, format);
        public void AppendFormatted(ReadOnlySpan<char> value, int alignment = 0, string? format = null)
            => _message.AppendFormatted(value, alignment, format);

        internal string GetMessage() => _message.ToStringAndClear();
    }

    public void Info(string message, int pid = 0, int tid = 0) => Emit(TraceKind.Info, message, pid, tid);
    public void Warn(string message, int pid = 0, int tid = 0) => Emit(TraceKind.Warning, message, pid, tid);
    public void Error(string message, int pid = 0, int tid = 0) => Emit(TraceKind.Error, message, pid, tid);

    public IReadOnlyList<TraceEvent> Snapshot()
    {
        lock (_gate) return _events.ToArray();
    }

    public bool Contains(string substring, TraceKind? kind = null)
    {
        lock (_gate)
        {
            foreach (var e in _events)
            {
                if (kind is not null && e.Kind != kind) continue;
                if (e.Message.Contains(substring, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
    }

    public void Flush()
    {
        lock (_gate)
        {
            _console?.Flush();
            _file?.Flush();
        }
    }

    /// <summary>Release the log file while allowing late events to remain available in memory.</summary>
    public void CloseFile()
    {
        lock (_gate)
        {
            try { _file?.Dispose(); }
            finally { _file = null; }
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            CloseFile();
        }
    }

    private static string JsonEscape(string value)
    {
        var sb = new System.Text.StringBuilder(value.Length + 2);
        sb.Append('"');
        foreach (var c in value)
        {
            switch (c)
            {
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (c < 0x20) sb.Append($"\\u{(int)c:X4}");
                    else sb.Append(c);
                    break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }

    public static string TraceEventToReadable(TraceEvent events)
        => events.ProcessId == 0 
         ? $"{events.Timestamp:HH:mm:ss.fff} [Runtime] {events.Kind,-9} {events.Message}"
         : $"{events.Timestamp:HH:mm:ss.fff} [p{events.ProcessId}:t{events.ThreadId}] {events.Kind,-9} {events.Message}";
}
