using System.Collections.Concurrent;
using System.Text;
using ImaginedNT.AppShared.Terminal;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.FullTrustApp.MockWindows;

/// <summary>
/// An interactive console with its own input stream and screen buffers.
/// </summary>
internal sealed class VirtualConsole
{
    private readonly TerminalInput _input = new();
    private readonly TerminalOutput _output = new();
    private readonly ConcurrentQueue<KeyEvent> _keys = new();
    private Stream? _inputSource;
    private int _maskInput;
    private int _attached = 1;

    /// <summary>An INPUT_RECORD-shaped key event queued by the app rather than typed byte by byte.</summary>
    internal readonly record struct KeyEvent(ushort VirtualKey, ushort ScanCode, char Character, uint ControlState, bool Down);

    /// <summary>Text-mode screen buffer the console logon UI draws into (80x25 when queried).</summary>
    public const int ScreenWidth = 80;
    public const int ScreenHeight = 25;

    /// <summary>
    /// Console screen buffers are real surfaces: the text-mode logon UI draws a view into its own
    /// buffer and then calls <c>SetConsoleActiveScreenBuffer</c>, and it measures text by writing it
    /// to a scratch buffer and reading it back.  A single shared surface loses both (the first
    /// activation wipes what was just drawn), so every created buffer keeps its own 80x25 cells and
    /// activation simply makes that grid visible.
    /// </summary>
    private readonly object _gate = new();
    private readonly List<char[]> _buffers = [];
    private char[] _cells;
    private int _activeBuffer;
    private long _version;
    private int _cursorX;
    private int _cursorY;

    public VirtualConsole(bool forLogonUi = false)
    {
        ForLogonUi = forLogonUi;
        _cells = CreateCells();
        _buffers.Add(_cells);
    }

    public bool ForLogonUi { get; }

    /// <summary>Allocates a new blank screen buffer and returns its stable index.</summary>
    public int CreateScreenBuffer()
    {
        var cells = CreateCells();
        lock (_gate) _buffers.Add(cells);
        return _buffers.Count - 1;
    }

    /// <summary>Makes <paramref name="index"/> the visible surface (content preserved).</summary>
    public bool ActivateBuffer(int index)
    {
        lock (_gate)
        {
            if (index < 0 || index >= _buffers.Count) return false;
            _activeBuffer = index;
            _cells = _buffers[index];
        }
        Touch();
        return true;
    }

    public int ActiveBuffer
    {
        get { lock (_gate) return _activeBuffer; }
    }

    private char[]? GridOf(int index)
    {
        if (index < 0) return _cells;
        return index < _buffers.Count ? _buffers[index] : null;
    }

    /// <summary>Writes one run of characters into the screen buffer <paramref name="index"/> (active when negative).</summary>
    public void WriteTextTo(int index, int x, int y, ReadOnlySpan<char> text)
    {
        if (y < 0 || y >= ScreenHeight) return;
        char[]? grid;
        lock (_gate)
        {
            grid = GridOf(index);
            if (grid is null) return;
            for (var i = 0; i < text.Length; i++)
            {
                var column = x + i;
                if (column < 0) continue;
                if (column >= ScreenWidth) break;
                grid[y * ScreenWidth + column] = text[i];
            }
            if (!ReferenceEquals(grid, _cells)) return;
        }
        Touch();
    }

    /// <summary>Fills cells in screen buffer <paramref name="index"/> (active when negative).</summary>
    public void FillCellsTo(int index, int x, int y, char value, int count)
    {
        if (y < 0 || y >= ScreenHeight || count <= 0) return;
        char[]? grid;
        lock (_gate)
        {
            grid = GridOf(index);
            if (grid is null) return;
            for (var i = 0; i < count; i++)
            {
                var column = x + i;
                if (column < 0) continue;
                if (column >= ScreenWidth) break;
                grid[y * ScreenWidth + column] = value;
            }
            if (!ReferenceEquals(grid, _cells)) return;
        }
        Touch();
    }

    /// <summary>Copies a rectangle out of screen buffer <paramref name="index"/> (active when negative).</summary>
    public char[] ReadCells(int index, int x, int y, int columns, int rows)
    {
        var result = new char[Math.Max(0, columns * rows)];
        Array.Fill(result, ' ');
        if (columns <= 0 || rows <= 0) return result;
        lock (_gate)
        {
            var grid = GridOf(index);
            if (grid is null) return result;
            for (var row = 0; row < rows; row++)
            {
                var sourceRow = y + row;
                if (sourceRow < 0 || sourceRow >= ScreenHeight) continue;
                for (var column = 0; column < columns; column++)
                {
                    var sourceColumn = x + column;
                    if (sourceColumn < 0 || sourceColumn >= ScreenWidth) continue;
                    result[row * columns + column] = grid[sourceRow * ScreenWidth + sourceColumn];
                }
            }
        }
        return result;
    }

    /// <summary>Writes a rectangle of CHAR_INFO characters into screen buffer <paramref name="index"/>.</summary>
    public void WriteCells(int index, int x, int y, int columns, int rows, ReadOnlySpan<char> cells)
    {
        if (columns <= 0 || rows <= 0 || cells.Length < columns * rows) return;
        char[]? grid;
        lock (_gate)
        {
            grid = GridOf(index);
            if (grid is null) return;
            for (var row = 0; row < rows; row++)
            {
                var targetRow = y + row;
                if (targetRow < 0 || targetRow >= ScreenHeight) continue;
                for (var column = 0; column < columns; column++)
                {
                    var targetColumn = x + column;
                    if (targetColumn < 0 || targetColumn >= ScreenWidth) continue;
                    grid[targetRow * ScreenWidth + targetColumn] = cells[row * columns + column];
                }
            }
            if (!ReferenceEquals(grid, _cells)) return;
        }
        Touch();
    }

    private static char[] CreateCells()
    {
        var cells = new char[ScreenWidth * ScreenHeight];
        Array.Fill(cells, ' ');
        return cells;
    }

    public Stream InputStream => _input;
    public Stream OutputStream => _output;

    /// <summary>
    /// The input stream handed to the guest as <c>STD_INPUT_HANDLE</c>.  It reports availability from
    /// <see cref="HasPendingInput"/>, so a wait on the console input handle returns for synthetic key
    /// events too (Ctrl+Alt+Del never travels through the byte stream).
    /// </summary>
    public Stream InputSource => _inputSource ??= new KeyAwareInput(this, _input);

    public bool IsAttached => Volatile.Read(ref _attached) != 0;
    public nint WindowHandle => IsAttached ? new nint(1) : 0;

    /// <summary>True when typed input is queued and not yet consumed by a guest read.</summary>
    public bool HasPendingInput => _input.InputAvailable || !_keys.IsEmpty;

    /// <summary>Synthetic key records queued and not yet consumed by a guest read.</summary>
    public int PendingKeyCount => _keys.Count;

    /// <summary>Queues one synthetic key event for the guest's console input buffer.</summary>
    public void SendKey(ushort virtualKey, ushort scanCode, char character, uint controlState, bool down = true) =>
        _keys.Enqueue(new KeyEvent(virtualKey, scanCode, character, controlState, down));

    /// <summary>
    /// Queues the Ctrl+Alt+Del secure attention sequence.  The logon UI takes SAS from the console
    /// input buffer (there is no <c>SendSAS</c> path in a virtual session), so two KEY_EVENT records
    /// with the real control-key state are what unblocks the locked view.
    /// </summary>
    public void SendCtrlAltDelete()
    {
        const ushort virtualKeyDelete = 0x2E; // VK_DELETE
        const ushort scanDelete = 0x53;       // extended Delete
        const uint rightAlt = 0x0002, leftCtrl = 0x0008, enhanced = 0x0100;
        SendKey(virtualKeyDelete, scanDelete, '\0', rightAlt | leftCtrl | enhanced, down: true);
        SendKey(virtualKeyDelete, scanDelete, '\0', rightAlt | leftCtrl | enhanced, down: false);
    }

    public bool TryDequeueKey(out KeyEvent key) => _keys.TryDequeue(out key);
    public bool TryPeekKey(out KeyEvent key) => _keys.TryPeek(out key);
    public void ClearKeys() => _keys.Clear();

    /// <summary>When set, the console surface masks the locally echoed input (password prompt).</summary>
    public bool MaskInput
    {
        get => Volatile.Read(ref _maskInput) != 0;
        set => Volatile.Write(ref _maskInput, value ? 1 : 0);
    }

    public void Write(string text)
    {
        if (text.Length == 0) return;
        _output.Write(Encoding.UTF8.GetBytes(text));
    }

    public void Write(ReadOnlySpan<byte> bytes) => _output.Write(bytes);

    public void WriteLine(string text) => Write(text + "\r\n");

    public string DrainOutput() => _output.Drain();
    public void Detach() => Volatile.Write(ref _attached, 0);

    /// <summary>
    /// Drains queued typed text without blocking.  The console API layer must never use the
    /// blocking stream read from a peek/input-queue path: with only synthetic key events queued the
    /// stream has no bytes and the guest's UI thread would wait forever.
    /// </summary>
    public bool TryReadTextInput(Span<byte> buffer, out int count) => _input.TryRead(buffer, out count);

    /// <summary>Queue one line of keyboard input.  The trailing CRLF is what cmd.exe expects.</summary>
    public void SendLine(string line) => _input.Send(line);

    /// <summary>Read one CRLF/LF terminated UTF-8 line from the console input, or null on EOF.</summary>
    public async Task<string?> ReadLineAsync(CancellationToken token)
    {
        var bytes = new List<byte>(128);
        var buffer = new byte[256];
        var skipLineFeed = false;
        while (true)
        {
            int count;
            try { count = await _input.ReadAsync(buffer, token).ConfigureAwait(false); }
            catch (OperationCanceledException) { return null; }
            if (count == 0) return null;
            for (var i = 0; i < count; i++)
            {
                var value = buffer[i];
                if (skipLineFeed)
                {
                    skipLineFeed = false;
                    if (value == (byte)'\n') continue;
                }
                if (value == (byte)'\r')
                {
                    skipLineFeed = true;
                    return Encoding.UTF8.GetString(bytes.ToArray());
                }
                if (value == (byte)'\n') return Encoding.UTF8.GetString(bytes.ToArray());
                bytes.Add(value);
            }
        }
    }

    public void Complete() => _input.Complete();

    // ---- text-mode screen buffer ------------------------------------------------------------
    // The console logon UI never calls WriteConsoleW; it creates a screen buffer and draws with
    // WriteConsoleOutputCharacterW / FillConsoleOutputCharacterW at explicit coordinates.  Keeping
    // the cells here lets the App render the whole screen into the hosted console window whenever
    // it changes.

    /// <summary>Incremented on every cell/cursor change; the view re-renders when it differs.</summary>
    public long ScreenVersion => Volatile.Read(ref _version);

    public (int X, int Y) Cursor => (Volatile.Read(ref _cursorX), Volatile.Read(ref _cursorY));

    public void ClearScreen()
    {
        Array.Fill(_cells, ' ');
        Touch();
    }

    public void SetCursor(int x, int y)
    {
        Volatile.Write(ref _cursorX, Math.Clamp(x, 0, ScreenWidth - 1));
        Volatile.Write(ref _cursorY, Math.Clamp(y, 0, ScreenHeight - 1));
        Touch();
    }

    /// <summary>Writes one run of characters at <paramref name="x"/>,<paramref name="y"/> (no wrap).</summary>
    public void WriteText(int x, int y, ReadOnlySpan<char> text)
    {
        if (y < 0 || y >= ScreenHeight) return;
        lock (_gate)
        {
            for (var i = 0; i < text.Length; i++)
            {
                var column = x + i;
                if (column < 0) continue;
                if (column >= ScreenWidth) break;
                _cells[y * ScreenWidth + column] = text[i];
            }
        }
        Touch();
    }

    public void FillCells(int x, int y, char value, int count)
    {
        if (y < 0 || y >= ScreenHeight || count <= 0) return;
        lock (_gate)
        {
            for (var i = 0; i < count; i++)
            {
                var column = x + i;
                if (column < 0) continue;
                if (column >= ScreenWidth) break;
                _cells[y * ScreenWidth + column] = value;
            }
        }
        Touch();
    }

    /// <summary>The whole screen as text, trailing blanks trimmed per line and blank tail rows dropped.</summary>
    public string ScreenText()
    {
        lock (_gate)
        {
            var last = ScreenHeight - 1;
            while (last > 0 && IsBlankRow(last)) last--;
            var builder = new StringBuilder(ScreenWidth * (last + 1) + last);
            for (var row = 0; row <= last; row++)
            {
                var length = ScreenWidth;
                while (length > 0 && _cells[row * ScreenWidth + length - 1] == ' ') length--;
                builder.Append(_cells, row * ScreenWidth, length);
                if (row != last) builder.Append("\r\n");
            }
            return builder.ToString();
        }
    }

    private bool IsBlankRow(int row)
    {
        for (var column = 0; column < ScreenWidth; column++)
            if (_cells[row * ScreenWidth + column] != ' ') return false;
        return true;
    }

    private void Touch() => Interlocked.Increment(ref _version);

    /// <summary>
    /// Read-only passthrough over the terminal input that also answers
    /// <see cref="IInputAvailability.InputAvailable"/> when only synthetic key events are queued.
    /// </summary>
    private sealed class KeyAwareInput(VirtualConsole owner, Stream inner) : Stream, IInputAvailability
    {
        public bool InputAvailable => owner.HasPendingInput;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);
        public override int Read(Span<byte> buffer) => inner.Read(buffer);
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            inner.ReadAsync(buffer, offset, count, cancellationToken);
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);
    }
}

