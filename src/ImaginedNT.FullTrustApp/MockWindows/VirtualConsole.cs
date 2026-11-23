using System.Collections.Concurrent;
using System.Buffers.Binary;
using System.Text;
using ImaginedNT.AppShared.Terminal;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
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
    private int _serverProcessId;
    private readonly object _condrvGate = new();
    private readonly Queue<ConDrvRequest> _condrvQueue = new();
    private readonly Dictionary<ulong, ConDrvRequest> _condrvRequests = new();
    private readonly Dictionary<int, (ulong Process, ulong Input, ulong Output)> _condrvClients = new();
    private ulong _nextConDrvRequest;
    private bool _condrvClosed;
    private volatile Action? _serverInputAvailable;
    private readonly ManualResetEventSlim _serverReady = new();
    private const uint ReadConsoleApi = 0x01000005;
    private const uint WriteConsoleApi = 0x01000006;
    private const uint DisconnectConsole = 2;
    private const int ReadConsoleBodySize = 20;
    private const int WriteConsoleBodySize = 8;

    private sealed class ConDrvRequest(ulong id, ImaginedProcess client, ulong serverProcess, ulong serverObject, uint function,
        byte[] input, (ulong Address, int Length)[] outputs, int outputCapacity)
    {
        public ulong Id { get; } = id;
        public ImaginedProcess Client { get; } = client;
        public ulong ServerProcess { get; } = serverProcess;
        public ulong ServerObject { get; } = serverObject;
        public uint Function { get; } = function;
        public byte[] Input { get; } = input;
        public (ulong Address, int Length)[] Outputs { get; } = outputs;
        public byte[] Output { get; } = new byte[Math.Max(outputs.Sum(x => x.Length), outputCapacity)];
        public int OutputWritten { get; set; }
        public ManualResetEventSlim Completed { get; } = new(false);
        public uint Status { get; set; } = NtStatus.Success;
        public ulong Information { get; set; }
    }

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
    public int FillCellsTo(int index, int x, int y, char value, int count)
    {
        if (x < 0 || x >= ScreenWidth || y < 0 || y >= ScreenHeight || count <= 0) return 0;
        lock (_gate)
        {
            var grid = GridOf(index);
            if (grid is null) return 0;
            var offset = y * ScreenWidth + x;
            count = Math.Min(count, grid.Length - offset);
            grid.AsSpan(offset, count).Fill(value);
            if (ReferenceEquals(grid, _cells)) Touch();
            return count;
        }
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

    internal uint DeviceControl(ApiCallContext c)
    {
        if (c.Arg(0) == unchecked((ulong)(uint)ConDrvFileObject.ServerHandle) &&
            c.Arg32(5) is not (0x0050001F or 0x00500006 or 0x0050000B or 0x0050000F or 0x00500013 or 0x00500016 or 0x0050001B or
                0x00500023 or 0x00500027 or 0x0050002B or 0x0050002F or 0x00500033 or 0x0050003B))
            return NtStatus.InvalidDeviceRequest;
        var code = c.Arg32(5);
        var output = c.Arg(8);
        var length = c.Arg32(9);
        switch (code)
        {
            case 0x0050001F: // IOCTL_CONDRV_SET_SERVER_INFORMATION
                if (c.Arg32(7) < 8) return NtStatus.BufferTooSmall;
                lock (_condrvGate)
                {
                    if (_condrvClosed) return NtStatus.Cancelled;
                    if (_serverProcessId != 0 && _serverProcessId != c.Process.Id) return NtStatus.AccessDenied;
                    var eventHandle = c.Memory.Read<ulong>(c.Arg(6));
                    _serverInputAvailable = c.Handles.TryGet(eventHandle, 0, out var eventObject) == NtStatus.Success &&
                        eventObject is ImaginedNT.Core.Objects.EventObject evt ? () => evt.Set() : null;
                    Volatile.Write(ref _serverProcessId, c.Process.Id);
                    _serverReady.Set();
                }
                return NtStatus.Success;
            case 0x00500023: // IOCTL_CONDRV_GET_SERVER_PID
                if (output == 0 || length < 4) return NtStatus.BufferTooSmall;
                c.Write(output, unchecked((uint)Volatile.Read(ref _serverProcessId)));
                return NtStatus.Success;
            case 0x00500027: // IOCTL_CONDRV_GET_DISPLAY_SIZE
                if (output == 0 || length < 8) return NtStatus.BufferTooSmall;
                c.Write(output, (uint)ScreenWidth);
                c.Write(output + 4, (uint)ScreenHeight);
                return NtStatus.Success;
            case 0x0050002B: // IOCTL_CONDRV_UPDATE_DISPLAY
            case 0x0050002F: // IOCTL_CONDRV_SET_CURSOR
            case 0x00500033: // IOCTL_CONDRV_ALLOW_VIA_UIACCESS
                return NtStatus.Success;
            case 0x0050003B: // IOCTL_CONDRV_GET_FONT_SIZE
                if (output == 0 || length < 8) return NtStatus.BufferTooSmall;
                c.Write(output, 8u);
                c.Write(output + 4, 16u);
                return NtStatus.Success;
            case 0x00500006: // IOCTL_CONDRV_READ_IO
                return ReadConDrvRequest(c);
            case 0x0050000B: // IOCTL_CONDRV_COMPLETE_IO
                return CompleteConDrvRequest(c);
            case 0x0050000F: // IOCTL_CONDRV_READ_INPUT
                return ReadConDrvInput(c);
            case 0x00500013: // IOCTL_CONDRV_WRITE_OUTPUT
                return WriteConDrvOutput(c);
            case 0x00500016: // IOCTL_CONDRV_ISSUE_USER_IO
                return IssueConDrvRequest(c);
            case 0x0050001B: // IOCTL_CONDRV_DISCONNECT_PIPE
                if (c.Process.Id == ServerProcessId) CancelConDrvRequests();
                return NtStatus.Success;
            default:
                c.Runtime.Trace.Warn($"ConDrv IOCTL not implemented: code=0x{code:X8}, in={c.Arg32(7)}, out={length}", c.Process.Id, c.Thread.Id);
                return NtStatus.InvalidDeviceRequest;
        }
    }

    private uint IssueConDrvRequest(ApiCallContext c)
    {
        var source = c.Arg(6);
        var length = (int)c.Arg32(7);
        if (source == 0 || length < 16) return NtStatus.InvalidParameter;
        var request = c.ReadBytes(source, length);
        var inputCount = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(8));
        var outputCount = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(12));
        if (inputCount > 64 || outputCount > 64 || inputCount + outputCount > 64 ||
            length < 16 + (int)(inputCount + outputCount) * 16)
            return NtStatus.InvalidParameter;

        var input = new List<byte>();
        var outputs = new List<(ulong Address, int Length)>();
        long totalInput = 0, totalOutput = 0;
        for (var i = 0; i < inputCount + outputCount; i++)
        {
            var offset = 16 + (int)i * 16;
            var size = BinaryPrimitives.ReadUInt32LittleEndian(request.AsSpan(offset));
            var address = BinaryPrimitives.ReadUInt64LittleEndian(request.AsSpan(offset + 8));
            if (size > int.MaxValue || (size != 0 && !(i < inputCount
                    ? c.Memory.IsReadable(address, size) : c.Memory.IsWritable(address, size)))) return NtStatus.AccessViolation;
            if (i < inputCount)
            {
                totalInput += size;
                if (totalInput > 16 * 1024 * 1024) return NtStatus.InvalidParameter;
                input.AddRange(c.ReadBytes(address, (int)size));
            }
            else
            {
                totalOutput += size;
                if (totalOutput > 16 * 1024 * 1024) return NtStatus.InvalidParameter;
                outputs.Add((address, (int)size));
            }
        }

        ConDrvRequest pending;
        lock (_condrvGate)
        {
            if (_condrvClosed) return NtStatus.Cancelled;
            if (!_condrvClients.TryGetValue(c.Process.Id, out var connection)) return NtStatus.InvalidDeviceRequest;
            if (c.Handles.TryGet(BinaryPrimitives.ReadUInt64LittleEndian(request), 0, out var obj) != NtStatus.Success ||
                obj is not ConDrvFileObject file) return NtStatus.InvalidHandle;
            pending = QueueConDrvRequestLocked(c.Process, connection.Process, file.CanRead ? connection.Input : connection.Output,
                7, input.ToArray(), outputs.ToArray(), 0);
        }
        try
        {
            _serverInputAvailable?.Invoke();
            pending.Completed.Wait();
            lock (_condrvGate) _condrvRequests.Remove(pending.Id);
            if (pending.Status == NtStatus.Success)
            {
                var offset = 0;
                var copied = 0;
                var outputLength = (int)Math.Min(pending.Information, (ulong)pending.OutputWritten);
                foreach (var target in pending.Outputs)
                {
                    var count = Math.Clamp(outputLength - offset, 0, target.Length);
                    if (count > 0) pending.Client.Memory.WriteBytes(target.Address, pending.Output.AsSpan(offset, count));
                    offset += target.Length;
                    copied += count;
                }
                pending.Information = (ulong)copied;
            }
            c.WriteIoStatus(c.Arg(4), pending.Status, pending.Information);
            return pending.Status;
        }
        finally
        {
            lock (_condrvGate) _condrvRequests.Remove(pending.Id);
            pending.Completed.Dispose();
        }
    }

    private uint ReadConDrvRequest(ApiCallContext c)
    {
        if (c.Arg(8) == 0 || c.Arg32(9) < 40) return NtStatus.BufferTooSmall;
        if (c.Arg32(7) != 0)
        {
            var status = CompleteConDrvRequest(c);
            if (status != NtStatus.Success) return status;
        }
        ConDrvRequest? request = null;
        lock (_condrvGate)
        {
            while (true)
            {
                while (!_condrvClosed && _condrvQueue.Count == 0) Monitor.Wait(_condrvGate);
                if (_condrvClosed) return NtStatus.Cancelled;
                while (_condrvQueue.Count > 0)
                {
                    var candidate = _condrvQueue.Dequeue();
                    if (_condrvRequests.ContainsKey(candidate.Id) && !candidate.Completed.IsSet)
                    {
                        request = candidate;
                        break;
                    }
                }
                if (request is not null) break;
            }
        }
        Span<byte> descriptor = stackalloc byte[40];
        descriptor.Clear();
        BinaryPrimitives.WriteUInt64LittleEndian(descriptor, request.Id);
        BinaryPrimitives.WriteUInt64LittleEndian(descriptor[8..], request.ServerProcess);
        BinaryPrimitives.WriteUInt64LittleEndian(descriptor[16..], request.ServerObject);
        BinaryPrimitives.WriteUInt32LittleEndian(descriptor[24..], request.Function);
        BinaryPrimitives.WriteUInt32LittleEndian(descriptor[28..], (uint)request.Input.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(descriptor[32..], (uint)request.Output.Length);
        c.WriteBytes(c.Arg(8), descriptor);
        var written = descriptor.Length;
        // User-defined console APIs start with an inline header and message body.
        if (request.Function == 7)
        {
            var count = (int)Math.Min((uint)request.Input.Length, c.Arg32(9) - (uint)descriptor.Length);
            if (count != 0) c.WriteBytes(c.Arg(8) + (uint)descriptor.Length, request.Input.AsSpan(0, count));
            written += count;
        }
        c.WriteIoStatus(c.Arg(4), NtStatus.Success, (ulong)written);
        return NtStatus.Success;
    }

    private uint ReadConDrvInput(ApiCallContext c)
    {
        if (c.Arg(6) == 0 || c.Arg32(7) < 24) return NtStatus.BufferTooSmall;
        var operation = c.ReadBytes(c.Arg(6), 24);
        var id = BinaryPrimitives.ReadUInt64LittleEndian(operation);
        var address = BinaryPrimitives.ReadUInt64LittleEndian(operation.AsSpan(8));
        var size = BinaryPrimitives.ReadUInt32LittleEndian(operation.AsSpan(16));
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(operation.AsSpan(20));
        lock (_condrvGate)
        {
            if (!_condrvRequests.TryGetValue(id, out var request)) return NtStatus.ObjectNameNotFound;
            if (offset > request.Input.Length) return NtStatus.InvalidParameter;
            if (size != 0 && !c.Memory.IsWritable(address, size)) return NtStatus.AccessViolation;
            var count = Math.Min((int)size, request.Input.Length - (int)offset);
            if (count > 0) c.Memory.WriteBytes(address, request.Input.AsSpan((int)offset, count));
        }
        return NtStatus.Success;
    }

    private uint WriteConDrvOutput(ApiCallContext c)
    {
        if (c.Arg(6) == 0 || c.Arg32(7) < 24) return NtStatus.BufferTooSmall;
        var operation = c.ReadBytes(c.Arg(6), 24);
        var id = BinaryPrimitives.ReadUInt64LittleEndian(operation);
        var address = BinaryPrimitives.ReadUInt64LittleEndian(operation.AsSpan(8));
        var size = BinaryPrimitives.ReadUInt32LittleEndian(operation.AsSpan(16));
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(operation.AsSpan(20));
        if (size > int.MaxValue || (size != 0 && !c.Memory.IsReadable(address, size))) return NtStatus.AccessViolation;
        var bytes = c.ReadBytes(address, (int)size);
        lock (_condrvGate)
        {
            if (!_condrvRequests.TryGetValue(id, out var request)) return NtStatus.ObjectNameNotFound;
            if (offset > request.Output.Length || bytes.Length > request.Output.Length - (int)offset) return NtStatus.BufferTooSmall;
            bytes.CopyTo(request.Output.AsSpan((int)offset));
            request.OutputWritten = Math.Max(request.OutputWritten, (int)offset + bytes.Length);
        }
        return NtStatus.Success;
    }

    private uint CompleteConDrvRequest(ApiCallContext c)
    {
        if (c.Arg(6) == 0 || c.Arg32(7) < 40) return NtStatus.BufferTooSmall;
        var completion = c.ReadBytes(c.Arg(6), 40);
        var id = BinaryPrimitives.ReadUInt64LittleEndian(completion);
        var status = BinaryPrimitives.ReadUInt32LittleEndian(completion.AsSpan(8));
        var information = BinaryPrimitives.ReadUInt64LittleEndian(completion.AsSpan(16));
        var writeAddress = BinaryPrimitives.ReadUInt64LittleEndian(completion.AsSpan(24));
        var writeSize = BinaryPrimitives.ReadUInt32LittleEndian(completion.AsSpan(32));
        var writeOffset = BinaryPrimitives.ReadUInt32LittleEndian(completion.AsSpan(36));
        lock (_condrvGate)
        {
            if (!_condrvRequests.TryGetValue(id, out var request)) return NtStatus.ObjectNameNotFound;
            if (writeSize > int.MaxValue || (writeSize != 0 && !c.Memory.IsReadable(writeAddress, writeSize)))
                return NtStatus.AccessViolation;
            if (writeOffset > request.Output.Length || writeSize > request.Output.Length - (int)writeOffset)
                return NtStatus.BufferTooSmall;
            if (writeSize != 0)
            {
                c.ReadBytes(writeAddress, (int)writeSize).CopyTo(request.Output.AsSpan((int)writeOffset));
                request.OutputWritten = Math.Max(request.OutputWritten, (int)writeOffset + (int)writeSize);
            }
            if (request.Function == DisconnectConsole)
            {
                _condrvRequests.Remove(id);
                request.Completed.Dispose();
            }
            else
            {
                request.Status = status;
                request.Information = information;
                request.Completed.Set();
            }
        }
        return NtStatus.Success;
    }

    private ConDrvRequest QueueConDrvRequestLocked(ImaginedProcess client, ulong serverProcess, ulong serverObject, uint function,
        byte[] input, (ulong Address, int Length)[] outputs, int outputCapacity)
    {
        var request = new ConDrvRequest(++_nextConDrvRequest, client, serverProcess, serverObject, function,
            input, outputs, outputCapacity);
        _condrvRequests.Add(request.Id, request);
        _condrvQueue.Enqueue(request);
        Monitor.PulseAll(_condrvGate);
        return request;
    }

    internal void ConnectConDrvClient(ImaginedThread thread, CancellationToken token, string? title = null)
    {
        var client = thread.Process;
        // CONSOLE_SERVER_MSG: startup information followed by three UTF-16 strings.
        var input = new byte[1340];
        BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(28), (uint)client.Id);
        input[32] = 1; // ConsoleApp
        input[33] = 1; // WindowVisible
        if (title is not null)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(8), 0x02 | 0x08 | 0x10);
            BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(12), 7);
            BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(16), ScreenWidth);
            BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(18), ScreenHeight);
            BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(20), ScreenWidth);
            BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(22), ScreenHeight);
        }
        WriteConnectString(input.AsSpan(34, 524), title ?? Path.GetFileName(client.ImagePath));
        WriteConnectString(input.AsSpan(558, 258), Path.GetFileNameWithoutExtension(client.ImagePath));
        WriteConnectString(input.AsSpan(816, 524), client.CurrentDirectory);

        ConDrvRequest request;
        lock (_condrvGate)
        {
            if (_condrvClosed) throw new InvalidOperationException("ConDrv 服务端已关闭。");
            request = QueueConDrvRequestLocked(client, (uint)client.Id, (uint)thread.Id, 1, input, [], 24);
        }
        try
        {
            _serverInputAvailable?.Invoke();
            if (!request.Completed.Wait(TimeSpan.FromSeconds(10), token))
                throw new TimeoutException("conhost.exe 未完成 ConDrv 客户端连接。");
            lock (_condrvGate)
            {
                if (_condrvClosed || request.Status != NtStatus.Success ||
                    request.Information < 24 || request.OutputWritten < 24)
                    throw new InvalidOperationException($"ConDrv 客户端连接失败，状态 0x{request.Status:X8}。");
                var process = BinaryPrimitives.ReadUInt64LittleEndian(request.Output);
                var inputObject = BinaryPrimitives.ReadUInt64LittleEndian(request.Output.AsSpan(8));
                var outputObject = BinaryPrimitives.ReadUInt64LittleEndian(request.Output.AsSpan(16));
                if (process == 0 || inputObject == 0 || outputObject == 0)
                    throw new InvalidOperationException("ConDrv 返回了空的客户端对象。");
                _condrvClients.Add(client.Id, (process, inputObject, outputObject));
            }
        }
        finally
        {
            lock (_condrvGate) _condrvRequests.Remove(request.Id);
            request.Completed.Dispose();
        }
    }

    internal void PresentConDrvScreen(ImaginedProcess client, VirtualConsole source, CancellationToken token)
    {
        // ConsolepWriteConsoleOutput takes a SMALL_RECT and a packed CHAR_INFO array.
        const int bodySize = 10;
        var message = CreateConsoleMessage(0x02000011, bodySize, ScreenWidth * ScreenHeight * 4);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(12), ScreenWidth - 1);
        BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(14), ScreenHeight - 1);
        message[16] = 1; // Unicode
        int x, y;
        lock (source._gate)
        {
            (x, y) = source.Cursor;
            for (var row = 0; row < ScreenHeight; row++)
            {
                var column = 0;
                var cursorColumn = 0;
                var rowOffset = row * ScreenWidth;
                for (var i = 0; i < ScreenWidth && column < ScreenWidth; i++)
                {
                    var ch = source._cells[rowOffset + i];
                    if (IsWideConsoleCharacter(ch))
                    {
                        if (column + 1 == ScreenWidth) break;
                        WriteCell(rowOffset + column++, ch, 0x0107); // COMMON_LVB_LEADING_BYTE
                        WriteCell(rowOffset + column++, ch, 0x0207); // COMMON_LVB_TRAILING_BYTE
                    }
                    else
                    {
                        WriteCell(rowOffset + column++, ch, 7);
                    }
                    if (row == y && i < x) cursorColumn = column;
                }
                if (row == y) x = Math.Min(cursorColumn, ScreenWidth - 1);
                while (column < ScreenWidth) WriteCell(rowOffset + column++, ' ', 7);
            }
        }
        SendConDrvApi(client, false, message, bodySize, token);

        var cursor = CreateConsoleMessage(0x0200000A, 4, 0);
        BinaryPrimitives.WriteUInt16LittleEndian(cursor.AsSpan(8), (ushort)x);
        BinaryPrimitives.WriteUInt16LittleEndian(cursor.AsSpan(10), (ushort)y);
        SendConDrvApi(client, false, cursor, 4, token);

        void WriteCell(int index, char ch, ushort attributes)
        {
            var offset = 8 + bodySize + index * 4;
            BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(offset), ch);
            BinaryPrimitives.WriteUInt16LittleEndian(message.AsSpan(offset + 2), attributes);
        }
    }

    private static bool IsWideConsoleCharacter(char ch) => ch is
        (>= '\u1100' and <= '\u115F') or '\u2329' or '\u232A' or
        (>= '\u2E80' and <= '\uA4CF' and not '\u303F') or (>= '\uAC00' and <= '\uD7A3') or
        (>= '\uF900' and <= '\uFAFF') or (>= '\uFE10' and <= '\uFE19') or
        (>= '\uFE30' and <= '\uFE6F') or (>= '\uFF01' and <= '\uFF60') or
        (>= '\uFFE0' and <= '\uFFE6');

    internal void RelayConDrvKeys(ImaginedProcess client, VirtualConsole target, CancellationToken token)
    {
        var ready = SendConDrvApi(client, true, CreateConsoleMessage(0x01000003, 4, 0), 4, token);
        if (ready.Length < 4) return;
        var count = Math.Min(32u, BinaryPrimitives.ReadUInt32LittleEndian(ready));
        if (count == 0) return;

        const int bodySize = 8, recordSize = 20;
        var message = CreateConsoleMessage(0x01000004, bodySize, 0);
        message[14] = 1; // Unicode
        var result = SendConDrvApi(client, true, message, bodySize + (int)count * recordSize, token);
        if (result.Length < bodySize) return;
        var records = Math.Min((uint)((result.Length - bodySize) / recordSize), BinaryPrimitives.ReadUInt32LittleEndian(result));
        for (var i = 0; i < records; i++)
        {
            var record = result.AsSpan(bodySize + i * recordSize, recordSize);
            if (BinaryPrimitives.ReadUInt16LittleEndian(record) != 1) continue;
            var down = BinaryPrimitives.ReadUInt32LittleEndian(record[4..]) != 0;
            var repeat = BinaryPrimitives.ReadUInt16LittleEndian(record[8..]);
            var key = BinaryPrimitives.ReadUInt16LittleEndian(record[10..]);
            var scan = BinaryPrimitives.ReadUInt16LittleEndian(record[12..]);
            var ch = (char)BinaryPrimitives.ReadUInt16LittleEndian(record[14..]);
            var state = BinaryPrimitives.ReadUInt32LittleEndian(record[16..]);
            for (var j = 0; j < Math.Clamp((int)repeat, 1, 255); j++)
                target.SendKey(key, scan, ch, state, down);
        }
    }

    private byte[] SendConDrvApi(ImaginedProcess client, bool input, byte[] message, int capacity, CancellationToken token)
    {
        ConDrvRequest request;
        lock (_condrvGate)
        {
            if (_condrvClosed) return [];
            var connection = _condrvClients[client.Id];
            request = QueueConDrvRequestLocked(client, connection.Process, input ? connection.Input : connection.Output,
                7, message, [], capacity);
        }
        try
        {
            _serverInputAvailable?.Invoke();
            if (!request.Completed.Wait(TimeSpan.FromSeconds(5), token))
                throw new TimeoutException("conhost.exe 未完成 ConDrv 请求。");
            if (request.Status == NtStatus.Cancelled) return [];
            if (request.Status != NtStatus.Success)
                throw new InvalidOperationException($"ConDrv 请求失败，状态 0x{request.Status:X8}。");
            return request.Output.AsSpan(0, request.OutputWritten).ToArray();
        }
        finally
        {
            lock (_condrvGate) _condrvRequests.Remove(request.Id);
            request.Completed.Dispose();
        }
    }

    private static void WriteConnectString(Span<byte> field, string value)
    {
        var length = Encoding.Unicode.GetBytes(value.AsSpan(0, Math.Min(value.Length, (field.Length - 4) / 2)), field[2..]);
        BinaryPrimitives.WriteUInt16LittleEndian(field, (ushort)length);
    }

    internal bool WriteRawToConDrv(ImaginedProcess client, ulong handle, ReadOnlySpan<byte> utf8)
        => WriteToConDrv(client, handle, utf8, unicode: false, out _);

    internal bool WriteToConDrv(ImaginedProcess client, ulong handle, ReadOnlySpan<byte> bytes, bool unicode, out int written)
    {
        written = 0;
        if (ServerProcessId == 0 || client.Id == ServerProcessId) return false;
        ConDrvRequest request;
        lock (_condrvGate)
        {
            if (_condrvClosed || !_condrvClients.TryGetValue(client.Id, out var connection)) return false;
            byte[] input;
            if (unicode)
            {
                input = CreateConsoleMessage(WriteConsoleApi, WriteConsoleBodySize, bytes.Length);
                input[12] = 1;
                bytes.CopyTo(input.AsSpan(8 + WriteConsoleBodySize));
            }
            else input = bytes.ToArray();
            request = QueueConDrvRequestLocked(client, connection.Process, connection.Output, unicode ? 7u : 5u,
                input, [], unicode ? WriteConsoleBodySize : 0);
        }
        try
        {
            _serverInputAvailable?.Invoke();
            request.Completed.Wait();
            if (request.Status is not (NtStatus.Success or NtStatus.Cancelled))
                client.Trace.Warn($"ConDrv write failed: status=0x{request.Status:X8}, handle=0x{handle:X}", client.Id);
            if (request.Status == NtStatus.Success && unicode && request.OutputWritten >= WriteConsoleBodySize)
                written = (int)Math.Min((uint)bytes.Length, BinaryPrimitives.ReadUInt32LittleEndian(request.Output));
            return unicode || request.Status == NtStatus.Success;
        }
        finally
        {
            lock (_condrvGate) _condrvRequests.Remove(request.Id);
            request.Completed.Dispose();
        }
    }

    internal (bool Handled, byte[] Bytes) ReadFromConDrv(ImaginedProcess client, ulong handle, int capacity,
        bool unicode = false)
    {
        if (ServerProcessId == 0 || client.Id == ServerProcessId) return (false, []);
        ConDrvRequest request;
        lock (_condrvGate)
        {
            if (_condrvClosed) return (true, []);
            if (!_condrvClients.TryGetValue(client.Id, out var connection)) return (false, []);
            byte[] input = [];
            if (unicode)
            {
                var exe = Path.GetFileName(client.ImagePath);
                input = CreateConsoleMessage(ReadConsoleApi, ReadConsoleBodySize, Encoding.Unicode.GetByteCount(exe));
                input[8] = 1;
                BinaryPrimitives.WriteUInt16LittleEndian(input.AsSpan(10), (ushort)exe.Length);
                Encoding.Unicode.GetBytes(exe.AsSpan(), input.AsSpan(8 + ReadConsoleBodySize));
            }
            request = QueueConDrvRequestLocked(client, connection.Process, connection.Input, unicode ? 7u : 6u,
                input, [], Math.Max(0, capacity) + (unicode ? ReadConsoleBodySize : 0));
        }
        try
        {
            _serverInputAvailable?.Invoke();
            request.Completed.Wait();
            var offset = unicode ? ReadConsoleBodySize : 0;
            if (request.Status is not (NtStatus.Success or NtStatus.Cancelled))
                client.Trace.Warn($"ConDrv read failed: status=0x{request.Status:X8}, handle=0x{handle:X}", client.Id);
            if (request.Status != NtStatus.Success || request.OutputWritten <= offset) return (true, []);
            var count = unicode ? BinaryPrimitives.ReadUInt32LittleEndian(request.Output.AsSpan(16)) : request.Information;
            return (true, request.Output.AsSpan(offset, (int)Math.Min(count, (ulong)(request.OutputWritten - offset))).ToArray());
        }
        finally
        {
            lock (_condrvGate) _condrvRequests.Remove(request.Id);
            request.Completed.Dispose();
        }
    }

    private static byte[] CreateConsoleMessage(uint api, int bodySize, int payloadSize)
    {
        var message = new byte[8 + bodySize + payloadSize];
        BinaryPrimitives.WriteUInt32LittleEndian(message, api);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(4), (uint)bodySize);
        return message;
    }

    internal void CancelConDrvRequests()
    {
        lock (_condrvGate)
        {
            _condrvClosed = true;
            _condrvClients.Clear();
            _serverReady.Set();
            foreach (var request in _condrvRequests.Values.ToArray())
            {
                if (request.Function == DisconnectConsole)
                {
                    _condrvRequests.Remove(request.Id);
                    request.Completed.Dispose();
                    continue;
                }
                request.Status = NtStatus.Cancelled;
                request.Completed.Set();
            }
            _condrvQueue.Clear();
            Monitor.PulseAll(_condrvGate);
        }
    }

    internal void DisconnectConDrvClient(ImaginedProcess process)
    {
        bool notify = false;
        lock (_condrvGate)
        {
            foreach (var request in _condrvRequests.Values.Where(r => r.Client == process && r.Function != DisconnectConsole))
            {
                request.Status = NtStatus.Cancelled;
                request.Completed.Set();
            }
            if (!_condrvClosed && _condrvClients.Remove(process.Id, out var connection))
            {
                QueueConDrvRequestLocked(process, connection.Process, 0, DisconnectConsole, [], [], 0);
                notify = true;
            }
        }
        if (notify) _serverInputAvailable?.Invoke();
    }

    internal bool WaitForServer(CancellationToken token, TimeSpan timeout) => _serverReady.Wait(timeout, token);

    /// <summary>
    /// The input stream handed to the guest as <c>STD_INPUT_HANDLE</c>.  It reports availability from
    /// <see cref="HasPendingInput"/>, so a wait on the console input handle returns for synthetic key
    /// events too (Ctrl+Alt+Del never travels through the byte stream).
    /// </summary>
    public Stream InputSource => _inputSource ??= new KeyAwareInput(this, _input);

    public bool IsAttached => Volatile.Read(ref _attached) != 0;
    public nint WindowHandle => IsAttached ? new nint(1) : 0;
    internal int ServerProcessId => Volatile.Read(ref _serverProcessId);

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

    public void Complete()
    {
        _input.Complete();
        CancelConDrvRequests();
    }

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
    public string ScreenText(bool trim = true)
    {
        lock (_gate)
        {
            var last = ScreenHeight - 1;
            while (trim && last > 0 && IsBlankRow(last)) last--;
            var builder = new StringBuilder(ScreenWidth * (last + 1) + last);
            for (var row = 0; row <= last; row++)
            {
                var length = ScreenWidth;
                while (trim && length > 0 && _cells[row * ScreenWidth + length - 1] == ' ') length--;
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

