using System.Text;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Runtime;
using ImaginedNT.AppShared.Gui;

namespace ImaginedNT.FullTrustApp.MockWindows;

internal static class ConsoleApis
{
    private const uint InvalidHandle = 6;
    private const uint InvalidParameter = 87;

    private const uint EnableProcessedOutput = 0x0001;
    private const uint EnableWrapAtEolOutput = 0x0002;

    private const string ConsoleOutput = "\\Device\\ConDrv\\Output";

    /// <summary>
    /// <c>IMAGINEDNT_VERBOSE_CONSOLE=1</c> removes the three-calls-per-API trace cap, which is what
    /// makes the later screen-buffer draws of the text-mode logon UI visible in the trace.
    /// </summary>
    private static readonly bool VerboseConsoleTrace =
        Environment.GetEnvironmentVariable("IMAGINEDNT_VERBOSE_CONSOLE") is { Length: > 0 } flag && flag != "0";

    /// <summary>
    /// Screen-buffer handles are tags into this range; the offset is the buffer index kept by
    /// <see cref="VirtualConsole"/>.  Any other handle (the process standard output) means "the
    /// active buffer".
    /// </summary>
    private const ulong PseudoScreenBufferBase = 0x5C00;

    private static int BufferOf(ulong handle) =>
        handle >= PseudoScreenBufferBase && handle < PseudoScreenBufferBase + 0x100
            ? (int)(handle - PseudoScreenBufferBase)
            : -1;

    private static VirtualConsole? GetConsole(ApiCallContext c) =>
        VirtualSessionApis.Systems.TryGetValue(c.Runtime, out var system) ? system.GetProcessConsole(c.Process) : null;

    private static bool IsConsoleHandle(ApiCallContext c, int index, out FileObject? file)
    {
        file = null;
        return c.TryGetFile(c.Arg(index), out var candidate) && candidate is (ConsoleFileObject or ConDrvFileObject) &&
            (file = candidate) is not null;
    }

    [VirtualApi("kernel32.dll", "AllocConsole", ApiCategory.Console)]
    private static ulong AllocConsole(ApiCallContext c)
    {
        if (!VirtualSessionApis.Systems.TryGetValue(c.Runtime, out var system)) return 0;
        Note(c, $"session={c.Process.SessionId}");
        // The session already owns a console (it is created when LogonUI starts so the text-mode
        // logon UI has a screen buffer to draw into): attach the process to it instead of failing
        // with ERROR_ACCESS_DENIED, which the caller treats as fatal for the whole UI.
        if (system.GetProcessConsole(c.Process) is { } console)
        {
            EnsureInputHandle(c, console);
            return 1;
        }
        if (!c.Process.Token.IsSystem || !system.AttachConsole(c.Process.SessionId) ||
            system.GetProcessConsole(c.Process) is not { } attached) return Fail(c, InvalidHandle);
        EnsureInputHandle(c, attached);
        return 1;
    }

    /// <summary>
    /// Gives the process a usable <c>STD_INPUT_HANDLE</c>.  The console UI thread waits on the
    /// console input handle together with its own events, and callers treat handle 0 as "no
    /// console", so the seeded input (handle 0) is not enough.
    /// </summary>
    private static void EnsureInputHandle(ApiCallContext c, VirtualConsole console)
    {
        foreach (var entry in c.Handles.Snapshot())
            if (entry.Handle != 0 && entry.Object is FileObject { CanRead: true } file &&
                file is (ConsoleFileObject or ConDrvFileObject)) return;
        var input = new ConsoleFileObject("\\Device\\ConDrv\\Input", console.InputSource, canRead: true, canWrite: false);
        var handle = c.Handles.Create(input, 0x0012_019F);
        input.Release();
        c.Runtime.Trace.Info($"console input handle 0x{handle:X} created: pid={c.Process.Id}, session={c.Process.SessionId}, " +
            $"console=0x{console.GetHashCode():X}", c.Process.Id, c.Thread.Id);
    }

    [VirtualApi("kernel32.dll", "GetConsoleWindow", ApiCategory.Console)]
    private static ulong GetConsoleWindow(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null || console.ServerProcessId == 0) return 0;
        return GuiLibrary.GetManager(c.Runtime).Snapshot()
            .FirstOrDefault(w => w.ProcessId == console.ServerProcessId && !w.IsChild &&
                w.ClassName.Equals("ConsoleWindowClass", StringComparison.OrdinalIgnoreCase))?.Handle ?? 0;
    }

    [VirtualApi("kernel32.dll", "WriteConsoleA", ApiCategory.Console)]
    private static ulong WriteConsoleA(ApiCallContext c) => WriteConsole(c, unicode: false);

    private static ulong WriteConsole(ApiCallContext c, bool unicode)
    {
        var writtenPtr = c.Arg(3);
        if (writtenPtr != 0) c.Write(writtenPtr, 0u);
        var count = c.Arg32(2);
        var size = unicode ? 2 : 1;
        if (count > int.MaxValue / size || (count != 0 && c.Arg(1) == 0)) return Fail(c, InvalidParameter);
        byte[] bytes;
        try
        {
            bytes = count == 0 ? [] : c.ReadBytes(c.Arg(1), (int)count * size);
            if (unicode && c.TryGetFile(c.Arg(0), out var file) && file is ConDrvFileObject device &&
                device.WriteUnicode(c.Arg(0), bytes) is int written)
            {
                if (writtenPtr != 0) c.Write(writtenPtr, (uint)(written / size));
                return count == 0 || written != 0 ? 1UL : Fail(c, InvalidHandle);
            }
            if (unicode) bytes = Encoding.UTF8.GetBytes(Encoding.Unicode.GetString(bytes));
        }
        catch { return Fail(c, InvalidHandle); }
        if (!Emit(c, bytes)) return Fail(c, InvalidHandle);
        Note(c, $"{count} chars");
        if (writtenPtr != 0) c.Write(writtenPtr, count);
        return 1;
    }

    /// <summary>Screen-buffer text write (the format the console logon UI draws in).</summary>
    [VirtualApi("kernel32.dll", "WriteConsoleOutputCharacterW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "WriteConsoleOutputCharacterA", ApiCategory.Console)]
    private static ulong WriteConsoleOutputCharacter(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        var unicode = c.Name.EndsWith('W');
        var count = c.Arg32(2);
        var size = unicode ? 2 : 1;
        if (count > 8192 || (count != 0 && c.Arg(1) == 0)) return Fail(c, InvalidParameter);
        try
        {
            var raw = count == 0 ? [] : c.ReadBytes(c.Arg(1), (int)count * size);
            var text = unicode ? Encoding.Unicode.GetString(raw) : Encoding.Latin1.GetString(raw);
            var (x, y) = SplitCoord(c.Arg32(3));
            Note(c, $"({x},{y}) '{text.ReplaceLineEndings(" ")}'");
            console.WriteTextTo(BufferOf(c.Arg(0)), x, y, text);
            if (c.Arg(4) != 0) c.Write(c.Arg(4), count);
            return 1;
        }
        catch { return Fail(c, InvalidHandle); }
    }

    /// <summary>
    /// Console screen buffers.  The session console is a single virtual surface, so a created buffer
    /// is just a handle-shaped tag; every drawing call is applied to that surface.
    /// </summary>
    [VirtualApi("kernel32.dll", "CreateConsoleScreenBuffer", ApiCategory.Console)]
    private static ulong CreateConsoleScreenBuffer(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return 0;
        Note(c, $"{VirtualConsole.ScreenWidth}x{VirtualConsole.ScreenHeight}");
        return PseudoScreenBufferBase + (ulong)console.CreateScreenBuffer();
    }

    [VirtualApi("kernel32.dll", "SetConsoleActiveScreenBuffer", ApiCategory.Console)]
    private static ulong SetConsoleActiveScreenBuffer(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        Note(c, $"activate {BufferOf(c.Arg(0))}");
        console.ActivateBuffer(BufferOf(c.Arg(0)));
        return 1;
    }

    /// <summary>
    /// Reads cells back from a screen buffer.  The console logon UI measures text by drawing it into
    /// its scratch buffer and reading it back, so returning blanks here makes every measured width
    /// zero and the view renders nothing.  CHAR_INFO is always four bytes, also for the "A" variant.
    /// </summary>
    [VirtualApi("kernel32.dll", "ReadConsoleOutputA", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "ReadConsoleOutputW", ApiCategory.Console)]
    private static ulong ReadConsoleOutput(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        var columns = (int)(c.Arg32(2) & 0xFFFF);
        var rows = (int)(c.Arg32(2) >> 16);
        if (c.Arg(1) == 0 || columns <= 0 || rows <= 0 || columns * rows > 16384) return Fail(c, InvalidParameter);
        try
        {
            var (x, y) = SplitCoord(c.Arg32(3));
            var cells = console.ReadCells(BufferOf(c.Arg(0)), x, y, columns, rows);
            var buffer = new byte[columns * rows * 4];
            for (var i = 0; i < cells.Length; i++)
            {
                var at = i * 4;
                buffer[at] = (byte)cells[i];
                buffer[at + 1] = (byte)(cells[i] >> 8);
                buffer[at + 2] = 0x07; // default grey on black
            }
            c.WriteBytes(c.Arg(1), buffer);
            if (c.Arg(4) != 0)
            {
                c.Write(c.Arg(4), (ushort)x);
                c.Write(c.Arg(4) + 2, (ushort)y);
                c.Write(c.Arg(4) + 4, (ushort)(x + columns - 1));
                c.Write(c.Arg(4) + 6, (ushort)(y + rows - 1));
            }
            return 1;
        }
        catch { return Fail(c, InvalidHandle); }
    }

    /// <summary>CHAR_INFO screen-buffer write: { WCHAR ch; WORD attributes; } per cell.</summary>
    [VirtualApi("kernel32.dll", "WriteConsoleOutputW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "WriteConsoleOutputA", ApiCategory.Console)]
    private static ulong WriteConsoleOutput(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        var columns = (int)(c.Arg32(2) & 0xFFFF);
        var rows = (int)(c.Arg32(2) >> 16);
        var unicode = c.Name.EndsWith('W');
        const int cell = 4; // CHAR_INFO is four bytes for both the W and the A variant
        if (c.Arg(1) == 0 || columns <= 0 || rows <= 0 || columns * rows > 16384) return Fail(c, InvalidParameter);
        try
        {
            var raw = c.ReadBytes(c.Arg(1), columns * rows * cell);
            var characters = new char[columns * rows];
            for (var i = 0; i < characters.Length; i++)
            {
                var at = i * cell;
                characters[i] = unicode ? (char)(raw[at] | (raw[at + 1] << 8)) : (char)raw[at];
            }
            var (originX, originY) = SplitCoord(c.Arg(3));
            console.WriteCells(BufferOf(c.Arg(0)), originX, originY, columns, rows, characters);
            if (c.Arg(4) != 0)
            {
                // lpWriteRegion (SMALL_RECT of what was actually written)
                c.Write(c.Arg(4), 0);
                c.Write(c.Arg(4) + 2, 0);
                c.Write(c.Arg(4) + 4, (ushort)(columns - 1));
                c.Write(c.Arg(4) + 6, (ushort)(rows - 1));
            }
            return 1;
        }
        catch { return Fail(c, InvalidHandle); }
    }

    [VirtualApi("kernel32.dll", "WriteConsoleOutputAttribute", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "FillConsoleOutputAttribute", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "ScrollConsoleScreenBufferW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "ScrollConsoleScreenBufferA", ApiCategory.Console)]
    private static ulong IgnoredConsoleBuffer(ApiCallContext c) => GetConsole(c) is null ? Fail(c, InvalidHandle) : 1UL;

    [VirtualApi("kernel32.dll", "FillConsoleOutputCharacterW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "FillConsoleOutputCharacterA", ApiCategory.Console)]
    private static ulong FillConsoleOutputCharacter(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        var character = c.Name.EndsWith('W') ? (char)(c.Arg32(1) & 0xFFFF) : (char)(c.Arg32(1) & 0xFF);
        var count = (int)Math.Min(c.Arg32(2), 4096u);
        var (x, y) = SplitCoord(c.Arg32(3));
        Note(c, $"'{character}' x{count} at ({x},{y})");
        var written = console.FillCellsTo(BufferOf(c.Arg(0)), x, y, character == '\0' ? ' ' : character, count);
        if (c.Arg(4) != 0) c.Write(c.Arg(4), (uint)written);
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetConsoleScreenBufferInfo", ApiCategory.Console)]
    private static ulong GetConsoleScreenBufferInfo(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        if (c.Arg(1) == 0) return Fail(c, InvalidParameter);
        // CONSOLE_SCREEN_BUFFER_INFO is 22 bytes of 16-bit COORD/SMALL_RECT fields.  Writing it
        // as 32-bit words (the previous code did) overruns the caller's stack slot and trips the
        // guest's GS cookie: ConsoleUIView::MeasureContent keeps this structure next to its cookie.
        var info = c.Arg(1);
        var (cursorX, cursorY) = console.Cursor;
        c.Write(info, (ushort)VirtualConsole.ScreenWidth);        // dwSize.X
        c.Write(info + 2, (ushort)VirtualConsole.ScreenHeight);   // dwSize.Y
        c.Write(info + 4, (ushort)cursorX);                       // dwCursorPosition.X
        c.Write(info + 6, (ushort)cursorY);                       // dwCursorPosition.Y
        c.Write(info + 8, (ushort)7);                             // wAttributes
        c.Write(info + 10, (ushort)0);                            // srWindow.Left
        c.Write(info + 12, (ushort)0);                            // srWindow.Top
        c.Write(info + 14, (ushort)(VirtualConsole.ScreenWidth - 1));   // srWindow.Right
        c.Write(info + 16, (ushort)(VirtualConsole.ScreenHeight - 1));  // srWindow.Bottom
        c.Write(info + 18, (ushort)VirtualConsole.ScreenWidth);   // dwMaximumWindowSize.X
        c.Write(info + 20, (ushort)VirtualConsole.ScreenHeight);  // dwMaximumWindowSize.Y
        return 1;
    }

    [VirtualApi("kernel32.dll", "SetConsoleWindowInfo", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "SetConsoleScreenBufferSize", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "SetConsoleTextAttribute", ApiCategory.Console)]
    private static ulong SetConsoleGeometry(ApiCallContext c) => GetConsole(c) is null ? Fail(c, InvalidHandle) : 1UL;

    [VirtualApi("kernel32.dll", "SetConsoleCursorPosition", ApiCategory.Console)]
    private static ulong SetConsoleCursorPosition(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        var (x, y) = SplitCoord(c.Arg32(1));
        Note(c, $"({x},{y})");
        console.SetCursor(x, y);
        return 1;
    }

    [VirtualApi("kernel32.dll", "GetConsoleCursorInfo", ApiCategory.Console)]
    private static ulong GetConsoleCursorInfo(ApiCallContext c)
    {
        if (GetConsole(c) is null) return Fail(c, InvalidHandle);
        if (c.Arg(1) == 0) return Fail(c, InvalidParameter);
        c.Write(c.Arg(1), 25u);
        c.Write(c.Arg(1) + 4, 1u);
        return 1;
    }

    [VirtualApi("kernel32.dll", "SetConsoleCursorInfo", ApiCategory.Console)]
    private static ulong SetConsoleCursorInfo(ApiCallContext c) => GetConsole(c) is null ? Fail(c, InvalidHandle) : 1UL;

    [VirtualApi("kernel32.dll", "SetConsoleMode", ApiCategory.Console)]
    private static ulong SetConsoleMode(ApiCallContext c) => 1UL;

    [VirtualApi("kernel32.dll", "GetLargestConsoleWindowSize", ApiCategory.Console)]
    private static ulong GetLargestConsoleWindowSize(ApiCallContext c) => GetConsole(c) is null ? 0UL : 80u | (25u << 16);

    [VirtualApi("kernel32.dll", "GetConsoleTitleW", ApiCategory.Console)]
    private static ulong GetConsoleTitleW(ApiCallContext c)
    {
        if (c.Arg(0) != 0 && c.Arg(1) > 0) c.Write(c.Arg(0), 0u);
        return 0;
    }

    [VirtualApi("kernel32.dll", "SetConsoleTitleW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "SetConsoleTitleA", ApiCategory.Console)]
    private static ulong SetConsoleTitle(ApiCallContext c) => 1UL;

    // ---- input side -------------------------------------------------------------------------
    /// <summary>Characters typed into the session console but not yet consumed by the guest.</summary>
    private sealed class ConsoleInput
    {
        internal Queue<char> Characters { get; } = new();
        internal Decoder Decoder { get; } = Encoding.UTF8.GetDecoder();
    }

    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<VirtualConsole, ConsoleInput> PendingKeys = new();

    private static Queue<char> KeysFor(VirtualConsole console) => PendingKeys.GetOrCreateValue(console).Characters;

    private static void PumpKeys(VirtualConsole console, ApiCallContext? wait = null)
    {
        var input = PendingKeys.GetOrCreateValue(console);
        if (input.Characters.Count != 0) return;
        var buffer = new byte[256];
        int count;
        while (!console.TryReadTextInput(buffer, out count))
        {
            if (wait is null || wait.Thread.TerminationRequested || wait.Process.IsTerminating) return;
            Thread.Sleep(10);
        }
        if (count == 0) return;
        Span<char> text = stackalloc char[257];
        foreach (var ch in text[..input.Decoder.GetChars(buffer.AsSpan(0, count), text, flush: false)])
            input.Characters.Enqueue(ch);
    }

    private static ushort VirtualKey(char ch) => ch switch
    {
        '\r' or '\n' => 0x0D, // VK_RETURN
        '\b' => 0x08,         // VK_BACK
        '\t' => 0x09,         // VK_TAB
        ' ' => 0x20,          // VK_SPACE
        _ when char.IsLetter(ch) => (ushort)char.ToUpperInvariant(ch),
        _ when char.IsDigit(ch) => ch,
        _ => 0
    };

    /// <summary>Writes one INPUT_RECORD (20 bytes) for the character; returns the record size.</summary>
    private static int WriteKeyRecord(ApiCallContext c, ulong address, char ch, bool down) =>
        WriteKeyRecord(c, address, VirtualKey(ch), 0, ch, 0, down);

    /// <summary>Writes one INPUT_RECORD (20 bytes) with the supplied KEY_EVENT fields.</summary>
    private static int WriteKeyRecord(ApiCallContext c, ulong address, ushort virtualKey, ushort scanCode,
        char ch, uint controlState, bool down)
    {
        Span<byte> record = stackalloc byte[20];
        record.Clear();
        BitConverter.TryWriteBytes(record[0..2], (ushort)1);          // KEY_EVENT
        BitConverter.TryWriteBytes(record[4..8], down ? 1 : 0);       // bKeyDown
        BitConverter.TryWriteBytes(record[8..10], (ushort)1);         // wRepeatCount
        BitConverter.TryWriteBytes(record[10..12], virtualKey);       // wVirtualKeyCode
        BitConverter.TryWriteBytes(record[12..14], scanCode);         // wVirtualScanCode
        BitConverter.TryWriteBytes(record[14..16], (ushort)ch);       // uChar.UnicodeChar
        BitConverter.TryWriteBytes(record[16..20], controlState);     // dwControlKeyState
        c.WriteBytes(address, record);
        return 20;
    }

    [VirtualApi("kernel32.dll", "GetNumberOfConsoleInputEvents", ApiCategory.Console)]
    private static ulong GetNumberOfConsoleInputEvents(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        PumpKeys(console);
        if (c.Arg(1) != 0) c.Write(c.Arg(1), (uint)(console.PendingKeyCount + KeysFor(console).Count * 2));
        return 1;
    }

    [VirtualApi("kernel32.dll", "PeekConsoleInputW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "PeekConsoleInputA", ApiCategory.Console)]
    private static ulong PeekConsoleInput(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        PumpKeys(console);
        var length = (int)Math.Min(c.Arg32(2), 64u);
        var written = 0;
        var address = c.Arg(1);
        if (console.TryPeekKey(out var key) && length >= 1)
        {
            WriteKeyRecord(c, address, key.VirtualKey, key.ScanCode, key.Character, key.ControlState, key.Down);
            written = 1;
        }
        if (written == 0)
        {
            foreach (var ch in KeysFor(console))
            {
                if (written + 2 > length) break;
                address += (ulong)WriteKeyRecord(c, address, ch, true);
                address += (ulong)WriteKeyRecord(c, address, ch, false);
                written += 2;
            }
        }
        if (c.Arg(3) != 0) c.Write(c.Arg(3), (uint)written);
        return 1;
    }

    [VirtualApi("kernel32.dll", "ReadConsoleInputW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "ReadConsoleInputA", ApiCategory.Console)]
    private static ulong ReadConsoleInput(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        PumpKeys(console);
        var queue = KeysFor(console);
        var length = (int)Math.Min(c.Arg32(2), 64u);
        var written = 0;
        var synthetic = 0;
        var firstKey = 0;
        var address = c.Arg(1);
        while (written < length && console.TryDequeueKey(out var key))
        {
            c.Runtime.NoteUserInput();
            if (synthetic == 0) firstKey = key.VirtualKey;
            address += (ulong)WriteKeyRecord(c, address, key.VirtualKey, key.ScanCode, key.Character, key.ControlState, key.Down);
            written++;
            synthetic++;
        }
        while (written + 2 <= length && queue.Count != 0)
        {
            var ch = queue.Dequeue();
            address += (ulong)WriteKeyRecord(c, address, ch, true);
            address += (ulong)WriteKeyRecord(c, address, ch, false);
            written += 2;
        }
        if (synthetic != 0)
        {
            var seen = Interlocked.Increment(ref _syntheticKeyReads);
            if (seen <= 20)
                c.Runtime.Trace.Info($"console synthetic key record(s) consumed: count={synthetic}, firstVk=0x{firstKey:X2}, " +
                    $"pid={c.Process.Id}, #{seen}", c.Process.Id, c.Thread.Id);
        }
        if (written != 0) Note(c, $"{written} key record(s)");
        if (c.Arg(3) != 0) c.Write(c.Arg(3), (uint)written);
        return 1;
    }

    private static int _syntheticKeyReads;

    [VirtualApi("kernel32.dll", "ReadConsoleW", ApiCategory.Console)]
    [VirtualApi("kernel32.dll", "ReadConsoleA", ApiCategory.Console)]
    private static ulong ReadConsole(ApiCallContext c)
    {
        var console = GetConsole(c);
        if (console is null) return Fail(c, InvalidHandle);
        var unicode = c.Name.EndsWith('W');
        var capacity = (int)Math.Min(c.Arg32(2), 4096u);
        var address = c.Arg(1);
        var lineMode = c.Runtime.Installation is not null && !c.Process.Token.IsSystem;
        if (capacity != 0 && !c.Memory.IsWritable(address, (ulong)(capacity * (unicode ? 2 : 1))))
            return Fail(c, InvalidParameter);
        var consoleHandle = c.Arg(0);
        var conDrvBytes = Array.Empty<byte>();
        var hasConDrv = capacity != 0 && ConsoleOutputBridge.TryRead(c.Process, consoleHandle,
            capacity * (unicode ? 2 : 1), unicode, out conDrvBytes);
        if (!hasConDrv && capacity != 0 && c.TryGetFile(consoleHandle, out var inputFile) && inputFile is ConDrvFileObject conDrv)
        {
            var raw = new byte[capacity * (unicode ? 2 : 1)];
            var read = conDrv.ReadForHandle(consoleHandle, raw);
            conDrvBytes = raw.AsSpan(0, read).ToArray();
            hasConDrv = true;
        }
        if (hasConDrv)
        {
            if (conDrvBytes.Length > 0) c.WriteBytes(address, conDrvBytes);
            var conDrvChars = conDrvBytes.Length / (unicode ? 2 : 1);
            if (c.Arg(3) != 0) c.Write(c.Arg(3), (uint)conDrvChars);
            return 1;
        }
        if (capacity != 0) PumpKeys(console, lineMode ? c : null);
        var queue = KeysFor(console);
        var echo = lineMode ? new StringBuilder() : null;
        var written = 0;
        while (queue.Count != 0 && written < capacity)
        {
            var ch = queue.Dequeue();
            if (unicode)
            {
                c.Write(address + (ulong)(written * 2), (ushort)ch);
            }
            else
            {
                c.Write(address + (ulong)written, (byte)(ch < 0x80 ? ch : '?'));
            }
            written++;
            echo?.Append(ch);
            if (lineMode && ch == '\n') break;
        }
        if (echo is { Length: > 0 }) console.Write(echo.ToString());
        if (c.Arg(3) != 0) c.Write(c.Arg(3), (uint)written);
        return 1;
    }

    [VirtualApi("kernel32.dll", "FlushConsoleInputBuffer", ApiCategory.Console)]
    private static ulong FlushConsoleInputBuffer(ApiCallContext c)
    {
        if (GetConsole(c) is not { } console) return Fail(c, InvalidHandle);
        PendingKeys.Remove(console);
        console.ClearKeys();
        Span<byte> bytes = stackalloc byte[256];
        while (console.TryReadTextInput(bytes, out var count) && count > 0) { }
        return 1;
    }

    /// <summary>Appends bytes to the session console, or to the process's own console stream.</summary>
    private static bool Emit(ApiCallContext c, ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length == 0) return true;
        var handle = c.Arg(0);
        if (c.TryGetFile(handle, out var consoleFile) && consoleFile is ConDrvFileObject conDrv)
        {
            conDrv.WriteForHandle(handle, bytes);
            return true;
        }
        if (ConsoleOutputBridge.TryWrite(c.Process, handle, bytes)) return true;
        var console = GetConsole(c);
        if (console is not null)
        {
            console.Write(bytes);
            return true;
        }
        if (!IsConsoleHandle(c, 0, out var file) || file is not { CanWrite: true } ||
            file is not (ConsoleFileObject or ConDrvFileObject)) return false;
        try
        {
            file.Write(bytes.ToArray());
            file.Flush();
            return true;
        }
        catch { return false; }
    }

    private static ulong Fail(ApiCallContext c, uint error) { c.SetLastError((int)error); return 0; }

    /// <summary>COORD is packed into one register: low word = X, high word = Y.</summary>
    private static (int X, int Y) SplitCoord(ulong packed) =>
        ((int)(packed & 0xFFFF), (int)((packed >> 16) & 0xFFFF));

    private static readonly object TraceGate = new();
    private static readonly Dictionary<string, int> TraceCounts = [];

    /// <summary>First few calls of each console API per process, so the log shows the TUI's path.</summary>
    private static void Note(ApiCallContext c, string detail)
    {
        var key = $"{c.Process.Id}|{c.Name}";
        int count;
        lock (TraceGate)
        {
            TraceCounts.TryGetValue(key, out count);
            TraceCounts[key] = ++count;
        }
        if (count > 3 && !VerboseConsoleTrace) return;
        c.Runtime.Trace.Info($"console {c.Name}({detail}) -> pid={c.Process.Id}, #{count}", c.Process.Id, c.Thread.Id);
    }
}
