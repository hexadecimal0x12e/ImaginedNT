namespace ImaginedNT.AppShared.Gui;

public readonly record struct MessageBoxButton(string Text, uint Result);

public sealed class MessageBoxRequest
{
    private readonly TaskCompletionSource<uint> _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public MessageBoxRequest(int processId, int threadId, ulong owner, string text, string caption, uint style,
        ImaginedNT.Core.Runtime.DesktopObject desktop, IReadOnlyList<MessageBoxButton>? buttons = null)
    {
        ProcessId = processId;
        ThreadId = threadId;
        Owner = owner;
        Text = text;
        Caption = caption;
        Style = style;
        Desktop = desktop;
        Buttons = buttons is { Count: > 0 } ? buttons.ToArray() : GetButtons(style);
        DefaultButtonIndex = Math.Clamp((int)((style & 0x300) >> 8), 0, Buttons.Count - 1);
        EscapeResult = Buttons.Any(button => button.Result == GetEscapeResult(style & 0xF))
            ? GetEscapeResult(style & 0xF) : Buttons[DefaultButtonIndex].Result;
    }

    public int ProcessId { get; }
    public int ThreadId { get; }
    public ulong Owner { get; }
    public string Text { get; }
    public string Caption { get; }
    public uint Style { get; }
    public ImaginedNT.Core.Runtime.DesktopObject Desktop { get; }
    public IReadOnlyList<MessageBoxButton> Buttons { get; }
    public int DefaultButtonIndex { get; }
    public uint EscapeResult { get; }
    public Task<uint> Completion => _completion.Task;

    public string? IconGlyph => (Style & 0xF0) switch
    {
        0x10 => "×",
        0x20 => "?",
        0x30 => "!",
        0x40 => "i",
        _ => null
    };

    public uint IconColorArgb => (Style & 0xF0) switch
    {
        0x10 => 0xFFE74856,
        0x20 or 0x40 => 0xFF0078D4,
        0x30 => 0xFFFFB900,
        _ => 0
    };

    public bool TryComplete(uint result) => Buttons.Any(button => button.Result == result) && _completion.TrySetResult(result);

    public bool TryCancel() => TryComplete(EscapeResult);

    private static IReadOnlyList<MessageBoxButton> GetButtons(uint style) => (style & 0xF) switch
    {
        1 => [new("确定", 1), new("取消", 2)],
        2 => [new("中止", 3), new("重试", 4), new("忽略", 5)],
        3 => [new("是", 6), new("否", 7), new("取消", 2)],
        4 => [new("是", 6), new("否", 7)],
        5 => [new("重试", 4), new("取消", 2)],
        6 => [new("取消", 2), new("再试一次", 10), new("继续", 11)],
        _ => [new("确定", 1)]
    };

    private static uint GetEscapeResult(uint buttonType) => buttonType switch
    {
        1 or 3 or 5 or 6 => 2,
        4 => 7,
        2 => 3,
        _ => 1
    };
}
