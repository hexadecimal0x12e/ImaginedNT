using ImaginedNT.FullTrustApp.Hosting;
using ImaginedNT.Core.Diagnostics;
using Microsoft.UI.Xaml.Controls;

namespace ImaginedNT.FullTrustApp.Pages;

public sealed partial class EtwEventsPage : Page
{
    private readonly HashSet<(long Ticks, Guid Provider, int Process, int Thread, ushort Event)> _loggedMessages = new();

    public EtwEventsPage() => InitializeComponent();

    internal void Refresh()
    {
        var recorder = AppRuntime.Session?.Runtime.Etw;
        if (recorder is null)
        {
            SessionSummary.Text = "ETW 尚未启动";
            ProviderSummary.Text = "";
            PageRows.Set(EventList, []);
            return;
        }

        var sessions = recorder.SnapshotSessions();
        var providers = recorder.SnapshotProviders();
        var events = recorder.SnapshotEvents();
        SessionSummary.Text = string.Join("　·　", sessions.Select(s =>
            $"{s.Name} · 0x{s.Handle:X} ({(s.IsActive ? "运行中" : "已停止")}, {s.EventsWritten} 个事件)"));
        ProviderSummary.Text = $"已注册 provider：{providers.Count}　·　事件数：{events.Count}";
        PageRows.Set(EventList, events.Reverse().Select(e =>
        {
            var localized = EtwEventMessageFormatter.Format(e, out var information);
            if (localized is not null && _loggedMessages.Add((e.Timestamp.Ticks, e.ProviderId, e.ProcessId, e.ThreadId, e.EventId)))
            {
                var log = $"ETW localized event [{e.ProviderId:B}/{e.EventId}] p{e.ProcessId}:t{e.ThreadId}: {localized}";
                AppRuntime.Log.Info(log);
                AppRuntime.Session?.Runtime.Trace.Emit(TraceKind.Api, log, e.ProcessId, e.ThreadId);
            }
            var payload = localized;
            if (payload is null)
            {
                var message = information ?? DecodeMessage(e.Payload);
                payload = $"无法找到来自源 {EtwEventMessageFormatter.GetProviderName(e.ProviderId)} 的事件 ID {e.EventId} 的描述。" +
                    "\n\n事件中包含以下信息：\n" + (message.Length == 0 ? (e.Payload.Length == 0 ? "（无事件数据）" : Convert.ToHexString(e.Payload)) : message) +
                    (message.Length == 0 || e.Payload.Length == 0 ? "" : $"\n\n原始数据：{Convert.ToHexString(e.Payload)}");
            }
            var activity = e.ActivityId == Guid.Empty ? "" : $" activity={e.ActivityId:B}";
            return $"{e.Timestamp:HH:mm:ss.fff} [{e.ProviderId:B}] ID={e.EventId} Level={e.Level} " +
                $"p{e.ProcessId}:t{e.ThreadId}{activity} {payload}";
        }));
    }

    private static string DecodeMessage(byte[] payload)
    {
        if (payload.Length == 0) return "";
        if (payload.Length >= 2 && payload.Length % 2 == 0)
        {
            var wide = System.Text.Encoding.Unicode.GetString(payload).TrimEnd('\0');
            if (payload.Where((_, i) => (i & 1) == 1).Count(b => b == 0) >= payload.Length / 4 && IsReadable(wide))
                return wide.Replace("\0", " ").Trim();
        }

        try
        {
            var text = new System.Text.UTF8Encoding(false, true).GetString(payload).TrimEnd('\0');
            return IsReadable(text) ? text.Replace("\0", " ").Trim() : "";
        }
        catch (System.Text.DecoderFallbackException)
        {
            return "";
        }
    }

    private static bool IsReadable(string text) => text.Length > 0 && text.Any(char.IsLetterOrDigit) &&
        text.All(c => !char.IsControl(c) || c is '\r' or '\n' or '\t');
}
