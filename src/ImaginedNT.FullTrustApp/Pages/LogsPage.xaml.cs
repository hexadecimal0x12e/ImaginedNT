using ImaginedNT.FullTrustApp.Hosting;
using Microsoft.UI.Xaml.Controls;

namespace ImaginedNT.FullTrustApp.Pages;

public sealed partial class LogsPage : Page
{
    public LogsPage() => InitializeComponent();

    internal void Refresh() => PageRows.Set(LogList,
        (AppRuntime.Session?.Runtime.Trace.Snapshot() ?? []).Concat(AppRuntime.Log.Snapshot())
            .OrderBy(e => e.Timestamp).TakeLast(300)
            .Select(e => e.ProcessId != 0 
                ? $"{e.Timestamp:HH:mm:ss.fff} [{e.Kind}] {Path.GetFileName(AppRuntime.Session?.Runtime.GetProcessById(e.ProcessId)?.ImagePath) ?? "Unknown"}({((AppRuntime.Session?.Runtime.GetProcessById(e.ProcessId)?.IsImaginedProcess ?? false) ? "Imagined " : "")}{e.ProcessId}):t{e.ThreadId} {e.Message}"
                : $"{e.Timestamp:HH:mm:ss.fff} Runtime: [{e.Kind}] {e.Message}"));
}
