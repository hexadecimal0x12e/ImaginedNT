namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Reads winlogon's progress globals while tracing.  Lives outside the virtual-API classes because
/// every method of an API class has to be a <c>[VirtualApi]</c> handler returning <c>ulong</c>.
///
/// <c>g_WinlogonStage</c> decides which cleanup steps WinMain performs on exit (8 = CleanupData,
/// 0x16 = WluiShutdown, 0x1A = ToUninitialize, 0x1C = set when StateMachineRun returned success), so
/// it names the phase the logon flow had reached when the session ended.
/// </summary>
internal static class WinlogonStageProbe
{
    internal static string Describe(ApiCallContext c)
    {
        if (!Path.GetFileName(c.Process.ImagePath).Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase)) return string.Empty;
        if (c.Process.Image is not { } image) return string.Empty;
        try
        {
            return $"stage=0x{c.Process.Memory.Read<uint>(image.BaseAddress + 0xD0578):X}, " +
                   $"stage2=0x{c.Process.Memory.Read<uint>(image.BaseAddress + 0xD057C):X}, " +
                   $"context=0x{c.Process.Memory.Read<ulong>(image.BaseAddress + 0xD0FE0):X}, ";
        }
        catch
        {
            return string.Empty;
        }
    }

    /// <summary>
    /// Snapshots winlogon's <c>WlStateMachine</c> history ring.  <c>[winlogon+0xD0CC0]</c> is the state
    /// machine, <c>+0x9C</c> its ring cursor, and the ring lives at the object start: entry <c>k</c> is
    /// twelve bytes <c>{signal, nextState, pad}</c>.  <c>StateMachineRun</c> records the transition for
    /// cursor <c>c</c> in entry <c>c+5</c> (signal at 0x9AC3 through <c>12*(c+5)</c>, next state at
    /// 0x9AA4 through <c>0x40+12*c</c>) and then bumps the cursor, so entry <c>cursor-1+5</c> is the
    /// newest step.  Entries are printed oldest first with <c>*</c> marking the newest one.
    /// </summary>
    internal static string DescribeStateMachine(ApiCallContext c)
    {
        if (!Path.GetFileName(c.Process.ImagePath).Equals("winlogon.exe", StringComparison.OrdinalIgnoreCase)) return string.Empty;
        if (c.Process.Image is not { } image) return string.Empty;
        try
        {
            var machine = c.Process.Memory.Read<ulong>(image.BaseAddress + 0xD0CC0);
            if (machine == 0) return "sm=none";
            var cursor = c.Process.Memory.Read<uint>(machine + 0x9C);
            if (cursor > 8) return $"sm=idx{cursor}";
            var builder = new System.Text.StringBuilder($"sm=idx{cursor}");
            for (var slot = 0; slot < 8; slot++)
            {
                var entry = machine + (ulong)((slot + 5) * 12);
                var signal = c.Process.Memory.Read<uint>(entry);
                var next = c.Process.Memory.Read<uint>(entry + 4);
                if (signal == 0 && next == 0) continue;
                var newest = cursor != 0 && slot == cursor - 1;
                builder.Append(newest ? " *" : " ").Append($"{slot}:{signal}>{next}");
                if (newest) builder.Append('(').Append(SignalName(c, image.BaseAddress, signal)).Append(')');
            }
            return builder.ToString();
        }
        catch
        {
            return string.Empty;
        }
    }

    private static string SignalName(ApiCallContext c, ulong baseAddress, uint signal)
    {
        // g_rpWLGeneric_Signals at winlogon+0xCB500: 0x2F pointers to {wchar_t *name; flags}.
        if (signal >= 0x2F) return "?";
        try
        {
            var table = baseAddress + 0xCB500;
            var entry = c.Process.Memory.Read<ulong>(table + signal * 8);
            if (entry == 0) return "?";
            var name = c.Process.Memory.Read<ulong>(entry);
            return name == 0 ? "?" : c.Memory.ReadUnicodeString(name);
        }
        catch
        {
            return "?";
        }
    }
}
