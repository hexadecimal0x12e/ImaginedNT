using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Diagnostics;

namespace ImaginedNT.Core.Runtime;

public static class FunctionTableApis
{
    private sealed class Tables
    {
        public readonly HashSet<ulong> Entries = new();
        public readonly Dictionary<ulong, uint> Growable = new();
    }

    private static readonly ConditionalWeakTable<ImaginedProcess, Tables> Processes = new();

    private static Tables GetTables(ApiCallContext c) => Processes.GetValue(c.Process, p =>
    {
        var tables = new Tables();
        p.Disposing += () =>
        {
            lock (tables)
            {
                foreach (var entry in tables.Entries)
                    if (!HostDeleteFunctionTable((nint)entry))
                        p.Trace.Warn($"Could not unregister dynamic function table 0x{entry:X}", p.Id);
                tables.Entries.Clear();
                foreach (var entry in tables.Growable.Keys) HostDeleteGrowableFunctionTable((nint)entry);
                tables.Growable.Clear();
            }
        };
        return tables;
    });

    [VirtualApi("ntdll.dll", "RtlAddFunctionTable", ApiCategory.System, "kernel32!RtlAddFunctionTable")]
    private static ulong AddFunctionTable(ApiCallContext c)
    {
        if (c.Arg32(1) == 0 || !c.Memory.IsReadable(c.Arg(0), (ulong)c.Arg32(1) * 12)) return 0;
        var tables = GetTables(c);
        lock (tables)
        {
            if (tables.Entries.Contains(c.Arg(0))) return 0;
            if (!HostAddFunctionTable((nint)c.Arg(0), c.Arg32(1), c.Arg(2))) return 0;
            tables.Entries.Add(c.Arg(0));
            return 1;
        }
    }

    [VirtualApi("ntdll.dll", "RtlInstallFunctionTableCallback", ApiCategory.System, "kernel32!RtlInstallFunctionTableCallback")]
    private static ulong InstallFunctionTableCallback(ApiCallContext c)
    {
        if ((c.Arg(0) & 3) != 3 || c.Arg32(2) == 0 || c.Arg(1) > ulong.MaxValue - c.Arg32(2) ||
            !c.Memory.IsReadable(c.Arg(3), 1)) return 0;
        if (c.Arg(5) != 0 && !c.Memory.IsReadable(c.Arg(5), 2)) return 0;
        var tables = GetTables(c);
        lock (tables)
        {
            if (tables.Entries.Contains(c.Arg(0))) return 0;
            if (!HostInstallFunctionTableCallback(c.Arg(0), c.Arg(1), c.Arg32(2),
                (nint)c.Arg(3), (nint)c.Arg(4), (nint)c.Arg(5))) return 0;
            tables.Entries.Add(c.Arg(0));
            return 1;
        }
    }

    [VirtualApi("ntdll.dll", "RtlDeleteFunctionTable", ApiCategory.System, "kernel32!RtlDeleteFunctionTable")]
    private static ulong DeleteFunctionTable(ApiCallContext c)
    {
        var tables = GetTables(c);
        lock (tables)
        {
            if (!tables.Entries.Contains(c.Arg(0)) || !HostDeleteFunctionTable((nint)c.Arg(0))) return 0;
            tables.Entries.Remove(c.Arg(0));
            return 1;
        }
    }

    [VirtualApi("ntdll.dll", "RtlAddGrowableFunctionTable", ApiCategory.System)]
    private static ulong AddGrowableFunctionTable(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8) || c.Arg32(2) > c.Arg32(3) || c.Arg(4) >= c.Arg(5) ||
            !c.Memory.IsReadable(c.Arg(1), (ulong)c.Arg32(3) * 12)) return 0xC000000D;
        c.Write(c.Arg(0), 0UL);
        var tables = GetTables(c);
        lock (tables)
        {
            var status = HostAddGrowableFunctionTable(out var handle, (nint)c.Arg(1), c.Arg32(2), c.Arg32(3), c.Arg(4), c.Arg(5));
            if (status != 0)
            {
                c.Runtime.Trace.Warn($"RtlAddGrowableFunctionTable failed: status=0x{status:X8}", c.Process.Id, c.Thread.Id);
                return status;
            }
            tables.Growable.Add((ulong)handle, c.Arg32(3));
            c.Write(c.Arg(0), (ulong)handle);
            return 0;
        }
    }

    [VirtualApi("ntdll.dll", "RtlGrowFunctionTable", ApiCategory.System)]
    private static ulong GrowFunctionTable(ApiCallContext c)
    {
        var tables = GetTables(c);
        lock (tables)
            if (tables.Growable.TryGetValue(c.Arg(0), out var maximum) && c.Arg32(1) <= maximum)
                HostGrowFunctionTable((nint)c.Arg(0), c.Arg32(1));
        return 0;
    }

    [VirtualApi("ntdll.dll", "RtlDeleteGrowableFunctionTable", ApiCategory.System)]
    private static ulong DeleteGrowableFunctionTable(ApiCallContext c)
    {
        var tables = GetTables(c);
        lock (tables)
            if (tables.Growable.Remove(c.Arg(0))) HostDeleteGrowableFunctionTable((nint)c.Arg(0));
        return 0;
    }

    [DllImport("ntdll.dll", EntryPoint = "RtlAddGrowableFunctionTable", ExactSpelling = true)]
    private static extern uint HostAddGrowableFunctionTable(out nint handle, nint table, uint count, uint maximum, ulong rangeBase, ulong rangeEnd);

    [DllImport("ntdll.dll", EntryPoint = "RtlGrowFunctionTable", ExactSpelling = true)]
    private static extern void HostGrowFunctionTable(nint handle, uint count);

    [DllImport("ntdll.dll", EntryPoint = "RtlDeleteGrowableFunctionTable", ExactSpelling = true)]
    private static extern void HostDeleteGrowableFunctionTable(nint handle);

    [VirtualApi("ntdll.dll", "RtlLookupFunctionEntry", ApiCategory.System, "kernel32!RtlLookupFunctionEntry")]
    private static ulong LookupFunctionEntry(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(1), 8)) return 0;
        var entry = HostLookupFunctionEntry(c.Arg(0), out var imageBase, 0);
        c.Write(c.Arg(1), imageBase);
        return (ulong)entry;
    }

    [DllImport("ntdll.dll", EntryPoint = "RtlLookupFunctionEntry", ExactSpelling = true)]
    private static extern nint HostLookupFunctionEntry(ulong controlPc, out ulong imageBase, nint historyTable);

    [DllImport("ntdll.dll", EntryPoint = "RtlAddFunctionTable", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool HostAddFunctionTable(nint table, uint count, ulong imageBase);

    [DllImport("ntdll.dll", EntryPoint = "RtlInstallFunctionTableCallback", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool HostInstallFunctionTableCallback(ulong identifier, ulong imageBase, uint length,
        nint callback, nint context, nint outOfProcessCallbackDll);

    [DllImport("ntdll.dll", EntryPoint = "RtlDeleteFunctionTable", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.U1)]
    private static extern bool HostDeleteFunctionTable(nint table);
}
