using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ConsoleControlApis
{
    [VirtualApi("kernel32.dll", "SetConsoleCtrlHandler", ApiCategory.Console, "kernelbase!SetConsoleCtrlHandler")]
    private static ulong SetControlHandler(ApiCallContext c)
    {
        lock (c.Process.LifecycleGate)
        {
            if (c.Process.IsTerminating) return BoolResult(c, false, Win32Error.AccessDenied);
            if (c.Arg(0) == 0) c.Process.IgnoreControlC = c.ArgBool(1);
            else if (c.ArgBool(1)) c.Process.ConsoleControlHandlers.Add(c.Arg(0));
            else
            {
                var index = c.Process.ConsoleControlHandlers.LastIndexOf(c.Arg(0));
                if (index < 0) return BoolResult(c, false, Win32Error.InvalidParameter);
                c.Process.ConsoleControlHandlers.RemoveAt(index);
            }
            return 1;
        }
    }
}
