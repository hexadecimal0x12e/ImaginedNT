namespace ImaginedNT.Core.Runtime;

/// <summary>
/// <c>cflapi.dll</c> credential-framework scenario helpers.
///
/// credprovs calls <c>CflClearScenarioData(REFGUID)</c> while composing the password field strings
/// (it clears the "PIN reset / SSPR" scenario marker for its own CLSID before showing the field).
/// The API is part of the host credential-framework library and has no state of its own in this
/// runtime, so clearing a scenario is a successful no-op.
/// </summary>
public static class CflApis
{
    [VirtualApi("cflapi.dll", "CflClearScenarioData", ApiCategory.System,
        "ext-ms-win-security-cfl-l1-1-0.dll!CflClearScenarioData",
        "kernelbase.dll!CflClearScenarioData")]
    private static ulong ClearScenarioData(ApiCallContext context)
    {
        context.Runtime.Trace.Info(
            $"CflClearScenarioData: scenario={context.Read<Guid>(context.Arg(0))} -> S_OK",
            context.Process.Id, context.Thread.Id);
        return 0; // S_OK
    }
}
