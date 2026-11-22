using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Netlogon is an in-process client of the LSA server on Windows: it is loaded into lsass.exe
/// and calls the LsaI*/Lsar* internals exported by LSASRV.dll directly.  The simulated Netlogon
/// service host maps a guest copy of LSASRV.dll instead, so those entry points would walk LSA
/// state that only <c>LsapInitLsa</c> (run by the real lsass main) initializes, and fault on its
/// empty lists.  The entry points that netlogon needs during service startup are therefore served
/// by the runtime: policy queries go to the account-backed store in <see cref="LsaPolicyApis"/>,
/// notification registration is accepted but never fires, and the free helpers release the
/// runtime's own policy allocations.
/// </summary>
public static class LsaServerApis
{
    // LsaIRegisterPolicyChangeNotificationCallback(Callback, CallbackClass, Context)
    [VirtualApi("LSASRV.dll", "LsaIRegisterPolicyChangeNotificationCallback", ApiCategory.Security)]
    private static ulong RegisterPolicyChangeNotification(ApiCallContext c)
    {
        c.Runtime.Trace.Info($"LsaIRegisterPolicyChangeNotificationCallback: callback=0x{c.Arg(0):X}, class={c.Arg32(1)}, context=0x{c.Arg(2):X}",
            c.Process.Id, c.Thread.Id);
        // The LSA notification lists live in the LSA database; they are not initialized in a
        // non-lsass host.  Netlogon only needs the registration to be accepted.
        return NtStatus.Success;
    }

    [VirtualApi("LSASRV.dll", "LsaIUnregisterAllPolicyChangeNotificationCallback", ApiCategory.Security)]
    private static ulong UnregisterAllPolicyChangeNotifications(ApiCallContext c) => NtStatus.Success;

    // LsaINotifyNetlogonParametersChangeW(): the LSA side normally invokes netlogon's registered
    // callback so it re-reads its parameters.  Netlogon has just read them itself at startup.
    [VirtualApi("LSASRV.dll", "LsaINotifyNetlogonParametersChangeW", ApiCategory.Security)]
    private static ulong NotifyNetlogonParametersChange(ApiCallContext c)
    {
        c.Runtime.Trace.Info("LsaINotifyNetlogonParametersChangeW", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    // LsaIFree_LSAPR_POLICY_INFORMATION(InformationClass, Buffer)
    [VirtualApi("LSASRV.dll", "LsaIFree_LSAPR_POLICY_INFORMATION", ApiCategory.Security)]
    private static ulong FreePolicyInformation(ApiCallContext c)
    {
        var buffer = c.Arg(1);
        if (buffer != 0) LsaPolicyApis.FreeMemory(c, buffer);
        return NtStatus.Success;
    }
}
