using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Com;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Apis.Com;

/// <summary>
/// <c>RoGetAgileReference</c> for objects that live in this process.
///
/// Real combase answers this call by putting the object into a global interface table entry and
/// marshaling it with RPC. In this runtime the guest runs the real combase code, but there is no
/// RPC endpoint behind the GIT, so combase fails with <c>RPC_S_UNKNOWN_IF</c> (0x800706B5).
///
/// That single failure is enough to break the whole logon path: WRL's
/// <c>GitPtrSupportsAgile&lt;T&gt;::Initialize</c> calls <c>RoGetAgileReference</c> from
/// <c>put_Completed</c> on the async action handed out by
/// <c>CCredProvDataModel::ResetAsync</c>; the HRESULT propagates to
/// <c>LogonViewManager::StartCredProvsIfNecessary</c>, which completes the credential request with
/// <c>E_UNEXPECTED</c> and leaves the data model stuck in its "initializing" state — winlogon then
/// cancels the logon UI and retries forever.
///
/// The runtime keeps every guest COM object in one address space, so no marshaling is needed: the
/// agile reference is a tiny COM object whose <c>Resolve</c> just calls the wrapped object's
/// <c>QueryInterface</c>.
/// </summary>
public static class AgileReferenceApis
{
    [VirtualApi("combase.dll", "RoGetAgileReference", ApiCategory.Com,
        "api-ms-win-core-com-l1-1-1.dll!RoGetAgileReference",
        "api-ms-win-core-com-l1-0.dll!RoGetAgileReference",
        "ole32.dll!RoGetAgileReference")]
    private static ulong GetAgileReference(ApiCallContext context)
    {
        // HRESULT RoGetAgileReference(AgileReferenceOptions options, REFIID riid, IUnknown *punk,
        //                             IAgileReference **ppAgileReference)
        var output = context.Arg(3);
        if (output == 0) return ComHResult.AsReturnValue(ComHResult.E_POINTER);
        var target = context.Arg(2);
        if (target == 0)
        {
            try { context.Memory.Write(output, 0UL); } catch { return ComHResult.AsReturnValue(ComHResult.E_POINTER); }
            return ComHResult.AsReturnValue(ComHResult.E_INVALIDARG);
        }

        // Resolve the wrapped object's IUnknown slots now: the reference must survive on threads
        // that only see the agile reference later, and the callback has no process to read them.
        ulong vtable, queryInterface, addRef, release;
        try
        {
            vtable = context.Memory.Read<ulong>(target);
            queryInterface = context.Memory.Read<ulong>(vtable);
            addRef = context.Memory.Read<ulong>(vtable + sizeof(ulong));
            release = context.Memory.Read<ulong>(vtable + 2 * sizeof(ulong));
        }
        catch
        {
            return ComHResult.AsReturnValue(ComHResult.E_INVALIDARG);
        }
        if (queryInterface == 0 || addRef == 0 || release == 0)
            return ComHResult.AsReturnValue(ComHResult.E_INVALIDARG);

        var agile = AgileReferenceObject.Create(target, queryInterface, addRef, release);
        try { context.Memory.Write(output, (ulong)agile); }
        catch { return ComHResult.AsReturnValue(ComHResult.E_POINTER); }
        AgileReferenceObject.NoteCall(context, target, agile);
        return ComHResult.AsReturnValue(ComHResult.S_OK);
    }
}

/// <summary>
/// Hand-built <c>IAgileReference</c> ({C03F6A43-65A4-9818-987E-E0B810D2A6F2}) for one guest object.
/// The object is reference counted, keeps one reference on the wrapped interface, and resolves by
/// calling that interface's <c>QueryInterface</c>.
/// </summary>
internal static unsafe class AgileReferenceObject
{
    private const int Succeeded = 0;
    private const int E_NOINTERFACE = unchecked((int)0x80004002);
    private const int E_POINTER = unchecked((int)0x80004003);
    private const int E_INVALIDARG = unchecked((int)0x80070057);
    private const int E_FAIL = unchecked((int)0x80004005);

    private static readonly Guid IUnknownIid = new("00000000-0000-0000-C000-000000000046");
    private static readonly Guid AgileReferenceIid = new("C03F6A43-65A4-9818-987E-E0B810D2A6F2");

    private const int TargetOffset = 2 * sizeof(ulong);
    private const int QueryInterfaceOffset = TargetOffset + sizeof(ulong);
    private const int AddRefOffset = QueryInterfaceOffset + sizeof(ulong);
    private const int ReleaseOffset = AddRefOffset + sizeof(ulong);
    private const int ObjectSize = ReleaseOffset + sizeof(ulong);

    private static long _calls;

    internal static IntPtr Create(ulong target, ulong queryInterface, ulong addRef, ulong release)
    {
        var vtable = Marshal.AllocHGlobal(4 * IntPtr.Size);
        Marshal.WriteIntPtr(vtable, 0, (IntPtr)(delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)&QueryInterface);
        Marshal.WriteIntPtr(vtable, IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, uint>)&AddRef);
        Marshal.WriteIntPtr(vtable, 2 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, uint>)&Release);
        Marshal.WriteIntPtr(vtable, 3 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)&Resolve);

        var self = Marshal.AllocHGlobal(ObjectSize);
        Marshal.WriteIntPtr(self, 0, vtable);
        Marshal.WriteInt32(self, IntPtr.Size, 1);
        Marshal.WriteInt64(self, TargetOffset, (long)target);
        Marshal.WriteInt64(self, QueryInterfaceOffset, (long)queryInterface);
        Marshal.WriteInt64(self, AddRefOffset, (long)addRef);
        Marshal.WriteInt64(self, ReleaseOffset, (long)release);

        // The agile reference owns one reference on the wrapped interface, so resolving later is
        // valid even when the original holder has already released it.
        ((delegate* unmanaged<IntPtr, uint>)(nint)addRef)((IntPtr)(long)target);
        return self;
    }

    internal static void NoteCall(ApiCallContext context, ulong target, IntPtr agile)
    {
        var count = Interlocked.Increment(ref _calls);
        if (count > 8 && count % 64 != 0) return;
        context.Runtime.Trace.Info(
            $"RoGetAgileReference: object=0x{target:X16} -> agile=0x{(ulong)agile:X16} (calls={count})",
            context.Process.Id, context.Thread.Id);
    }

    [UnmanagedCallersOnly]
    private static int QueryInterface(IntPtr self, Guid* interfaceId, IntPtr* result)
    {
        if (result == null) return E_POINTER;
        *result = IntPtr.Zero;
        if (interfaceId == null) return E_INVALIDARG;
        if (*interfaceId != IUnknownIid && *interfaceId != AgileReferenceIid) return E_NOINTERFACE;
        Interlocked.Increment(ref *(int*)((byte*)self + IntPtr.Size));
        *result = self;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static uint AddRef(IntPtr self) =>
        (uint)Interlocked.Increment(ref *(int*)((byte*)self + IntPtr.Size));

    [UnmanagedCallersOnly]
    private static uint Release(IntPtr self)
    {
        var count = Interlocked.Decrement(ref *(int*)((byte*)self + IntPtr.Size));
        if (count == 0)
        {
            var target = Marshal.ReadIntPtr(self, TargetOffset);
            var release = Marshal.ReadInt64(self, ReleaseOffset);
            if (target != IntPtr.Zero && release != 0)
                ((delegate* unmanaged<IntPtr, uint>)(nint)release)(target);
            var vtable = Marshal.ReadIntPtr(self, 0);
            Marshal.FreeHGlobal(vtable);
            Marshal.FreeHGlobal(self);
        }
        return (uint)count;
    }

    [UnmanagedCallersOnly]
    private static int Resolve(IntPtr self, Guid* interfaceId, IntPtr* result)
    {
        if (result == null) return E_POINTER;
        *result = IntPtr.Zero;
        if (interfaceId == null) return E_INVALIDARG;
        var target = Marshal.ReadIntPtr(self, TargetOffset);
        var queryInterface = Marshal.ReadInt64(self, QueryInterfaceOffset);
        if (target == IntPtr.Zero || queryInterface == 0) return E_FAIL;
        return ((delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)(nint)queryInterface)(target, interfaceId, result);
    }
}
