using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Minimal no-op WinRT objects.  The simulated image cannot provide the AppX-backed logon classes,
/// and logoncontroller treats a failed activation of
/// <c>Windows.Internal.UI.Logon.Controller.FirstSignInAnimation</c> as fatal for the whole credential
/// request (<c>CLogonController::_EnsureFSIA</c> returns the activation HRESULT), which aborts the
/// logon UI before it is ever shown.  The first sign-in animation is cosmetic, so activation is
/// answered with a stub whose methods all succeed.
///
/// The stub is a hand-built COM object: one native vtable whose slots point at
/// <see cref="UnmanagedCallersOnlyAttribute"/> callbacks, so the guest (running in this process) can
/// call it through the usual COM ABI.
/// </summary>
internal static unsafe class WinRtNoOpClass
{
    private const int VtableSlots = 24;
    private const int Succeeded = 0;
    private const int NoInterface = unchecked((int)0x80004002);

    private static readonly object Gate = new();
    private static IntPtr _instance;
    private static IntPtr _factory;

    /// <summary>A minimal <c>IInspectable</c> stand-in for the requested class.</summary>
    internal static IntPtr Instance
    {
        get
        {
            lock (Gate) return _instance != 0 ? _instance : _instance = Create(activationFactory: false);
        }
    }

    /// <summary>An <c>IActivationFactory</c> whose <c>ActivateInstance</c> hands out <see cref="Instance"/>.</summary>
    internal static IntPtr ActivationFactory
    {
        get
        {
            lock (Gate) return _factory != 0 ? _factory : _factory = Create(activationFactory: true);
        }
    }

    private static IntPtr Create(bool activationFactory)
    {
        var vtable = Marshal.AllocHGlobal(VtableSlots * IntPtr.Size);
        for (var slot = 0; slot < VtableSlots; slot++)
        {
            var entry = slot switch
            {
                0 => (IntPtr)(delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)&QueryInterface,
                1 => (IntPtr)(delegate* unmanaged<IntPtr, uint>)&AddRef,
                2 => (IntPtr)(delegate* unmanaged<IntPtr, uint>)&Release,
                3 => (IntPtr)(delegate* unmanaged<IntPtr, uint*, Guid**, int>)&GetIids,
                4 => (IntPtr)(delegate* unmanaged<IntPtr, IntPtr*, int>)&GetRuntimeClassName,
                5 => (IntPtr)(delegate* unmanaged<IntPtr, int*, int>)&GetTrustLevel,
                6 when activationFactory => (IntPtr)(delegate* unmanaged<IntPtr, IntPtr*, int>)&ActivateInstance,
                _ => (IntPtr)(delegate* unmanaged<IntPtr, int>)&NoOp
            };
            Marshal.WriteIntPtr(vtable, slot * IntPtr.Size, entry);
        }

        var obj = Marshal.AllocHGlobal(2 * IntPtr.Size);
        Marshal.WriteIntPtr(obj, 0, vtable);
        Marshal.WriteIntPtr(obj, IntPtr.Size, 1); // reference count
        return obj;
    }

    [UnmanagedCallersOnly]
    private static int QueryInterface(IntPtr self, Guid* interfaceId, IntPtr* result)
    {
        // The stub answers every interface: the controller asks for IInspectable and then for the
        // interface it wants, and this object has no state to distinguish them.
        if (result == null) return NoInterface;
        *result = self;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static uint AddRef(IntPtr self)
    {
        var count = (uint)(Marshal.ReadInt32(self, IntPtr.Size) + 1);
        Marshal.WriteInt32(self, IntPtr.Size, (int)count);
        return count;
    }

    [UnmanagedCallersOnly]
    private static uint Release(IntPtr self)
    {
        var count = (uint)(Marshal.ReadInt32(self, IntPtr.Size) - 1);
        Marshal.WriteInt32(self, IntPtr.Size, (int)count);
        return count;
    }

    [UnmanagedCallersOnly]
    private static int GetIids(IntPtr self, uint* count, Guid** iids)
    {
        if (count != null) *count = 0;
        if (iids != null) *iids = null;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static int GetRuntimeClassName(IntPtr self, IntPtr* name)
    {
        if (name != null) *name = 0;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static int GetTrustLevel(IntPtr self, int* level)
    {
        if (level != null) *level = 0;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static int ActivateInstance(IntPtr self, IntPtr* instance)
    {
        if (instance == null) return NoInterface;
        *instance = Instance;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static int NoOp(IntPtr self) => Succeeded;
}
