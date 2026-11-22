using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ImaginedNT.Core.Com;
using ImaginedNT.Core.Runtime;

namespace ImaginedNT.Apis.Com;

/// <summary>
/// <c>CoCreateFreeThreadedMarshaler</c> for objects that live in this process.
///
/// The guest runs the real combase, whose free-threaded marshaler is a host object that marshals
/// interface pointers through RPC/GIT endpoints this runtime does not provide.  credprovhost uses
/// it when it packages credential tile field data, so the failure shows up much later as
/// <c>E_UNEXPECTED</c> from the tile builder.
///
/// The runtime keeps every guest COM object in one address space, so the "marshaling" is just a
/// pointer hand-off: this object implements <c>IMarshal</c> by writing the interface pointer into the
/// stream that combase supplies and by querying it back on unmarshal.
/// </summary>
public static class FreeThreadedMarshalerApis
{
    [VirtualApi("ole32.dll", "CoCreateFreeThreadedMarshaler", ApiCategory.Com,
        "combase.dll!CoCreateFreeThreadedMarshaler",
        "api-ms-win-core-com-l1-1-0.dll!CoCreateFreeThreadedMarshaler",
        "api-ms-win-core-com-l1-0.dll!CoCreateFreeThreadedMarshaler")]
    private static ulong Create(ApiCallContext context)
    {
        // HRESULT CoCreateFreeThreadedMarshaler(IUnknown *punkOuter, IUnknown **ppunkMarshaler)
        var output = context.Arg(1);
        if (output == 0) return ComHResult.AsReturnValue(ComHResult.E_POINTER);
        var outer = context.Arg(0);
        var marshaler = FreeThreadedMarshalerObject.Create(context, outer);
        if (marshaler == 0) return ComHResult.AsReturnValue(ComHResult.E_OUTOFMEMORY);
        try { context.Memory.Write(output, (ulong)marshaler); }
        catch { return ComHResult.AsReturnValue(ComHResult.E_POINTER); }
        return ComHResult.AsReturnValue(ComHResult.S_OK);
    }
}

/// <summary>
/// Hand-built <c>IMarshal</c> ({00000003-0000-0000-C000-000000000046}).  The marshaled payload is the
/// interface pointer itself (8 bytes), which is all that is needed when both sides share an address
/// space.  The payload is both written to the supplied <c>IStream</c> and cached on the object so a
/// repeated unmarshal without a stream still resolves.
/// </summary>
internal static unsafe class FreeThreadedMarshalerObject
{
    private const int Succeeded = 0;
    private const int E_NOINTERFACE = unchecked((int)0x80004002);
    private const int E_POINTER = unchecked((int)0x80004003);
    private const int E_INVALIDARG = unchecked((int)0x80070057);
    private const int E_FAIL = unchecked((int)0x80004005);
    private const int E_OUTOFMEMORY = unchecked((int)0x8007000E);

    private static readonly Guid IUnknownIid = new("00000000-0000-0000-C000-000000000046");
    private static readonly Guid MarshalIid = new("00000003-0000-0000-C000-000000000046");

    /// <summary>CLSID returned by <c>GetUnmarshalClass</c>; only meaningful inside this runtime.</summary>
    private static readonly Guid UnmarshalClass = new("9E7F2C41-6A1D-4F0B-8E36-5C0B4C9A1D57");

    private const int RefCountOffset = sizeof(ulong);
    private const int OuterOffset = 2 * sizeof(ulong);
    private const int OuterAddRefOffset = OuterOffset + sizeof(ulong);
    private const int OuterReleaseOffset = OuterAddRefOffset + sizeof(ulong);
    private const int CachedOffset = OuterReleaseOffset + sizeof(ulong);
    private const int ObjectSize = CachedOffset + sizeof(ulong);

    private static long _created;

    internal static IntPtr Create(ApiCallContext context, ulong outer)
    {
        var vtable = Marshal.AllocHGlobal(9 * IntPtr.Size);
        Marshal.WriteIntPtr(vtable, 0 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)&QueryInterface);
        Marshal.WriteIntPtr(vtable, 1 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, uint>)&AddRef);
        Marshal.WriteIntPtr(vtable, 2 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, uint>)&Release);
        Marshal.WriteIntPtr(vtable, 3 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, Guid*, int>)&GetUnmarshalClass);
        Marshal.WriteIntPtr(vtable, 4 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, Guid*, uint, IntPtr, uint, uint*, int>)&GetMarshalSizeMax);
        Marshal.WriteIntPtr(vtable, 5 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, Guid*, IntPtr, uint, IntPtr, uint, int>)&MarshalInterface);
        Marshal.WriteIntPtr(vtable, 6 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, Guid*, IntPtr*, int>)&UnmarshalInterface);
        Marshal.WriteIntPtr(vtable, 7 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, IntPtr, int>)&ReleaseMarshalData);
        Marshal.WriteIntPtr(vtable, 8 * IntPtr.Size, (IntPtr)(delegate* unmanaged<IntPtr, uint, int>)&DisconnectObject);

        var self = Marshal.AllocHGlobal(ObjectSize);
        Marshal.WriteIntPtr(self, 0, vtable);
        Marshal.WriteInt32(self, RefCountOffset, 1);
        Marshal.WriteIntPtr(self, OuterOffset, (IntPtr)(long)outer);
        Marshal.WriteIntPtr(self, OuterAddRefOffset, IntPtr.Zero);
        Marshal.WriteIntPtr(self, OuterReleaseOffset, IntPtr.Zero);
        Marshal.WriteIntPtr(self, CachedOffset, IntPtr.Zero);

        if (outer != 0)
        {
            try
            {
                var outerVtable = context.Memory.Read<ulong>(outer);
                var addRef = context.Memory.Read<ulong>(outerVtable + sizeof(ulong));
                var release = context.Memory.Read<ulong>(outerVtable + 2 * sizeof(ulong));
                Marshal.WriteIntPtr(self, OuterAddRefOffset, (IntPtr)(long)addRef);
                Marshal.WriteIntPtr(self, OuterReleaseOffset, (IntPtr)(long)release);
                if (addRef != 0) ((delegate* unmanaged<IntPtr, uint>)(nint)addRef)((IntPtr)(long)outer);
            }
            catch
            {
                // The outer is only informational here; keep the marshaler usable without it.
            }
        }

        var count = Interlocked.Increment(ref _created);
        if (count <= 4 || count % 32 == 0)
            context.Runtime.Trace.Info($"CoCreateFreeThreadedMarshaler: outer=0x{outer:X16} -> 0x{(ulong)self:X16} (calls={count})",
                context.Process.Id, context.Thread.Id);
        return self;
    }

    [UnmanagedCallersOnly]
    private static int QueryInterface(IntPtr self, Guid* interfaceId, IntPtr* result)
    {
        if (result == null) return E_POINTER;
        *result = IntPtr.Zero;
        if (interfaceId == null) return E_INVALIDARG;
        if (*interfaceId != IUnknownIid && *interfaceId != MarshalIid) return E_NOINTERFACE;
        Interlocked.Increment(ref *(int*)((byte*)self + RefCountOffset));
        *result = self;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static uint AddRef(IntPtr self) =>
        (uint)Interlocked.Increment(ref *(int*)((byte*)self + RefCountOffset));

    [UnmanagedCallersOnly]
    private static uint Release(IntPtr self)
    {
        var count = Interlocked.Decrement(ref *(int*)((byte*)self + RefCountOffset));
        if (count == 0)
        {
            var outer = Marshal.ReadIntPtr(self, OuterOffset);
            var release = Marshal.ReadIntPtr(self, OuterReleaseOffset);
            if (outer != IntPtr.Zero && release != IntPtr.Zero)
                ((delegate* unmanaged<IntPtr, uint>)(nint)release)(outer);
            var vtable = Marshal.ReadIntPtr(self, 0);
            Marshal.FreeHGlobal(vtable);
            Marshal.FreeHGlobal(self);
        }
        return (uint)count;
    }

    [UnmanagedCallersOnly]
    private static int GetUnmarshalClass(IntPtr self, Guid* classId)
    {
        if (classId == null) return E_POINTER;
        *classId = UnmarshalClass;
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static int GetMarshalSizeMax(IntPtr self, Guid* interfaceId, uint destinationContext,
        IntPtr destinationContextData, uint flags, uint* size)
    {
        if (size == null) return E_POINTER;
        *size = sizeof(ulong);
        return Succeeded;
    }

    [UnmanagedCallersOnly]
    private static int MarshalInterface(IntPtr self, IntPtr stream, Guid* interfaceId, IntPtr value,
        uint destinationContext, IntPtr destinationContextData, uint flags)
    {
        if (value == IntPtr.Zero) return E_INVALIDARG;
        Marshal.WriteIntPtr(self, CachedOffset, value);
        if (stream == IntPtr.Zero) return E_INVALIDARG;
        try
        {
            // IStream::Write(pStm, pv, cb, pcbWritten): vtable slot 4.
            var vtable = Marshal.ReadIntPtr(stream);
            var write = Marshal.ReadIntPtr(vtable, 4 * IntPtr.Size);
            if (write == IntPtr.Zero) return Succeeded;
            ulong pointer = (ulong)(long)value;
            uint written = 0;
            var hr = ((delegate* unmanaged<IntPtr, byte*, uint, uint*, int>)(nint)write)(
                stream, (byte*)&pointer, (uint)sizeof(ulong), &written);
            return hr < 0 ? hr : Succeeded;
        }
        catch
        {
            return E_FAIL;
        }
    }

    [UnmanagedCallersOnly]
    private static int UnmarshalInterface(IntPtr self, IntPtr stream, Guid* interfaceId, IntPtr* result)
    {
        if (result == null) return E_POINTER;
        *result = IntPtr.Zero;
        if (interfaceId == null) return E_INVALIDARG;
        var target = IntPtr.Zero;
        if (stream != IntPtr.Zero)
        {
            try
            {
                // IStream::Read(pStm, pv, cb, pcbRead): vtable slot 3.
                var vtable = Marshal.ReadIntPtr(stream);
                var read = Marshal.ReadIntPtr(vtable, 3 * IntPtr.Size);
                if (read != IntPtr.Zero)
                {
                    ulong pointer = 0;
                    uint got = 0;
                    var hr = ((delegate* unmanaged<IntPtr, byte*, uint, uint*, int>)(nint)read)(
                        stream, (byte*)&pointer, (uint)sizeof(ulong), &got);
                    if (hr >= 0 && got == sizeof(ulong)) target = (IntPtr)(long)pointer;
                }
            }
            catch
            {
                target = IntPtr.Zero;
            }
        }
        if (target == IntPtr.Zero) target = Marshal.ReadIntPtr(self, CachedOffset);
        if (target == IntPtr.Zero) return E_FAIL;
        try
        {
            var vtable = Marshal.ReadIntPtr(target);
            var queryInterface = Marshal.ReadIntPtr(vtable);
            if (queryInterface == IntPtr.Zero) return E_FAIL;
            return ((delegate* unmanaged<IntPtr, Guid*, IntPtr*, int>)(nint)queryInterface)(target, interfaceId, result);
        }
        catch
        {
            return E_FAIL;
        }
    }

    [UnmanagedCallersOnly]
    private static int ReleaseMarshalData(IntPtr self, IntPtr stream) => Succeeded;

    [UnmanagedCallersOnly]
    private static int DisconnectObject(IntPtr self, uint reserved) => Succeeded;
}
