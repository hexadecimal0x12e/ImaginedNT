using System.Runtime.InteropServices;
using System.Security.Principal;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;

namespace ImaginedNT.Core.Runtime;

public static unsafe partial class AlpcApis
{
    [VirtualApi("ntdll.dll", "NtAlpcCreateSecurityContext", ApiCategory.Security, "ntdll!ZwAlpcCreateSecurityContext")]
    private static ulong CreateSecurityContext(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(2), 16)) return NtStatus.AccessViolation;
        var status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        try { return HostCreateSecurityContext(port!.GetNativeHandle(), c.Arg32(1), (nint)c.Arg(2)); }
        finally { port!.Release(); }
    }

    [VirtualApi("ntdll.dll", "NtAlpcDeleteSecurityContext", ApiCategory.Security, "ntdll!ZwAlpcDeleteSecurityContext")]
    private static ulong DeleteSecurityContext(ApiCallContext c)
    {
        var status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
        if (status != NtStatus.Success) return status;
        try { return HostDeleteSecurityContext(port!.GetNativeHandle(), c.Arg32(1), c.Arg(2)); }
        finally { port!.Release(); }
    }

    private static uint FindReceivedMessage(ApiCallContext c, out ReceivedMessage? received, out byte[]? message)
    {
        received = null;
        message = null;
        var status = c.Handles.TryGet(c.Arg(0), 1, out var obj);
        if (status != NtStatus.Success) return status;
        if (obj is not NativeAlpcPort alpc) return NtStatus.ObjectTypeMismatch;
        status = CaptureMessage(c, c.Arg(1), out message);
        if (status != NtStatus.Success) return status;
        if (!Messages.GetOrCreateValue(c.Runtime).Entries.TryGetValue((c.Process.Id, BitConverter.ToUInt32(message!, 24),
            BitConverter.ToUInt64(message!, 8), BitConverter.ToUInt64(message!, 16)), out received)) return NtStatus.InvalidCid;
        BitConverter.TryWriteBytes(message!.AsSpan(8), received.Pid);
        BitConverter.TryWriteBytes(message.AsSpan(16), received.Tid);
        var validationPort = alpc.Parent ?? alpc;
        validationPort.AddRef();
        try
        {
            var sid = stackalloc byte[68];
            uint length;
            fixed (byte* header = message)
                return HostQueryMessage(validationPort.GetNativeHandle(), (nint)header, 0, (nint)sid, 68, (nint)(&length));
        }
        finally { validationPort.Release(); }
    }

    [VirtualApi("ntdll.dll", "NtAlpcQueryInformationMessage", ApiCategory.Security, "ntdll!ZwAlpcQueryInformationMessage")]
    private static ulong QueryMessage(ApiCallContext c)
    {
        if (c.Arg32(2) > 2) return NtStatus.InvalidInfoClass;
        if (c.Arg(5) != 0 && !c.Memory.IsWritable(c.Arg(5), 4)) return NtStatus.AccessViolation;
        var status = FindReceivedMessage(c, out var received, out var message);
        if (status != NtStatus.Success) return status;
        if (c.Arg32(2) == 2)
        {
            if (c.Arg32(4) != 0 && !c.Memory.IsWritable(c.Arg(3), c.Arg32(4))) return NtStatus.AccessViolation;
            status = c.Handles.AcquireNative(c.Arg(0), true, out var port);
            if (status != NtStatus.Success) return status;
            try
            {
                fixed (byte* header = message)
                    return HostQueryMessage(port!.GetNativeHandle(), (nint)header, 2, (nint)c.Arg(3), c.Arg32(4), (nint)c.Arg(5));
            }
            finally { port!.Release(); }
        }
        byte[] data;
        if (c.Arg32(2) == 0)
        {
            var sid = new SecurityIdentifier(received!.Identity.Token.User.Sid);
            data = new byte[sid.BinaryLength];
            sid.GetBinaryForm(data, 0);
        }
        else data = BitConverter.GetBytes(received!.Identity.ModifiedId);
        if (c.Arg(5) != 0) c.Write(c.Arg(5), (uint)data.Length);
        if (c.Arg32(4) < data.Length) return NtStatus.BufferTooSmall;
        if (!c.Memory.IsWritable(c.Arg(3), (ulong)data.Length)) return NtStatus.AccessViolation;
        c.WriteBytes(c.Arg(3), data);
        return NtStatus.Success;
    }

    [VirtualApi("ntdll.dll", "NtAlpcImpersonateClientOfPort", ApiCategory.Security, "ntdll!ZwAlpcImpersonateClientOfPort")]
    private static ulong ImpersonateClient(ApiCallContext c)
    {
        var flags = c.Arg32(2);
        if ((flags & ~0xF) != 0) return NtStatus.InvalidParameter;
        var status = FindReceivedMessage(c, out var received, out _);
        if (status != NtStatus.Success) return status;
        if ((c.Read<ushort>(c.Arg(1) + 4) & 0x4000) != 0) return 0xC00000A5;
        var identity = received!.Identity;
        var level = (flags & 0xC) == 0 ? identity.Level : (flags >> 2) & 3;
        if (level > identity.Level) return NtStatus.BadImpersonationLevel;
        if (level == 0 && (flags & 1) == 0) return NtStatus.BadImpersonationLevel;
        if ((flags & 2) != 0 && level < 2) return NtStatus.BadImpersonationLevel;
        if (level >= 2 && identity.Token.User.Sid != c.Thread.EffectiveToken.User.Sid &&
            !c.Thread.EffectiveToken.IsSystem && !c.Thread.EffectiveToken.HasPrivilege("SeImpersonatePrivilege"))
            return NtStatus.PrivilegeNotHeld;
        var token = level == 0 ? AccessToken.Anonymous(c.Process.SessionId) : identity.Token.Clone();
        token.ImpersonationLevel = level;
        c.Thread.ImpersonationToken = token;
        c.Runtime.Trace.Emit(TraceKind.Security,
            $"ALPC client impersonated flags=0x{flags:X}, level={level}, user={token.User.Sid}", c.Process.Id, c.Thread.Id);
        return NtStatus.Success;
    }

    [DllImport("ntdll.dll", EntryPoint = "NtAlpcQueryInformationMessage", ExactSpelling = true)]
    private static extern uint HostQueryMessage(nint port, nint message, uint informationClass, nint information, uint length, nint returnLength);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcCreateSecurityContext", ExactSpelling = true)]
    private static extern uint HostCreateSecurityContext(nint port, uint flags, nint securityAttribute);
    [DllImport("ntdll.dll", EntryPoint = "NtAlpcDeleteSecurityContext", ExactSpelling = true)]
    private static extern uint HostDeleteSecurityContext(nint port, uint flags, ulong contextHandle);
}
