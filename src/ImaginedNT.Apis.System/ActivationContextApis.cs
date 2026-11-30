using System.ComponentModel;
using System.Xml;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static class ActivationContextApis
{
    [VirtualApi("kernel32.dll", "CreateActCtxW", ApiCategory.Library)]
    [VirtualApi("kernel32.dll", "CreateActCtxA", ApiCategory.Library)]
    private static ulong Create(ApiCallContext ctx)
    {
        try
        {
            var p = ctx.Arg(0);
            if (p == 0 || ctx.Read<uint>(p) != 56) throw new Win32Exception(87);
            var flags = ctx.Read<uint>(p + 4);
            // Architecture/language overrides and named resources need their own binding context.
            if ((flags & ~0x9Cu) != 0) throw new Win32Exception(50);
            string Read(ulong address) => ctx.Name.EndsWith('W') ? ctx.ReadUnicodeString(address) : ctx.ReadAnsiString(address);
            var sourcePointer = ctx.Read<ulong>(p + 8);
            var module = (flags & 0x80) != 0 ? ctx.Process.FindModule(ctx.Read<ulong>(p + 48)) : null;
            if ((flags & 0x80) != 0 && module is null) throw new Win32Exception(6);
            var source = module?.Image.Path ?? (sourcePointer != 0 ? Read(sourcePointer) : throw new Win32Exception(87));
            var resource = (flags & 8) != 0 ? ctx.Read<ulong>(p + 32) : 0;
            if (resource > ushort.MaxValue) throw new Win32Exception(50);
            if ((flags & 4) != 0 && !Path.IsPathRooted(source))
            {
                var directory = ctx.Read<ulong>(p + 24);
                if (directory == 0) throw new Win32Exception(87);
                source = Path.Combine(Read(directory), source);
            }
            if (module is null)
            {
                var status = ctx.Process.FileSystem.TryMapPath(source, ctx.Process.CurrentDirectory, FileOperation.Read, out var mapped);
                if (status != NtStatus.Success) throw new Win32Exception(2);
                source = mapped;
            }
            return ctx.Process.CreateActivationContext(source, (flags & 8) != 0 ? checked((uint)resource) : null, (flags & 0x10) != 0);
        }
        catch (Exception ex) when (ex is Win32Exception or IOException or BadImageFormatException or XmlException or FormatException or NtFileException)
        {
            ctx.Runtime.Trace.Warn($"{ctx.Name} failed: {ex}", ctx.Process.Id, ctx.Thread.Id);
            ctx.SetLastError(ex is Win32Exception native ? native.NativeErrorCode : ex is NtFileException file && file.Status == NtStatus.AccessDenied ? 5 : 14001);
            return ulong.MaxValue;
        }
    }

    [VirtualApi("kernel32.dll", "ActivateActCtx", ApiCategory.Library)]
    private static ulong Activate(ApiCallContext ctx)
    {
        if (ctx.Arg(1) == 0) { ctx.SetLastError(87); return 0; }
        try
        {
            ctx.Write(ctx.Arg(1), ctx.Process.ActivateContext(ctx.Thread.Id, ctx.Arg(0)));
            return 1;
        }
        catch (Win32Exception ex) { ctx.SetLastError(ex.NativeErrorCode); return 0; }
    }

    [VirtualApi("kernel32.dll", "DeactivateActCtx", ApiCategory.Library)]
    private static ulong Deactivate(ApiCallContext ctx)
    {
        if (ctx.Arg32(0) > 1) { ctx.SetLastError(87); return 0; }
        try
        {
            ctx.Process.DeactivateContext(ctx.Thread.Id, ctx.Arg(1), ctx.Arg32(0) == 1);
            return 1;
        }
        catch (Win32Exception ex) { ctx.SetLastError(ex.NativeErrorCode); return 0; }
    }

    [VirtualApi("kernel32.dll", "GetCurrentActCtx", ApiCategory.Library)]
    private static ulong GetCurrent(ApiCallContext ctx)
    {
        if (ctx.Arg(0) == 0) { ctx.SetLastError(87); return 0; }
        ctx.Write(ctx.Arg(0), ctx.Process.CurrentActivationContext(ctx.Thread.Id));
        return 1;
    }

    [VirtualApi("kernel32.dll", "AddRefActCtx", ApiCategory.Library)]
    [VirtualApi("kernel32.dll", "ReleaseActCtx", ApiCategory.Library)]
    private static ulong Reference(ApiCallContext ctx)
    {
        try
        {
            if (ctx.Name == "AddRefActCtx") ctx.Process.AddRefActivationContext(ctx.Arg(0));
            else ctx.Process.ReleaseActivationContext(ctx.Arg(0));
        }
        catch (Win32Exception ex) { ctx.SetLastError(ex.NativeErrorCode); }
        return 0;
    }

    [VirtualApi("kernel32.dll", "QueryActCtxW", ApiCategory.Library)]
    private static ulong Query(ApiCallContext ctx)
    {
        // Guest context handles cannot be passed to the host activation-context implementation.
        var flags = ctx.Arg32(0);
        if (ctx.Arg32(3) != 1 || (flags & ~0x80000004u) != 0)
        {
            ctx.SetLastError(50);
            return 0;
        }
        if (ctx.Arg(6) != 0) ctx.Write(ctx.Arg(6), 16UL);
        if (ctx.Arg(4) == 0 || ctx.Arg(5) < 16) { ctx.SetLastError(122); return 0; }
        try
        {
            var handle = ctx.Process.QueryActivationContext(ctx.Thread.Id, ctx.Arg(1), (flags & 4) != 0);
            if ((flags & 0x80000000) != 0) ctx.Process.ReleaseActivationContext(handle);
            ctx.Write(ctx.Arg(4), handle);
            ctx.Write(ctx.Arg(4) + 8, 0u);
            return 1;
        }
        catch (Win32Exception ex) { ctx.SetLastError(ex.NativeErrorCode); return 0; }
    }
}
