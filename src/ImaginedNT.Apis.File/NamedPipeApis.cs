using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Objects;
using Microsoft.Win32.SafeHandles;

namespace ImaginedNT.Core.Runtime;

public static partial class FileApis
{
    private static readonly Lazy<string> HostPipeDirectory = new(GetHostPipeDirectory);

    private static string GetHostPipeDirectory()
    {
        if (!HostOpenPipeProcessToken(-1, 8, out var token))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            if (!HostGetPipeTokenInformation(token, 29, out var isAppContainer, 4, out _))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if (isAppContainer == 0) return @"\Device\NamedPipe";
            var status = HostGetPipeAppContainerPath(token, 0, 0, out var path);
            if (status != NtStatus.Success)
                throw new InvalidOperationException($"Cannot resolve host pipe namespace: status=0x{status:X8}");
            try
            {
                if (path.Buffer == 0 || path.Length == 0)
                    throw new InvalidOperationException("Host AppContainer pipe namespace is empty");
                return @"\Device\NamedPipe" + Marshal.PtrToStringUni(path.Buffer, path.Length / 2)!.TrimEnd('\\');
            }
            finally { HostFreePipeUnicodeString(ref path); }
        }
        finally { HostClosePipeToken(token); }
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenProcessToken", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostOpenPipeProcessToken(nint process, uint access, out nint token);
    [DllImport("advapi32.dll", EntryPoint = "GetTokenInformation", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostGetPipeTokenInformation(nint token, uint infoClass, out uint information, uint length, out uint returnLength);
    [DllImport("ntdll.dll", EntryPoint = "RtlGetAppContainerNamedObjectPath", ExactSpelling = true)]
    private static extern uint HostGetPipeAppContainerPath(nint token, nint sid, byte relativePath, out PipeUnicodeString path);
    [DllImport("ntdll.dll", EntryPoint = "RtlFreeUnicodeString", ExactSpelling = true)]
    private static extern void HostFreePipeUnicodeString(ref PipeUnicodeString path);
    [DllImport("kernel32.dll", EntryPoint = "CloseHandle", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool HostClosePipeToken(nint handle);

    private sealed class NamedPipeFile(nint handle, string path, uint access) : FileObject
    {
        private readonly SafeFileHandle _handle = new(handle, true);
        public override string Path => path;
        public override string Info => path;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override long Length => 0;
        public override bool CanRead => (access & 0x80000001) != 0;
        public override bool CanWrite => (access & 0x40000002) != 0;
        public override nint GetNativeHandle() => _handle.DangerousGetHandle();
        public override int Read(Span<byte> buffer) => throw new NotSupportedException();
        public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();
        public override void Flush() { }
        protected override void OnDispose() => _handle.Dispose();
    }

    private static bool IsNamedPipe(string path) => path.StartsWith(@"\Device\NamedPipe\", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith(@"\??\pipe\", StringComparison.OrdinalIgnoreCase) || path.StartsWith(@"\\.\pipe\", StringComparison.OrdinalIgnoreCase);

    [StructLayout(LayoutKind.Sequential)]
    private struct PipeUnicodeString { public ushort Length, MaximumLength; public nint Buffer; }
    [StructLayout(LayoutKind.Sequential)]
    private struct PipeAttributes
    {
        public uint Length;
        public nint Root, Name;
        public uint Flags;
        public nint Security, Qos;
    }

    [VirtualApi("ntdll.dll", "NtCreateNamedPipeFile", ApiCategory.File, "ntdll!ZwCreateNamedPipeFile")]
    private static unsafe ulong CreateNamedPipe(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(0), 8) || !c.Memory.IsWritable(c.Arg(3), 16)) return NtStatus.AccessViolation;
        c.Write(c.Arg(0), 0UL);
        var attributes = c.ReadObjectAttributes(c.Arg(2));
        if (attributes.Length != 48) return NtStatus.InvalidParameter;
        var path = attributes.FullPath ?? attributes.Name;
        if (path is null || !IsNamedPipe(path)) return NtStatus.ObjectNameInvalid;
        var args = new ulong[16];
        for (var i = 0; i < 14; i++) args[i] = c.Arg(i);
        return OpenNamedPipe(c, path, c.Arg32(1), args, out _, attributes.Attributes);
    }

    private static unsafe uint OpenNamedPipe(ApiCallContext c, string path, uint access, ulong[]? arguments,
        out ulong handle, uint flags = 0)
    {
        handle = 0;
        var name = HostPipeDirectory.Value + @"\ImaginedNT-" + c.Runtime.AlpcNamespace + "-" +
            Convert.ToHexString(SHA256.HashData(Encoding.Unicode.GetBytes(
                path[(path.StartsWith(@"\Device\NamedPipe\", StringComparison.OrdinalIgnoreCase) ? 18 : 9)..].ToUpperInvariant())));
        fixed (char* text = name)
        {
            var unicode = new PipeUnicodeString { Length = (ushort)(name.Length * 2), MaximumLength = (ushort)(name.Length * 2), Buffer = (nint)text };
            var attributes = new PipeAttributes { Length = 48, Name = (nint)(&unicode), Flags = 0x40 };
            ulong native = 0;
            var io = stackalloc ulong[2];
            var args = arguments ?? new ulong[16];
            args[0] = (ulong)(&native);
            args[1] = access;
            args[2] = (ulong)(&attributes);
            if (arguments is null)
            {
                args[3] = (ulong)io;
                args[4] = 3;
            }
            lock (c.Process.LifecycleGate)
            {
                if (c.Process.DisposalRequested || c.Process.IsTerminating) return NtStatus.ProcessIsTerminating;
                var status = (uint)CallPipeNative(c, arguments is null ? "NtOpenFile" : "NtCreateNamedPipeFile", args);
                if (status != NtStatus.Success)
                {
                    c.Runtime.Trace.Warn($"named pipe {(arguments is null ? "open" : "create")} failed: path={path}, nativeName={name}, status=0x{status:X8}",
                        c.Process.Id, c.Thread.Id);
                    return status;
                }
                using var file = new NamedPipeFile((nint)native, path, access);
                handle = c.Handles.Create(file, access, name: path, inheritable: (flags & 2) != 0);
                if (arguments is not null)
                {
                    try { c.Write(c.Arg(0), handle); }
                    catch { c.Handles.Close(handle); throw; }
                    c.Runtime.Trace.Info($"named pipe created: path={path}, handle=0x{handle:X}", c.Process.Id, c.Thread.Id);
                }
                return NtStatus.Success;
            }
        }
    }

    private static unsafe ulong CallPipeNative(ApiCallContext c, string name, ulong[] args)
    {
        var target = c.Runtime.NativeApis.Resolve("ntdll.dll", name, null, out _);
        if (target == 0) return NtStatus.NotImplemented;
        var call = (delegate* unmanaged<ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong,
            ulong, ulong, ulong, ulong, ulong, ulong, ulong, ulong, uint>)(nint)target;
        return call(args[0], args[1], args[2], args[3], args[4], args[5], args[6], args[7],
            args[8], args[9], args[10], args[11], args[12], args[13], args[14], args[15]);
    }

    private static unsafe ulong CallNamedPipe(ApiCallContext c)
    {
        var status = c.Handles.AcquireNative(c.Arg(0), true, out var file);
        if (status != NtStatus.Success) return status;
        var acquired = new List<ImaginedHandle>();
        try
        {
            var args = new ulong[16];
            for (var i = 0; i < 10; i++) args[i] = c.Arg(i);
            args[0] = (ulong)file!.GetNativeHandle();
            if (c.Name is "NtReadFile" or "NtWriteFile" or "NtFsControlFile")
            {
                if (c.Arg(2) != 0) return NtStatus.NotSupported;
                if (c.Arg(1) != 0)
                {
                    status = c.Handles.AcquireNative(c.Arg(1), true, out var ev);
                    if (status != NtStatus.Success) return status;
                    acquired.Add(ev!);
                    args[1] = (ulong)ev!.GetNativeHandle();
                }
            }
            var completion = stackalloc ulong[2];
            if (c.Name == "NtSetInformationFile" && c.Arg32(4) == 30)
            {
                if (c.Arg32(3) != 16 || !c.Memory.IsReadable(c.Arg(2), 16)) return NtStatus.InfoLengthMismatch;
                status = c.Handles.AcquireNative(c.Read<ulong>(c.Arg(2)), true, out var port);
                if (status != NtStatus.Success) return status;
                acquired.Add(port!);
                completion[0] = (ulong)port!.GetNativeHandle();
                completion[1] = c.Read<ulong>(c.Arg(2) + 8);
                args[2] = (ulong)completion;
            }
            return CallPipeNative(c, c.Name, args);
        }
        finally
        {
            foreach (var obj in acquired) obj.Release();
            file!.Release();
        }
    }

    [VirtualApi("ntdll.dll", "NtFsControlFile", ApiCategory.File, "ntdll!ZwFsControlFile")]
    private static ulong NtFsControlFile(ApiCallContext c)
    {
        if (!c.TryGetFile(c.Arg(0), out var file) || file is not NamedPipeFile) return NtStatus.InvalidHandle;
        if (c.Arg32(5) is not (0x110004 or 0x110008 or 0x11400C or 0x11C017)) return NtStatus.NotSupported;
        return CallNamedPipe(c);
    }
}
