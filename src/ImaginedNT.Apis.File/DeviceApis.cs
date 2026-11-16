using static ImaginedNT.Apis.ApiHelpers;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

public static partial class FileApis
{
    private sealed class SecurityDeviceFile(string path) : FileObject
    {
        public override string Path => path;
        public override string Info => path;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override long Length => 0;
        public override bool CanRead => false;
        public override bool CanWrite => false;
        public override int Read(Span<byte> buffer) => throw new NotSupportedException();
        public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();
        public override void Flush() { }
    }

    private sealed class ConfigurationManagerFile : FileObject
    {
        internal const string DevicePath = @"\Device\DeviceApi\CMApi";
        public override string Path => DevicePath;
        public override string Info => DevicePath;
        public override long Position { get => 0; set => throw new NotSupportedException(); }
        public override long Length => 0;
        public override bool CanRead => false;
        public override bool CanWrite => false;
        public override int Read(Span<byte> buffer) => throw new NotSupportedException();
        public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();
        public override void Flush() { }
    }

    [VirtualApi("ntdll.dll", "NtDeviceIoControlFile", ApiCategory.File, "ntdll!ZwDeviceIoControlFile")]
    private static ulong NtDeviceIoControlFile(ApiCallContext c)
    {
        if (!c.Memory.IsWritable(c.Arg(4), 16)) return NtStatus.AccessViolation;
        var access = (c.Arg32(5) >> 14) & 3;
        var status = c.Handles.TryGet(c.Arg(0), access, out var obj);
        if (status == NtStatus.Success)
        {
            if (obj is not FileObject) status = NtStatus.ObjectTypeMismatch;
            else if (c.Arg(2) != 0) status = NtStatus.NotSupported;
            else if ((c.Arg32(7) != 0 && !c.Memory.IsReadable(c.Arg(6), c.Arg32(7))) ||
                (c.Arg32(9) != 0 && !c.Memory.IsWritable(c.Arg(8), c.Arg32(9)))) status = NtStatus.AccessViolation;
            else if (obj is SecurityDeviceFile { Path: @"\Device\KsecDD" } && c.Arg32(5) == 0x00398000)
            {
                if (c.Arg32(9) < 4) status = NtStatus.BufferTooSmall;
                else
                {
                    c.Write(c.Arg(8), 0u);
                    WriteNtStatus(c, c.Arg(4), NtStatus.Success, 4);
                    return NtStatus.Success;
                }
            }
            else if (obj is SecurityDeviceFile { Path: @"\Device\CNG" } && c.Arg32(5) == 0x00390008)
            {
                if (c.Arg32(9) < 48) status = NtStatus.BufferTooSmall;
                else
                {
                    c.WriteBytes(c.Arg(8), new byte[48]);
                    WriteNtStatus(c, c.Arg(4), NtStatus.Success, 48);
                    return NtStatus.Success;
                }
            }
            else
            {
                status = NtStatus.InvalidDeviceRequest;
                c.Runtime.Trace.Warn($"device control unsupported: path={(obj as FileObject)?.Path}, ioctl=0x{c.Arg32(5):X8}, input={c.Arg32(7)}, output={c.Arg32(9)}", c.Process.Id, c.Thread.Id);
            }
        }
        WriteNtStatus(c, c.Arg(4), status);
        return status;
    }
}
