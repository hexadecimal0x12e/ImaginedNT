using ImaginedNT.Core.Io;

namespace ImaginedNT.Core.Runtime;

/// <summary>A virtual file opened from the guest ConDrv device namespace.</summary>
public sealed class ConDrvFileObject(string path, Func<ApiCallContext, uint> deviceControl,
    Stream? input = null, Stream? output = null,
    Func<int, (bool Handled, byte[] Bytes)>? read = null,
    Func<byte[], bool>? write = null, Func<ulong, int, (bool Handled, byte[] Bytes)>? handleRead = null,
    Func<ulong, byte[], bool>? handleWrite = null,
    Func<ulong, byte[], int?>? writeUnicode = null) : FileObject
{
    public const uint DeviceType = 0x50;
    public const int ServerHandle = 0x4344;
    private readonly bool _isInput = path.EndsWith("\\Input", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith("\\CurrentIn", StringComparison.OrdinalIgnoreCase);
    private readonly bool _isOutput = path.EndsWith("\\Output", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith("\\CurrentOut", StringComparison.OrdinalIgnoreCase) ||
        path.EndsWith("\\Error", StringComparison.OrdinalIgnoreCase);

    public override string Path => path;
    public override string Info => path;
    public override long Position { get => 0; set => throw new NotSupportedException(); }
    public override long Length => 0;
    public override bool CanSeek => false;
    public override bool CanRead => _isInput;
    public override bool CanWrite => _isOutput;
    public override bool InputAvailable => input is ImaginedNT.Core.Io.IInputAvailability available && available.InputAvailable;
    public override int Read(Span<byte> buffer)
    {
        if (!_isInput) throw new NotSupportedException();
        if (read is not null)
        {
            var result = read(buffer.Length);
            if (result.Handled)
            {
                result.Bytes.AsSpan(0, Math.Min(buffer.Length, result.Bytes.Length)).CopyTo(buffer);
                return Math.Min(buffer.Length, result.Bytes.Length);
            }
        }
        return input!.Read(buffer);
    }
    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
        _isInput ? ReadAsyncCore(buffer, cancellationToken) : ValueTask.FromException<int>(new NotSupportedException());
    private async ValueTask<int> ReadAsyncCore(Memory<byte> buffer, CancellationToken cancellationToken)
    {
        if (read is null) return await input!.ReadAsync(buffer, cancellationToken);
        var result = read(buffer.Length);
        if (!result.Handled) return await input!.ReadAsync(buffer, cancellationToken);
        var count = Math.Min(buffer.Length, result.Bytes.Length);
        result.Bytes.AsMemory(0, count).CopyTo(buffer);
        return count;
    }
    public override void Write(ReadOnlySpan<byte> buffer)
    {
        if (!_isOutput) throw new NotSupportedException();
        if (write?.Invoke(buffer.ToArray()) == true) return;
        output!.Write(buffer);
        output.Flush();
    }
    public override void Flush() => output?.Flush();

    public int ReadForHandle(ulong handle, Span<byte> buffer)
    {
        if (!_isInput) throw new NotSupportedException();
        var result = handleRead?.Invoke(handle, buffer.Length) ?? (Handled: false, Bytes: Array.Empty<byte>());
        if (result.Handled)
        {
            var count = Math.Min(buffer.Length, result.Bytes.Length);
            result.Bytes.AsSpan(0, count).CopyTo(buffer);
            return count;
        }
        return Read(buffer);
    }

    public void WriteForHandle(ulong handle, ReadOnlySpan<byte> buffer)
    {
        if (!_isOutput) throw new NotSupportedException();
        if (handleWrite?.Invoke(handle, buffer.ToArray()) == true) return;
        Write(buffer);
    }

    public int? WriteUnicode(ulong handle, byte[] buffer) => writeUnicode?.Invoke(handle, buffer);

    // READ_IO can wait while other threads use the same handle for control requests.
    public uint DeviceControl(ApiCallContext context) => deviceControl(context);
}
