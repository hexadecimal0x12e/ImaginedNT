using System.Runtime.InteropServices;
using System.Text;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Nt;

namespace ImaginedNT.Core.Runtime;

internal sealed class ImageCheckedNativeForwarder(INativeForwarder inner, Func<SandboxFileSystem> fileSystem) : INativeForwarder
{
    private string Check(string name)
    {
        var fs = fileSystem();
        if (!fs.RestrictImageLoadsToDrives) return name;
        string path;
        if (Path.IsPathFullyQualified(name)) path = name;
        else
        {
            var handle = GetModuleHandleW(name);
            if (handle != 0) path = ModulePath(handle);
            else
            {
                var buffer = new StringBuilder(32768);
                var length = SearchPathW(null, name, ".dll", (uint)buffer.Capacity, buffer, 0);
                if (length == 0 || length >= buffer.Capacity)
                    throw new NtFileException(NtStatus.ObjectNameNotFound, $"native image path could not be resolved: '{name}'");
                path = buffer.ToString();
            }
        }
        fs.ValidateImagePath(path);
        return path;
    }

    private static string ModulePath(nint module)
    {
        var buffer = new StringBuilder(32768);
        var length = GetModuleFileNameW(module, buffer, (uint)buffer.Capacity);
        if (length == 0 || length >= buffer.Capacity)
            throw new NtFileException(NtStatus.AccessDenied, $"native image path could not be verified: 0x{module:X}");
        return buffer.ToString();
    }

    private void Check(nint module)
    {
        var fs = fileSystem();
        if (fs.RestrictImageLoadsToDrives) fs.ValidateImagePath(ModulePath(module));
    }

    public ulong Resolve(string moduleName, string? exportName, ushort? ordinal, out string detail) =>
        inner.Resolve(Check(moduleName), exportName, ordinal, out detail);
    public nint GetModuleHandle(string moduleName) => inner.GetModuleHandle(Check(moduleName));
    public ulong LoadLibrary(string moduleName) => inner.LoadLibrary(Check(moduleName));
    public string? GetModuleName(nint module) => inner.GetModuleName(module);
    public nint GetProcAddress(nint module, string name) { Check(module); return inner.GetProcAddress(module, name); }
    public nint GetProcAddress(nint module, nint ordinal) { Check(module); return inner.GetProcAddress(module, ordinal); }
    public void Dispose() => inner.Dispose();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern nint GetModuleHandleW(string name);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint GetModuleFileNameW(nint module, StringBuilder name, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint SearchPathW(string? path, string file, string extension, uint size, StringBuilder buffer, nint filePart);
}
