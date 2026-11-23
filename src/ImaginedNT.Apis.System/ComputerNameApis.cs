using System.Text;
using ImaginedNT.Core.Nt;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class ComputerNameApis
{
    static ComputerNameApis() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

    private static string ReadName(RegistryStore store, string path, string name)
    {
        var key = RegistryStore.Find(store.Root(0x80000002), path);
        return key is not null && key.Values.TryGetValue(name, out var value) && value.Type is 1 or 2
            ? Encoding.Unicode.GetString(value.Data).TrimEnd('\0') : "";
    }

    internal static string Name(ApiCallContext c, uint format)
    {
        if (c.Runtime.Installation is null) return format is 2 or 6 ? "" : "IMAGINEDNT";
        var store = RegistryStore.Get(c.Runtime, c.Process.FileSystem.Root);
        lock (store.Gate)
        {
            const string control = @"SYSTEM\CurrentControlSet\Control\ComputerName\";
            const string tcpip = @"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
            var computer = ReadName(store, control + (format >= 4 ? "ComputerName" : "ActiveComputerName"), "ComputerName");
            if (computer.Length == 0) computer = ReadName(store, control + "ComputerName", "ComputerName");
            if (format is 0 or 4) return computer;
            var host = ReadName(store, tcpip, format >= 4 ? "NV Hostname" : "Hostname");
            if (host.Length == 0) host = computer.ToLowerInvariant();
            var domain = ReadName(store, tcpip, format >= 4 ? "NV Domain" : "Domain");
            return format is 2 or 6 ? domain : format is 1 or 5 || domain.Length == 0 ? host : host + "." + domain;
        }
    }

    [VirtualApi("kernel32.dll", "GetComputerNameW", ApiCategory.System, "kernelbase!GetComputerNameW")]
    [VirtualApi("kernel32.dll", "GetComputerNameA", ApiCategory.System, "kernelbase!GetComputerNameA")]
    [VirtualApi("kernel32.dll", "GetComputerNameExW", ApiCategory.System, "kernelbase!GetComputerNameExW")]
    [VirtualApi("kernel32.dll", "GetComputerNameExA", ApiCategory.System, "kernelbase!GetComputerNameExA")]
    private static ulong GetName(ApiCallContext c)
    {
        var extended = c.Name.Contains("Ex");
        var i = extended ? 1 : 0;
        var format = extended ? c.Arg32(0) : 0;
        if (format > 7 || !c.Memory.IsReadable(c.Arg(i + 1), 4) || !c.Memory.IsWritable(c.Arg(i + 1), 4))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        var unicode = c.Name.EndsWith('W');
        var bytes = (unicode ? Encoding.Unicode : Encoding.GetEncoding((int)CodePageApis.SystemCodePage(c, false))).GetBytes(Name(c, format) + '\0');
        var length = (uint)bytes.Length / (unicode ? 2u : 1u);
        if (c.Arg(i) == 0 || c.Read<uint>(c.Arg(i + 1)) < length)
        {
            c.Write(c.Arg(i + 1), length);
            return BoolResult(c, false, extended ? 234 : 111);
        }
        if (!c.Memory.IsWritable(c.Arg(i), (ulong)bytes.Length)) return BoolResult(c, false, 998);
        c.WriteBytes(c.Arg(i), bytes);
        c.Write(c.Arg(i + 1), length - 1);
        return 1;
    }
}
