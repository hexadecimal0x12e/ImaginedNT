using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Text;
using ImaginedNT.Core.Nt;
using ImaginedNT.Core.Security;
using static ImaginedNT.Apis.ApiHelpers;

namespace ImaginedNT.Core.Runtime;

public static class UserEnvironmentApis
{
    private static readonly ConditionalWeakTable<ImaginedProcess, ConcurrentDictionary<ulong, byte>> Blocks = new();

    private static string ProfilePath(ApiCallContext c, AccessToken token)
    {
        var store = RegistryStore.Get(c.Runtime, c.Process.FileSystem.Root);
        if (store.ReadProfilePath(token.User.Sid) is { } path) return c.Process.ExpandEnvironmentVariables(path);
        return token.IsSystem ? @"C:\Windows\System32\config\systemprofile" : @"C:\Users\" + token.User.Name;
    }

    [VirtualApi("userenv.dll", "CreateEnvironmentBlock", ApiCategory.Process)]
    private static ulong CreateEnvironmentBlock(ApiCallContext c)
    {
        if (c.Arg(0) == 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        c.Write(c.Arg(0), 0UL);
        AccessToken? token = null;
        if (c.Arg(1) != 0)
        {
            var status = c.Handles.TryGet(c.Arg(1), 8, out var obj);
            if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
            if (obj is not TokenObject t) return BoolResult(c, false, Win32Error.InvalidHandle);
            if (!t.Impersonation && c.Handles.TryGet(c.Arg(1), 2, out _) != NtStatus.Success)
                return BoolResult(c, false, Win32Error.AccessDenied);
            token = t.Token;
        }
        var values = c.ArgBool(2) ? new Dictionary<string, string>(c.Process.GetEnvironmentVariables(), StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in VirtualEnvironment.Create(c.Runtime, c.Process.FileSystem.Root, token?.User.Sid, token is not null)) values[p.Key] = p.Value;
        if (token is not null)
        {
            values["USERNAME"] = token.User.Name;
            values["USERPROFILE"] = ProfilePath(c, token);
            if (values["USERPROFILE"].Length < 3 || values["USERPROFILE"][1] != ':')
                return BoolResult(c, false, Win32Error.InvalidParameter);
            values["HOMEDRIVE"] = values["USERPROFILE"][..2];
            values["HOMEPATH"] = values["USERPROFILE"][2..];
            values["APPDATA"] = values["USERPROFILE"] + @"\AppData\Roaming";
            values["LOCALAPPDATA"] = values["USERPROFILE"] + @"\AppData\Local";
        }
        else
        {
            foreach (var name in new[] { "USERNAME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA" })
                values.Remove(name);
        }
        var bytes = Encoding.Unicode.GetBytes(string.Join('\0', values.OrderBy(p => p.Key, StringComparer.OrdinalIgnoreCase)
            .Select(p => p.Key + "=" + p.Value)) + "\0\0");
        var block = c.Process.Heap.Allocate((ulong)bytes.Length);
        if (block == 0) return BoolResult(c, false, Win32Error.NotEnoughMemory);
        c.WriteBytes(block, bytes);
        Blocks.GetValue(c.Process, _ => new())[block] = 0;
        c.Write(c.Arg(0), block);
        return 1;
    }

    [VirtualApi("userenv.dll", "DestroyEnvironmentBlock", ApiCategory.Process)]
    private static ulong DestroyEnvironmentBlock(ApiCallContext c)
    {
        if (!Blocks.GetValue(c.Process, _ => new()).TryRemove(c.Arg(0), out _))
            return BoolResult(c, false, Win32Error.InvalidParameter);
        c.Process.Heap.Free(c.Arg(0));
        return 1;
    }

    [VirtualApi("userenv.dll", "GetUserProfileDirectoryW", ApiCategory.Process)]
    private static ulong GetUserProfileDirectory(ApiCallContext c)
    {
        if (c.Arg(2) == 0) return BoolResult(c, false, Win32Error.InvalidParameter);
        var status = c.Handles.TryGet(c.Arg(0), 8, out var obj);
        if (status != NtStatus.Success) return BoolResult(c, false, Win32FromStatus(status));
        if (obj is not TokenObject token) return BoolResult(c, false, Win32Error.InvalidHandle);
        var path = ProfilePath(c, token.Token);
        var capacity = c.Read<uint>(c.Arg(2));
        c.Write(c.Arg(2), checked((uint)path.Length + 1));
        if (c.Arg(1) == 0 || capacity <= path.Length) return BoolResult(c, false, Win32Error.InsufficientBuffer);
        c.WriteBytes(c.Arg(1), Encoding.Unicode.GetBytes(path + '\0'));
        return 1;
    }
}
