namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Files the virtual image presents as absent to guest processes.
///
/// LogonUI offers its WinRT sign-in experience through
/// <c>Windows.Internal.UI.Logon.Controller.LogonUX</c>, which activates Windows.UI.Logon.dll via the
/// AppX package runtime this image cannot provide.  Presenting the module as missing (no file, no
/// load) reproduces an image without Windows.UI.Logon.dll, which makes LogonUI fall back to its own
/// text-mode logon experience instead of failing inside the package graph.
/// </summary>
public static class VirtualImagePolicy
{
    private static readonly HashSet<string> MissingModules = new(StringComparer.OrdinalIgnoreCase)
    {
        "Windows.UI.Logon.dll"
    };

    /// <summary>True when <paramref name="path"/> names a module the image hides.</summary>
    public static bool IsMissingModule(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        var name = path.Replace('/', '\\');
        var slash = name.LastIndexOf('\\');
        if (slash >= 0) name = name[(slash + 1)..];
        return MissingModules.Contains(name);
    }
}
