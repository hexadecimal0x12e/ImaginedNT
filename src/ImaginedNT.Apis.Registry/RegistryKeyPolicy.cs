namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Registry keys the virtual image hides from the guest.
///
/// WinRT activatable classes whose implementation needs the AppX package runtime cannot work in
/// this image (there is no package graph).  Presenting their <c>ActivatableClassId</c> entries as
/// unregistered makes the activation fail the same way it does on an image where the backing
/// assembly is missing, which is the documented trigger for LogonUI's text-mode logon fallback.
/// </summary>
internal static class RegistryKeyPolicy
{
    private static readonly string[] HiddenKeySuffixes =
    [
        @"ActivatableClassId\Windows.Internal.UI.Logon.Controller.LogonUX"
    ];

    /// <summary>True when <paramref name="path"/> names a key that must look absent.</summary>
    internal static bool IsHidden(string? path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        var normalized = path.TrimEnd('\\');
        foreach (var suffix in HiddenKeySuffixes)
            if (normalized.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }
}
