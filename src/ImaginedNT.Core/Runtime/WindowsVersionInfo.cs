using System.Globalization;
using System.Text;
using Microsoft.Win32;

namespace ImaginedNT.Core.Runtime;

/// <summary>Windows installation version and build branch (semester) metadata.</summary>
public sealed record WindowsVersionInfo(Version Version, string? BuildBranch)
{
    /// <summary>The Windows release semester name, as stored in the BuildBranch registry value.</summary>
    public string? Semester => BuildBranch;

    /// <summary>Reads version metadata from a Windows installation directory or volume root.</summary>
    public static WindowsVersionInfo ReadFromInstallation(string installationRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installationRoot);
        var root = Path.GetFullPath(installationRoot);
        var directoryName = Path.GetFileName(Path.TrimEndingDirectorySeparator(root));
        var windowsDirectory = directoryName.Equals("Windows", StringComparison.OrdinalIgnoreCase)
            ? root
            : Path.Combine(root, "Windows");
        return ReadFromSoftwareHive(Path.Combine(windowsDirectory, "System32", "config", "SOFTWARE"));
    }

    /// <summary>Reads version metadata from an offline Windows SOFTWARE registry hive.</summary>
    public static WindowsVersionInfo ReadFromSoftwareHive(string softwareHivePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(softwareHivePath);
        var hive = RegistryHiveFile.Open(Path.GetFullPath(softwareHivePath));
        var currentVersion = RegistryStore.Find(hive.Root, @"Microsoft\Windows NT\CurrentVersion")
            ?? throw new InvalidDataException("The SOFTWARE hive does not contain the Windows CurrentVersion key.");

        return Read(name =>
        {
            if (!currentVersion.Values.TryGetValue(name, out var value)) return null;
            return value.Type switch
            {
                1 or 2 when (value.Data.Length & 1) == 0 => Encoding.Unicode.GetString(value.Data).TrimEnd('\0'),
                4 when value.Data.Length == sizeof(uint) => BitConverter.ToUInt32(value.Data),
                _ => null
            };
        });
    }

    /// <summary>Reads version metadata from the host machine's Windows registry.</summary>
    public static WindowsVersionInfo ReadFromHost()
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("The host Windows registry is only available on Windows.");

        using var key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default)
            .OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion")
            ?? throw new InvalidDataException("The host registry does not contain the Windows CurrentVersion key.");
        return Read(name => key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames));
    }

    private static WindowsVersionInfo Read(Func<string, object?> readValue)
    {
        var major = ReadNumber(readValue("CurrentMajorVersionNumber"));
        var minor = ReadNumber(readValue("CurrentMinorVersionNumber"));
        if (major is null || minor is null)
        {
            var currentVersion = ReadString(readValue("CurrentVersion"));
            if (!System.Version.TryParse(currentVersion, out var parsedVersion))
                throw new InvalidDataException("Windows registry major/minor version values are missing or invalid.");
            major ??= parsedVersion.Major;
            minor ??= parsedVersion.Minor;
        }

        var build = ReadNumber(readValue("CurrentBuildNumber")) ?? ReadNumber(readValue("CurrentBuild"));
        if (build is null)
            throw new InvalidDataException("Windows registry build number is missing or invalid.");

        var revision = ReadNumber(readValue("UBR")) ?? 0;
        var version = new Version(major.Value, minor.Value, build.Value, revision);
        var buildBranch = ReadString(readValue("BuildBranch"));
        return new WindowsVersionInfo(version, string.IsNullOrWhiteSpace(buildBranch) ? null : buildBranch);
    }

    private static int? ReadNumber(object? value)
    {
        if (value is null) return null;
        var text = Convert.ToString(value, CultureInfo.InvariantCulture);
        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number >= 0
            ? number
            : null;
    }

    private static string? ReadString(object? value) => value switch
    {
        string text => text.TrimEnd('\0'),
        _ => null
    };
}
