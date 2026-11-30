using System.Xml;
using System.Xml.Linq;
using ImaginedNT.Core.Io;
using ImaginedNT.Core.Pe;
using ImaginedNT.Core.Diagnostics;

namespace ImaginedNT.Core.Runtime;

// Bindings belong to an activation context, never to the host's loader or WinSxS store.
internal sealed class SideBySideContext
{
    private static readonly XNamespace Asm = "urn:schemas-microsoft-com:asm.v1";
    private readonly Dictionary<string, string> _files = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _visited = new(StringComparer.OrdinalIgnoreCase);
    private readonly string? _store;
    private readonly string _applicationDirectory;
    private readonly string _architecture;
    private readonly ImaginedProcess _process;
    private readonly Dictionary<string, Identity> _assemblies = new(StringComparer.OrdinalIgnoreCase);
    private readonly XDocument? _configuration;
    internal bool HasManifest { get; private set; }

    private sealed record Identity(string Name, Version Version, string Architecture, string Token, string Language, string Type)
    {
        internal static Identity Read(XElement element, string architecture, Version? defaultVersion = null) => new(
            Required(element, "name"), (string?)element.Attribute("version") is { } version ? Version.Parse(version) :
                defaultVersion ?? throw new BadImageFormatException("SxS assemblyIdentity missing version."),
            (string?)element.Attribute("processorArchitecture") is { } a && a != "*" ? a : architecture,
            (string?)element.Attribute("publicKeyToken") ?? "", (string?)element.Attribute("language") ?? "neutral",
            (string?)element.Attribute("type") ?? "win32");

        internal bool Matches(Identity other, bool version = true) =>
            Name.Equals(other.Name, StringComparison.OrdinalIgnoreCase) &&
            Architecture.Equals(other.Architecture, StringComparison.OrdinalIgnoreCase) &&
            Token.Equals(other.Token, StringComparison.OrdinalIgnoreCase) &&
            Type.Equals(other.Type, StringComparison.OrdinalIgnoreCase) &&
            (Language == "*" || Language.Equals(other.Language, StringComparison.OrdinalIgnoreCase) || other.Language == "neutral") &&
            (!version || Version == other.Version);
    }

    private SideBySideContext(ImaginedProcess process, string source, PeMachine machine)
    {
        _process = process;
        _applicationDirectory = Path.GetDirectoryName(source)!;
        _store = process.Runtime.Installation is { } installation ? Path.Combine(installation.Root, "Windows", "WinSxS") : null;
        _architecture = machine switch { PeMachine.Amd64 => "amd64", PeMachine.I386 => "x86", PeMachine.Arm64 => "arm64", _ => throw new BadImageFormatException("Unsupported SxS architecture.") };
        if (HostFileSystem.FileExists(source + ".config"))
        {
            using var stream = HostFileSystem.OpenRead(source + ".config");
            using var reader = XmlReader.Create(stream, XmlSettings());
            _configuration = XDocument.Load(reader);
        }
    }

    internal string? Resolve(string name)
    {
        if (Path.IsPathRooted(name)) return null;
        var path = _files.GetValueOrDefault(name) ?? (!Path.HasExtension(name) ? _files.GetValueOrDefault(name + ".dll") : null);
        if (path is not null && !HostFileSystem.FileExists(path)) throw new FileNotFoundException($"SxS file missing: {path}", path);
        return path;
    }

    internal static SideBySideContext Create(ImaginedProcess process, string source, uint? resourceId = null, PeImage? image = null)
    {
        source = process.FileSystem.MapImagePath(source);
        if (image is null)
        {
            var bytes = HostFileSystem.ReadAllBytes(source);
            if (bytes is [0x4D, 0x5A, ..]) image = PeImage.Parse(bytes, source);
        }
        var context = new SideBySideContext(process, source, image?.Machine ?? process.Image?.Image.Machine ?? PeMachine.Amd64);
        try
        {
            var manifest = image is null ? ReadXml(source) : ReadManifest(image, resourceId ?? (image.IsDll ? 2u : 1u), resourceId is null);
            if (manifest is null && resourceId is not null) throw new BadImageFormatException($"Manifest resource #{resourceId} missing: {source}");
            if (manifest is not null)
            {
                context.HasManifest = true;
                context.Bind(manifest, Path.GetDirectoryName(source)!);
            }
        }
        catch (Exception ex) when (ex is XmlException or FormatException)
        {
            process.Trace.Warn($"SxS manifest invalid: {source}: {ex}", process.Id);
            throw new BadImageFormatException($"Invalid SxS manifest: {source}", ex);
        }
        return context;
    }

    private static string Required(XElement element, string name) =>
        (string?)element.Attribute(name) is { Length: > 0 } value ? value : throw new BadImageFormatException($"SxS {element.Name.LocalName} missing {name}.");

    private static XDocument ReadXml(string path)
    {
        using var stream = HostFileSystem.OpenRead(path);
        return ReadXml(stream);
    }

    private static XDocument ReadXml(Stream stream)
    {
        using var reader = XmlReader.Create(stream, XmlSettings());
        var document = XDocument.Load(reader);
        if (document.Root?.Name != Asm + "assembly") throw new BadImageFormatException("Invalid SxS assembly manifest.");
        return document;
    }

    private static XmlReaderSettings XmlSettings() => new() { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 16 * 1024 * 1024 };

    private static XDocument? ReadManifest(PeImage image, uint id, bool external = true)
    {
        if (PeVersionResource.ReadResource(image, 24, id) is { } bytes)
        {
            var length = bytes.Length;
            if (bytes is [0xFF, 0xFE, ..] or [0xFE, 0xFF, ..])
            {
                while (length >= 2 && bytes[length - 1] == 0 && bytes[length - 2] == 0) length -= 2;
            }
            else
                while (length > 0 && bytes[length - 1] == 0) length--;
            using var stream = new MemoryStream(bytes, 0, length);
            return ReadXml(stream);
        }
        return external && image.Path is { } path && HostFileSystem.FileExists(path + ".manifest") ? ReadXml(path + ".manifest") : null;
    }

    private void Bind(XDocument manifest, string directory)
    {
        var root = manifest.Root!;
        foreach (var file in root.Elements(Asm + "file"))
        {
            var name = Required(file, "name");
            var path = SafeCombine(directory, name);
            if (!_files.TryAdd(name, path) && !string.Equals(_files[name], path, StringComparison.OrdinalIgnoreCase))
                throw new BadImageFormatException($"Conflicting SxS file binding: {name}");
        }
        foreach (var dependency in root.Elements(Asm + "dependency"))
        {
            var assembly = dependency.Element(Asm + "dependentAssembly");
            if (assembly?.Element(Asm + "assemblyIdentity") is not { } element) continue;
            var identity = Identity.Read(element, _architecture);
            var redirected = Redirect(identity, assembly);
            if (_visited.Contains(redirected.ToString())) continue;
            var found = FindAssembly(redirected);
            if (found is null)
            {
                if ((string?)dependency.Attribute("optional") == "yes") continue;
                _process.Trace.Warn($"SxS assembly not found: {redirected}", _process.Id);
                throw new FileNotFoundException($"SxS assembly not found: {redirected}");
            }
            var key = $"{redirected.Architecture}|{redirected.Name}|{redirected.Token}|{redirected.Language}|{redirected.Type}";
            if (_assemblies.TryGetValue(key, out var bound) && bound.Version != redirected.Version)
                throw new BadImageFormatException($"Conflicting SxS assembly versions: {bound} and {redirected}");
            _assemblies[key] = redirected;
            _visited.Add(redirected.ToString());
            Bind(found.Value.Manifest, found.Value.Directory);
            _process.Trace.Emit(TraceKind.Image, $"SxS binding: {identity.Name}, {identity.Version} -> {found.Value.Directory}", _process.Id);
        }
    }

    private Identity Redirect(Identity identity, XElement assembly)
    {
        foreach (var redirect in assembly.Elements(Asm + "bindingRedirect"))
            identity = ApplyRedirect(identity, redirect);
        var publisherPolicy = (string?)assembly.Element(Asm + "publisherPolicy")?.Attribute("apply") != "no";
        if (_configuration is not null)
            foreach (var dependent in _configuration.Descendants(Asm + "assemblyBinding")
                .Where(binding => binding.Parent?.Name.LocalName == "windows").Elements(Asm + "dependentAssembly"))
            {
                if (dependent.Element(Asm + "assemblyIdentity") is not { } target || !identity.Matches(Identity.Read(target, _architecture, identity.Version), false)) continue;
                foreach (var redirect in dependent.Elements(Asm + "bindingRedirect")) identity = ApplyRedirect(identity, redirect);
                publisherPolicy &= (string?)dependent.Element(Asm + "publisherPolicy")?.Attribute("apply") != "no";
            }
        if (!publisherPolicy || _store is null) return identity;
        var manifests = Path.Combine(_store, "Manifests");
        if (!HostFileSystem.DirectoryExists(manifests)) return identity;
        var policyName = $"policy.{identity.Version.Major}.{identity.Version.Minor}.{identity.Name}";
        foreach (var path in _process.Runtime.Installation!.SideBySideManifests.Where(p => Path.GetFileName(p).Contains("_" + policyName + "_", StringComparison.OrdinalIgnoreCase)).OrderBy(StoreVersion).ThenBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            var document = ReadXml(path);
            foreach (var dependent in document.Descendants(Asm + "dependentAssembly"))
            {
                if (dependent.Element(Asm + "assemblyIdentity") is not { } target || !identity.Matches(Identity.Read(target, _architecture, identity.Version), false)) continue;
                foreach (var redirect in dependent.Elements(Asm + "bindingRedirect")) identity = ApplyRedirect(identity, redirect);
            }
        }
        var registry = RegistryStore.Get(_process.Runtime, _process.FileSystem.Root);
        lock (registry.Gate)
        {
            var winners = RegistryStore.Find(registry.Root(0x80000002), @"SOFTWARE\Microsoft\Windows\CurrentVersion\SideBySide\Winners");
            if (winners is not null)
                foreach (var (name, key) in winners.SubKeys)
                {
                    var parts = name.Split('_');
                    if (parts.Length < 5 || !parts[0].Equals(identity.Architecture, StringComparison.OrdinalIgnoreCase) ||
                        !parts[1].Equals(identity.Name, StringComparison.OrdinalIgnoreCase) ||
                        !parts[2].Equals(identity.Token, StringComparison.OrdinalIgnoreCase) ||
                        identity.Language != "*" && !parts[3].Equals(identity.Language == "neutral" ? "none" : identity.Language, StringComparison.OrdinalIgnoreCase)) continue;
                    var versionKey = RegistryStore.Find(key, $"{identity.Version.Major}.{identity.Version.Minor}");
                    if (versionKey?.Values.TryGetValue("", out var value) == true && value.Type == 1 &&
                        Version.TryParse(System.Text.Encoding.Unicode.GetString(value.Data).TrimEnd('\0'), out var version) &&
                        version >= identity.Version)
                        return identity with { Version = version };
                }
        }
        return identity;
    }

    private static Identity ApplyRedirect(Identity identity, XElement redirect)
    {
        var range = Required(redirect, "oldVersion").Split('-');
        if (range.Length > 2) throw new BadImageFormatException("Invalid SxS version range.");
        return identity.Version >= Version.Parse(range[0]) && identity.Version <= Version.Parse(range[^1])
            ? identity with { Version = Version.Parse(Required(redirect, "newVersion")) } : identity;
    }

    private (XDocument Manifest, string Directory)? FindAssembly(Identity identity)
    {
        if (_store is not null && HostFileSystem.DirectoryExists(Path.Combine(_store, "Manifests")))
        {
            // Directory names may truncate assembly names. Match the manifest identity instead.
            var paths = _process.Runtime.Installation!.SideBySideManifests
                .Where(p => Path.GetFileName(p).StartsWith(identity.Architecture + "_", StringComparison.OrdinalIgnoreCase) &&
                    Path.GetFileName(p).Contains("_" + identity.Token + "_", StringComparison.OrdinalIgnoreCase))
                .Select(p => (Path: p, Version: StoreVersion(p)))
                .OrderByDescending(p => identity.Language != "*" && Path.GetFileNameWithoutExtension(p.Path).Split('_') is { Length: >= 5 } parts &&
                    parts[4].Equals(identity.Language, StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(p => p.Version).ThenBy(p => p.Path, StringComparer.OrdinalIgnoreCase);
            foreach (var candidate in paths)
            {
                // The directory identity is only a filter; the manifest is authoritative.
                var stem = Path.GetFileNameWithoutExtension(candidate.Path).Split('_');
                if (stem.Length < 6 || !stem[1].Contains("..") && !identity.Name.Equals(stem[1], StringComparison.OrdinalIgnoreCase)) continue;
                var document = ReadXml(candidate.Path);
                if (document.Root!.Element(Asm + "assemblyIdentity") is not { } element) continue;
                var installed = Identity.Read(element, _architecture);
                var directory = Path.Combine(_store, Path.GetFileNameWithoutExtension(candidate.Path));
                if (!HostFileSystem.DirectoryExists(directory)) continue;
                if (identity.Matches(installed)) return (document, directory);
            }
        }
        foreach (var language in Languages(identity.Language))
        {
            var root = language.Length == 0 ? _applicationDirectory : SafeCombine(_applicationDirectory, language);
            foreach (var directory in new[] { root, SafeCombine(root, identity.Name) })
            {
                var dll = SafeCombine(directory, identity.Name + ".dll");
                var manifest = SafeCombine(directory, identity.Name + ".manifest");
                var document = HostFileSystem.FileExists(dll) ? ReadManifest(PeImage.Load(_process.FileSystem.MapImagePath(dll)), 1) :
                    HostFileSystem.FileExists(manifest) ? ReadXml(manifest) : null;
                if (document?.Root?.Element(Asm + "assemblyIdentity") is { } element && identity.Matches(Identity.Read(element, _architecture)))
                    return (document, directory);
            }
        }
        return null;
    }

    private static Version? StoreVersion(string path) =>
        Path.GetFileNameWithoutExtension(path).Split('_') is { Length: >= 4 } parts && Version.TryParse(parts[3], out var version) ? version : null;

    private static IEnumerable<string> Languages(string language)
    {
        if (language is not ("*" or "neutral" or ""))
        {
            yield return language;
            var separator = language.LastIndexOf('-');
            if (separator > 0) yield return language[..separator];
        }
        yield return "";
    }

    private static string SafeCombine(string directory, string name)
    {
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directory)) + Path.DirectorySeparatorChar;
        var path = Path.GetFullPath(Path.Combine(root, name));
        if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase)) throw new BadImageFormatException($"Invalid SxS relative path: {name}");
        return path;
    }
}
