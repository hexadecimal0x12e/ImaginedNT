using System.Globalization;
using System.Text.Json;
using ImaginedNT.Core.Diagnostics;
using ImaginedNT.RelocationsFixer;
using Fixer = ImaginedNT.RelocationsFixer.RelocationsFixer;

try
{
    if (args.Length == 0 || args[0] is "--help" or "-h")
    {
        Console.WriteLine("""
            ImaginedNT.RelocationsFixer
              scan   <input.exe> [--json <report.json>] [--verbose]
              repair <input.exe> --output <fixed.exe> [--json <report.json>]
              verify <fixed.exe> --base <hex> [--json <report.json>]

            Scan/repair options:
              --no-data             Scan code and defined TLS fields only
              --unaligned           Also scan unaligned data pointers
              --include <hex-rva>   Add a pointer-sized field (repeatable)
              --exclude <hex-rva>   Omit a field (repeatable; takes precedence)
              --verbose             Print every candidate
              --log <path>          Write the project TraceLog

            Output files must be new and distinct from the input.
            Recovery is heuristic. Verify checks relocation arithmetic, not execution correctness.
            Exit codes: 0 success, 1 error, 2 scan found no candidates.
            """);
        return 0;
    }
    if (args.Length < 2 || args[0] is not ("scan" or "repair" or "verify"))
        throw new ArgumentException("Expected scan, repair or verify followed by an input file. Use --help.");
    var command = args[0];
    var input = Path.GetFullPath(args[1]);
    string? output = null, json = null, log = null;
    ulong? newBase = null;
    var scanData = true;
    var unaligned = false;
    var verbose = false;
    var include = new List<uint>();
    var exclude = new List<uint>();
    for (var i = 2; i < args.Length; i++)
    {
        string Value() => ++i < args.Length ? args[i] : throw new ArgumentException("Missing option value.");
        switch (args[i])
        {
            case "--output": output = Path.GetFullPath(Value()); break;
            case "--json": json = Path.GetFullPath(Value()); break;
            case "--log": log = Path.GetFullPath(Value()); break;
            case "--base": newBase = Hex(Value()); break;
            case "--include": include.Add(checked((uint)Hex(Value()))); break;
            case "--exclude": exclude.Add(checked((uint)Hex(Value()))); break;
            case "--no-data": scanData = false; break;
            case "--unaligned": unaligned = true; break;
            case "--verbose": verbose = true; break;
            default: throw new ArgumentException($"Unknown option: {args[i]}");
        }
    }
    if (command == "repair" && output is null) throw new ArgumentException("repair requires --output.");
    if (command == "verify" && newBase is null) throw new ArgumentException("verify requires --base.");
    if (command != "repair" && output is not null) throw new ArgumentException("--output requires repair.");
    if (command != "verify" && newBase is not null) throw new ArgumentException("--base requires verify.");
    var paths = new[] { input, output, json, log }.Where(p => p is not null).ToArray();
    if (paths.Distinct(StringComparer.OrdinalIgnoreCase).Count() != paths.Length)
        throw new ArgumentException("Input, output, report and log paths must be distinct.");
    foreach (var path in new[] { output, json, log }.Where(p => p is not null))
        if (File.Exists(path)) throw new IOException($"File already exists: {path}");

    using var trace = new TraceLog(Console.Error, log);
    try
    {
        var data = File.ReadAllBytes(input);
        if (command == "verify")
        {
            var check = Fixer.VerifyRebase(data, newBase!.Value);
            Report(check);
            Console.WriteLine($"Base=0x{check.NewBase:X}; entries={check.RelocationCount}; changed={check.ChangedFields}");
            Console.WriteLine("Relocation arithmetic verified; guest execution has not been tested.");
            return 0;
        }
        var options = new RelocationScanOptions
        {
            ScanData = scanData, UnalignedData = unaligned, IncludeRvas = include, ExcludeRvas = exclude
        };
        var scan = Fixer.Scan(data, options, trace);
        Report(scan);
        Console.WriteLine($"ImageBase=0x{scan.ImageBase:X}; size=0x{scan.SizeOfImage:X}; candidates={scan.Candidates.Count}");
        foreach (var group in scan.Candidates.GroupBy(c => c.Source))
            Console.WriteLine($"  {group.Key}: {group.Count()}");
        if (verbose)
            foreach (var c in scan.Candidates)
                Console.WriteLine($"RVA=0x{c.Rva:X8} file=0x{c.FileOffset:X8} type={c.Type} value=0x{c.Value:X} {c.Section} {c.Source}: {c.Evidence}");
        if (command == "scan") return scan.Candidates.Count == 0 ? 2 : 0;
        var repaired = Fixer.Repair(data, options);
        using (var stream = new FileStream(output!, FileMode.CreateNew, FileAccess.Write)) stream.Write(repaired);
        trace.Emit(TraceKind.Image, $"Wrote repaired image: {output}, {scan.Candidates.Count} relocations");
        Console.WriteLine($"Written: {output}");
        return 0;

        void Report<T>(T value)
        {
            if (json is null) return;
            using var stream = new FileStream(json, FileMode.CreateNew, FileAccess.Write);
            JsonSerializer.Serialize(stream, value, new JsonSerializerOptions { WriteIndented = true });
        }
    }
    catch (Exception ex)
    {
        trace.Error(ex.ToString());
        return 1;
    }
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

static ulong Hex(string value) => ulong.Parse(value.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? value[2..] : value,
    NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);
