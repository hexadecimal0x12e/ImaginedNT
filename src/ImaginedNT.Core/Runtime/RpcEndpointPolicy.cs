using System.Globalization;

namespace ImaginedNT.Core.Runtime;

/// <summary>
/// Naming policy for the logon UI's private RPC endpoint.
///
/// winlogon and LogonUI derive the "WLUIP" interface UUID from the session id
/// (<c>3BDB59A0-D736-4D44-9074-C1EE%08X</c>) and rpcrt4 normally pairs that UUID with a dynamic
/// endpoint published through the endpoint mapper.  The mapper cannot answer lookups in this image,
/// so the server port is published under a deterministic name instead and the client binding is
/// completed with it, which keeps the whole exchange inside the ALPC name space.
/// </summary>
public static class RpcEndpointPolicy
{
    /// <summary>WLUIP object/interface UUID prefix shared by winlogon and the logon controller.</summary>
    public const string WluipUuidPrefix = "3BDB59A0-D736-4D44-9074-C1EE";

    /// <summary>Deterministic ncalrpc endpoint used by a session's logon UI.</summary>
    public static string WluipEndpoint(int sessionId) => $"Wluip{sessionId}";

    /// <summary>
    /// Rewrites the dynamic LRPC port rpcrt4 picks for LogonUI into the deterministic WLUIP name.
    /// Every other port keeps the name its owner asked for.
    /// </summary>
    public static string? BrokeredPortName(ImaginedProcess process, string? name)
    {
        if (name is null) return null;
        if (!Path.GetFileName(process.ImagePath).Equals("LogonUI.exe", StringComparison.OrdinalIgnoreCase)) return null;
        if (!name.StartsWith(@"\RPC Control\LRPC-", StringComparison.OrdinalIgnoreCase)) return null;
        return @"\RPC Control\" + WluipEndpoint(unchecked((int)process.SessionId));
    }

    /// <summary>True when the port name is a WLUIP logon UI endpoint, whatever index it carries.</summary>
    public static bool IsWluipEndpoint(string? name) =>
        name is not null && name.StartsWith(@"\RPC Control\Wluip", StringComparison.OrdinalIgnoreCase);

    /// <summary>Reads the session id encoded in a WLUIP interface/object UUID string.</summary>
    public static bool TryWluipSession(string? uuid, out int sessionId)
    {
        sessionId = 0;
        if (uuid is null) return false;
        var text = uuid.Trim();
        if (text.StartsWith('{')) text = text.TrimStart('{').TrimEnd('}');
        if (text.Length < WluipUuidPrefix.Length + 8) return false;
        if (!text.StartsWith(WluipUuidPrefix, StringComparison.OrdinalIgnoreCase)) return false;
        return int.TryParse(text.AsSpan(WluipUuidPrefix.Length, 8), NumberStyles.HexNumber,
            CultureInfo.InvariantCulture, out sessionId);
    }
}
