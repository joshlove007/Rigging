using System.Text.RegularExpressions;

namespace Rigging.Web.Wiring;

/// <summary>What the Wire form starts with. Only ever suggestions; the admin can change each.</summary>
public static partial class WiringDefaults
{
    public const string FallbackImage = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/docker.svg";

    /// <summary><c>&lt;app&gt;.&lt;domain&gt;</c>, the domain taken from the first address that has one.</summary>
    public static string Host(string app, params Uri?[] addresses)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(addresses);
        var label = NotLabel().Replace(app.ToLowerInvariant(), "-").Trim('-');
        foreach (var address in addresses)
        {
            if (address is { HostNameType: UriHostNameType.Dns } && address.IdnHost.TrimEnd('.').Split('.') is { Length: >= 2 } parts)
            {
                return $"{label}.{string.Join('.', parts.Length > 2 ? parts[1..] : parts)}".ToLowerInvariant();
            }
        }

        return "";
    }

    [GeneratedRegex("[^a-z0-9]+")]
    private static partial Regex NotLabel();
}
