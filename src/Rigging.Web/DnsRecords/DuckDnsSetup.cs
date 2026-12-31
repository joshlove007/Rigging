using System.Text.RegularExpressions;
using Rigging.Contracts;
using Rigging.Web.Connections;
using Rigging.Web.Engine;

namespace Rigging.Web.DnsRecords;

/// <summary>What <see cref="DuckDnsSetup.ConnectAsync"/> did.</summary>
/// <param name="Zone">The full name, such as <c>myhome.duckdns.org</c>, once it's connected.</param>
/// <param name="AddressSet">DuckDNS took the token and now points the name at the host.</param>
public sealed record DuckDnsSetupResult(bool Ok, string Message, string? Zone = null, bool AddressSet = false);

/// <summary>
/// "I don't have a domain": connects a free DuckDNS name in one step. It saves the connection on a host's agent, then
/// points the name at that host's public IP, which is also the only way to check a DuckDNS token. A token DuckDNS
/// refuses doesn't leave a broken connection behind.
/// </summary>
public sealed partial class DuckDnsSetup(ConnectionsService connections, DnsService dns)
{
    public const string Suffix = ".duckdns.org";

    /// <summary>
    /// The DuckDNS name in what someone typed or pasted (<c>myhome</c>, <c>myhome.duckdns.org</c> or its web address),
    /// or a sentence saying what's wrong.
    /// </summary>
    public static (string? Name, string? Problem) ParseName(string? text)
    {
        var name = (text ?? "").Trim().ToLowerInvariant();
        foreach (var scheme in (string[])["https://", "http://"])
        {
            if (name.StartsWith(scheme, StringComparison.Ordinal))
            {
                name = name[scheme.Length..];
            }
        }

        name = name.Split('/')[0].TrimEnd('.');
        if (name.EndsWith(Suffix, StringComparison.Ordinal))
        {
            name = name[..^Suffix.Length];
        }

        return name.Length == 0 ? (null, "Enter the name you made on DuckDNS, such as myhome.")
            : name.Contains('.', StringComparison.Ordinal)
                ? (null, $"Enter just the first part, such as {name.Split('.')[^1]}, without the dots.")
            : !Label().IsMatch(name)
                ? (null, "A DuckDNS name has only letters, digits and dashes, and doesn't start or end with a dash.")
            : (name, null);
    }

    public async Task<DuckDnsSetupResult> ConnectAsync(string? hostId, string? nameText, string? token, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var (name, problem) = ParseName(nameText);
        if (name is null)
        {
            return new(false, problem!);
        }

        if (string.IsNullOrWhiteSpace(token))
        {
            return new(false, "Paste the token from the top of your DuckDNS page.");
        }

        if (string.IsNullOrWhiteSpace(hostId))
        {
            return new(false, "Choose the host whose agent keeps the token.");
        }

        var zone = name + Suffix;
        if ((await dns.ZonesAsync(ct)).Any(z => z.Zone == zone))
        {
            return new(false, $"{zone} is already connected. It's on the DNS page.");
        }

        var draft = new ConnectionDraft(ProviderCatalog.DuckDns, $"DuckDNS {name}",
            new Dictionary<string, string> { ["names"] = name },
            new Dictionary<string, string> { ["token"] = token.Trim() }, HostId: hostId);
        var saved = await connections.SaveConnectionAsync(draft, actor, ct);
        if (!saved.Ok)
        {
            return new(false, saved.Message);
        }

        // "auto" lets DuckDNS use the address the agent calls from: the host's public IP.
        var change = await dns.SaveAsync(hostId, zone, "auto", actor, ct);
        if (change.State is DnsStates.Applied or DnsStates.Unchanged)
        {
            return new(true, $"{zone} now points at this host's public IP.", zone, AddressSet: true);
        }

        if (change.State == DnsStates.Refused && saved.Id is { } key)
        {
            // A wrong token or someone else's name: take the connection away again rather than leave one that can't work.
            await connections.DeleteConnectionAsync(key, actor, CancellationToken.None);
            return new(false, change.Message ?? "DuckDNS refused. Check the token, and that the name is one of yours.");
        }

        return new(true, $"{zone} is connected, but DuckDNS didn't confirm the address ({change.Message ?? "no answer"}). "
            + "Try Set address on the DNS page in a minute.", zone);
    }

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex Label();
}
