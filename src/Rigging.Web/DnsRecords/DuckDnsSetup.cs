using System.Net;
using System.Text.RegularExpressions;
using Rigging.Contracts;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Settings;

namespace Rigging.Web.DnsRecords;

/// <summary>What <see cref="DuckDnsSetup.ConnectAsync"/> did.</summary>
/// <param name="Zone">The full name, such as <c>myhome.duckdns.org</c>, once it's connected.</param>
/// <param name="AddressSet">DuckDNS took the token and the address.</param>
/// <param name="Warning">It worked, but <see cref="Message"/> says something to check.</param>
public sealed record DuckDnsSetupResult(bool Ok, string Message, string? Zone = null, bool AddressSet = false, bool Warning = false);

/// <summary>
/// "I don't have a domain": connects a free DuckDNS name in one step. It saves the connection on a host's agent, then
/// sets the name's address the way Rig does, which is also the only way to check a DuckDNS token. A token DuckDNS
/// refuses doesn't leave a connection behind.
/// </summary>
public sealed partial class DuckDnsSetup(IServiceScopeFactory scopes, ConnectionsService connections, DnsService dns) : IDisposable
{
    public const string Suffix = ".duckdns.org";

    // One setup at a time, so two clicks or two tabs can't both find the name free and both save it.
    private readonly SemaphoreSlim _one = new(1, 1);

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

    /// <summary>
    /// DuckDNS itself said no (a wrong token, or a name that isn't the account's). Other refusals come from the agent
    /// or the channel (not connected, busy, an old agent) and say nothing about the token.
    /// </summary>
    internal static bool TokenRefused(DnsChange change) =>
        change.State == DnsStates.Refused && change.Message == DuckDnsAnswers.Refused;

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

        await _one.WaitAsync(ct);
        try
        {
            return await ConnectOneAsync(hostId, name, token.Trim(), actor, ct);
        }
        finally
        {
            _one.Release();
        }
    }

    private async Task<DuckDnsSetupResult> ConnectOneAsync(string hostId, string name, string token, Actor actor, CancellationToken ct)
    {
        var zone = name + Suffix;
        var list = await connections.ListConnectionsAsync(ct);
        if (list.Hosts.FirstOrDefault(h => h.HostId == hostId) is not { } host)
        {
            return new(false, "There's no such host.");
        }

        if (!host.Connected || host.Problem is not null)
        {
            return new(false, $"{host.Name} isn't answering right now: {host.Problem ?? "it isn't connected"}");
        }

        if (!host.CanReceiveSecrets)
        {
            return new(false, $"Update {host.Name}'s agent so it can keep secrets, then try again.");
        }

        if (list.Connections.FirstOrDefault(c => c.Provider == ProviderCatalog.DuckDns && Names(c).Contains(name)) is { } existing)
        {
            return new(false, $"{zone} is already connected, on {existing.HostName ?? "another host"}. It's on the DNS page.");
        }

        // A host that didn't answer may keep this name already; a second connection would fight it over the address.
        if (list.Hosts.FirstOrDefault(h => !h.Connected || h.Problem is not null) is { } unknown)
        {
            return new(false, $"Rigging can't check {unknown.Name} right now, so it can't tell whether {zone} is already "
                + "connected there. Try again once it's back, or remove that host.");
        }

        var draft = new ConnectionDraft(ProviderCatalog.DuckDns, $"DuckDNS {name}",
            new Dictionary<string, string> { ["names"] = name },
            new Dictionary<string, string> { ["token"] = token }, HostId: hostId);
        var saved = await connections.SaveConnectionAsync(draft, actor, ct);
        if (!saved.Ok)
        {
            return new(false, saved.Message);
        }

        IReadOnlyList<IPAddress> expected;
        string target;
        await using (var scope = scopes.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            expected = await PublicAddressSettings.GetAsync(db, ct);
            target = await PublicAddressSettings.DuckDnsTargetAsync(db, ct);
        }

        var change = await dns.SaveAsync(hostId, zone, target, actor, CancellationToken.None);
        if (change.State is DnsStates.Applied or DnsStates.Unchanged)
        {
            return await DescribeAsync(hostId, zone, target, expected, ct);
        }

        if (TokenRefused(change))
        {
            // Take the connection away again rather than leave one with a token that can't work.
            var removed = saved.Id is { } key
                ? await connections.DeleteConnectionAsync(key, actor, CancellationToken.None)
                : new ConnectionReply(false, "Rigging didn't get the new connection's id.");
            return new(false, removed.Ok
                ? $"{DuckDnsAnswers.Refused} Nothing was kept, so you can try again."
                : $"{DuckDnsAnswers.Refused} The connection was saved but couldn't be removed ({removed.Message}). "
                    + $"Remove \"DuckDNS {name}\" under DNS providers below, then try again.");
        }

        return new(true, $"{zone} is connected, but its address wasn't set: {change.Message ?? "no answer"} "
            + "Try Set address on the DNS page in a minute.", zone, Warning: true);
    }

    // Says where the name points now, as the agent looks it up, and whether that's the public IP Settings expects.
    private async Task<DuckDnsSetupResult> DescribeAsync(
        string hostId, string zone, string target, IReadOnlyList<IPAddress> expected, CancellationToken ct)
    {
        var view = await dns.ListAsync(hostId, zone, ct);
        var resolved = view.Records.Where(r => r.FullName == zone).SelectMany(r => r.Values)
            .Select(v => IPAddress.TryParse(v, out var ip) ? ip : null).OfType<IPAddress>().ToList();
        var shown = string.Join(", ", resolved);
        if (target != "auto")
        {
            return resolved.Count == 0 || resolved.Any(a => a.ToString() == target)
                ? new(true, $"{zone} now points at {target}, your public IP from Settings.", zone, AddressSet: true)
                : new(true, $"{zone} was set to {target}, your public IP from Settings. Lookups still show {shown}, "
                    + "which can take a few minutes to catch up.", zone, AddressSet: true, Warning: true);
        }

        if (resolved.Count == 0)
        {
            return new(true, $"DuckDNS set {zone} to the address it saw this host's agent call from, but Rigging couldn't "
                + "look it up yet. Check the DNS page in a few minutes.", zone, AddressSet: true, Warning: true);
        }

        if (expected.Count > 0 && !resolved.Any(expected.Contains))
        {
            return new(true, $"{zone} now points at {shown}, the address DuckDNS saw this host's agent call from. That "
                + $"isn't one of the public IPs in Settings ({PublicAddressSettings.Format(expected)}): check the agent "
                + "doesn't go out through a VPN or a second line.", zone, AddressSet: true, Warning: true);
        }

        return new(true, $"{zone} now points at {shown}, the address DuckDNS saw this host's agent call from.", zone, AddressSet: true);
    }

    private static HashSet<string> Names(Connections.ConnectionInfo connection) =>
        [.. (connection.Values.GetValueOrDefault("names")?.Value ?? "")
            .Split(['\n', ',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(n => ParseName(n).Name).OfType<string>()];

    public void Dispose() => _one.Dispose();

    [GeneratedRegex(@"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z")]
    private static partial Regex Label();
}
