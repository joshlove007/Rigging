namespace Rigging.Contracts;

/// <summary>One reverse proxy rule.</summary>
/// <param name="Owned">Rigging made it and it hasn't been changed since, so Rigging may change or remove it.</param>
/// <param name="SentOn">
/// For a route of Rigging's Caddy that the reverse proxy in front should send here: the port on this computer it sends it
/// to. Older agents leave it out.
/// </param>
public sealed record ProxyRule(
    string ConnectionId, string ConnectionName, string Id, string Description,
    string SourceScheme, string SourceHost, int SourcePort,
    string DestinationScheme, string DestinationHost, int DestinationPort, bool Owned, int? SentOn = null);

/// <summary><c>proxy.rules</c>: every rule of every reverse proxy this agent holds.</summary>
/// <param name="Addresses">Each connection's address, by id: what <c>localhost</c> means in its rules.</param>
public sealed record ProxyRuleList(
    IReadOnlyList<ProxyRule> Rules, IReadOnlyList<string> Problems, IReadOnlyDictionary<string, string> Addresses);

/// <summary><c>proxy.save</c>: adds an HTTPS rule for a name, or changes the one Rigging made for it.</summary>
/// <param name="ConnectionId">Null for the first reverse proxy.</param>
/// <param name="Front">
/// For Rigging's Caddy (<see cref="EdgeNames.ConnectionId"/>) on a port other than 443: also have the reverse proxy on
/// this host send the name to it. Null keeps what the route had.
/// </param>
public sealed record ProxySaveArgs(
    string? ConnectionId, string SourceHost, string DestinationScheme, string DestinationHost, int DestinationPort,
    string Description, int SourcePort = 443, bool? Front = null);

/// <summary>
/// <c>proxy.delete</c>: removes a rule Rigging made, by id or else by the name and port it's for.
/// </summary>
/// <param name="ConnectionId">Null for the first reverse proxy.</param>
public sealed record ProxyDeleteArgs(string? ConnectionId, string? Id, string? SourceHost = null, int SourcePort = 443);

/// <param name="Kept">Rigging can't ever remove it (not its own, or the proxy is gone), so there's nothing to retry.</param>
public sealed record ProxyChange(
    bool Ok, string Message, string? ConnectionId = null, string? Id = null, bool Created = false, bool Kept = false);
