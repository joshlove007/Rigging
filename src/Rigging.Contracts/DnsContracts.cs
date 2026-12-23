namespace Rigging.Contracts;

/// <summary>
/// <c>dns.upsert</c>: the record an admin asks for. The type follows from the target (an IPv4 address makes an A
/// record, a host name a CNAME). Zone and credentials are the agent's own settings and never cross the channel.
/// </summary>
public sealed record DnsUpsertArgs(string Name, string Target);

/// <summary>
/// One DNS request as the agent sees it. <see cref="Code"/> is what the host CLI approves; it's null when the agent
/// refused the request, and <see cref="Message"/> then says why.
/// </summary>
public sealed record DnsRequest(
    string? Code, string Name, string Type, string Target, string State, string? Message, DateTimeOffset RequestedAt);

/// <summary><c>dns.status</c>: the newest requests first.</summary>
public sealed record DnsStatus(IReadOnlyList<DnsRequest> Requests);
