namespace Rigging.Contracts;

/// <summary>Who a record set belongs to. Rigging changes only <see cref="Rigging"/> ones.</summary>
public enum DnsRecordOwner
{
    Other,

    Rigging,

    /// <summary>Rigging made it, but it was changed elsewhere since, so it's left alone.</summary>
    RiggingChangedElsewhere,
}

/// <param name="Name">Relative to the zone; <c>@</c> is the zone itself.</param>
/// <param name="FullName">The whole name, which <c>dns.delete</c> takes.</param>
public sealed record DnsRecordInfo(
    string Name, string Type, IReadOnlyList<string> Values, long Ttl, DnsRecordOwner Owner, string FullName);

/// <summary><c>dns.list</c>: the zone's records, or <see cref="Problem"/> says why they can't be read.</summary>
/// <param name="Zones">Every zone this host's agent manages.</param>
public sealed record DnsZone(
    string? Zone, IReadOnlyList<DnsRecordInfo> Records, string? Problem = null, IReadOnlyList<string>? Zones = null);

/// <param name="Zone">Null for the first.</param>
/// <param name="ZonesOnly">Just which zones there are, without asking Azure.</param>
public sealed record DnsListArgs(string? Zone = null, bool ZonesOnly = false);

/// <summary>
/// <c>dns.upsert</c>: creates the record, or updates Rigging's own. The type follows from the target (an IPv4 address
/// makes an A record, a host name a CNAME). Zone and credentials are the agent's own settings.
/// </summary>
/// <param name="CreateOnly">Refuse to change a record that's already there, even one of Rigging's.</param>
/// <param name="Zone">Null picks the zone the name ends in.</param>
public sealed record DnsUpsertArgs(string Name, string Target, bool CreateOnly = false, string? Zone = null);

/// <summary><c>dns.delete</c>: removes one of Rigging's own records.</summary>
public sealed record DnsDeleteArgs(string Name, string Type, string? Zone = null);

/// <summary><c>dns.txt</c>: sets a DuckDNS name's TXT record, or clears it when <see cref="Value"/> is null.</summary>
/// <param name="Zone">Such as <c>myhome.duckdns.org</c>.</param>
public sealed record DnsTxtArgs(string Zone, string? Value = null);

/// <summary>
/// <c>dns.follow</c>: points the A record <see cref="Name"/> (a full name, <c>@</c>-free: the zone itself for the apex,
/// <c>*.zone</c> for the wildcard) in <see cref="Zone"/> at <see cref="To"/>, only if it holds exactly one address and
/// that is <see cref="From"/>. A record Rigging didn't make keeps having no Rigging mark.
/// </summary>
public sealed record DnsFollowArgs(string Zone, string Name, string From, string To);

/// <summary>Puts a record Rigging didn't make on the agent's dynamic DNS list (<paramref name="Keep"/>), or takes it off.</summary>
public sealed record DnsKeepArgs(string Zone, string Name, bool Keep);

/// <summary>A record asked to follow the public IP, waiting until <paramref name="At"/> (the agent's clock).</summary>
public sealed record DnsKeepPending(string Name, DateTimeOffset RequestedAt, DateTimeOffset? At = null);

/// <summary>The records on an agent's dynamic DNS list, and the ones still waiting.</summary>
public sealed record DnsFollowList(IReadOnlyList<string> Names, IReadOnlyList<DnsKeepPending> Pending);

public static class DnsStates
{
    public const string Applied = "applied";

    /// <summary>It was already so.</summary>
    public const string Unchanged = "unchanged";

    /// <summary>Not done, and <see cref="DnsChange.Message"/> says why.</summary>
    public const string Refused = "refused";

    /// <summary>The agent's answer was lost: it may or may not be done.</summary>
    public const string Unknown = "unknown";
}

public sealed record DnsChange(string State, string Name, string Type, string Target, string? Message = null);

/// <summary>What DuckDNS's own answers say, so the control plane can tell DuckDNS's refusal from the agent's.</summary>
public static class DuckDnsAnswers
{
    /// <summary>DuckDNS answered "KO": a wrong token, or a name that isn't the account's.</summary>
    public const string Refused = "DuckDNS refused. Check the token, and that the name is one of yours.";
}
