using System.Globalization;
using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Wiring;

namespace Rigging.Web.Drift;

/// <summary>One thing Rigging set up that isn't as it left it. Names and addresses in it are untrusted text.</summary>
/// <param name="Serious">Something got easier to reach, so it's shown in red.</param>
/// <param name="CanPutBack">Rigging can make it again, as it was, with the same guarded write that made it.</param>
public sealed record DriftFinding(
    string Key, string Title, string Detail, bool Serious, DateTimeOffset Since, string? HostId = null, string? AppId = null,
    bool CanPutBack = false);

/// <summary>What something looked like the last time it was as Rigging made it.</summary>
/// <param name="Target">A DNS record's value, a reverse proxy rule's or gate route's destination, or a tab's address.</param>
/// <param name="Access">Who gets in to a gate route, in HomePort's words (<c>whoGetsIn</c>): group, lists and path rules.</param>
internal sealed record Seen(
    string? Target = null, string? Mode = null, string? Name = null, string? Scheme = null, string? Host = null, int Port = 0,
    string? Connection = null, string? ConnectionName = null, PortForwardSpec? Forward = null, string? Access = null);

/// <summary>
/// What one check found about one object. A null <see cref="Print"/> means it's as Rigging made it, and
/// <see cref="Now"/> becomes what's remembered.
/// </summary>
/// <param name="Source">What had to be read to know, so the object is carried over while that can't be read.</param>
/// <param name="Owner">The wiring it belongs to, or null: the object goes when the wiring does.</param>
/// <param name="Print">The state it's in, so a kept change is listed again when it changes once more.</param>
internal sealed record Observation(
    string Key, string Source, string? Owner, Seen? Now = null, string? Print = null, DriftFinding? Finding = null);

/// <param name="Announced">The <see cref="Print"/> already audited, and alerted.</param>
/// <param name="Kept">The <see cref="Print"/> an admin said to leave.</param>
internal sealed record Tracked(
    string Source, string? Owner, Seen? Seen = null, DriftFinding? Finding = null, string? Print = null, Seen? Now = null,
    string? Announced = null, string? Kept = null)
{
    public bool Listed => Finding is not null && Kept != Print;
}

/// <summary>Compares what's out there with what Rigging made, one kind of object at a time (FEAT-011).</summary>
internal static class DriftRules
{
    /// <summary>A change is alerted once it has lasted this long, so one that's being made right now isn't.</summary>
    public static readonly TimeSpan AlertAfter = TimeSpan.FromMinutes(10);

    /// <summary>Above this many records the agent stops listing, so a record that isn't listed may still be there.</summary>
    public const int ListedRecords = 5000;

    public static string DnsSource(string zone) => $"dns:{zone}";

    public static string ProxySource(string hostId, string? connectionId) => $"proxy:{hostId}/{connectionId}";

    public static string GateSource(string? portal) => $"gate:{portal}";

    public static string TabSource(string? portal) => $"tab:{portal}";

    public static string ForwardSource(string hostId, string connectionId) => $"forward:{hostId}/{connectionId}";

    public static string DnsKey(string name, string type) => $"dns|{name.ToLowerInvariant()}|{type}";

    public static string ProxyKey(string hostId, string address) => $"proxy|{hostId}|{address}";

    public static string FrontKey(string hostId, string address) => $"front|{hostId}|{address}";

    public static string GateKey(string ownerRef) => $"gate|{ownerRef}";

    public static string TabKey(string ownerRef) => $"tab|{ownerRef}";

    public static string ForwardKey(string hostId, string connectionId, string id) => $"forward|{hostId}|{connectionId}|{id}";

    /// <summary>The record a wiring made, against the zone's records as they are.</summary>
    public static Observation Dns(
        WiringDns made, string zone, IReadOnlyList<DnsRecordInfo> records, Seen? seen, string owner, string hostId, string appId,
        DateTimeOffset now)
    {
        var key = DnsKey(made.Name, made.Type);
        var source = DnsSource(zone);
        var named = records.Where(r => r.FullName.Equals(made.Name, StringComparison.OrdinalIgnoreCase)).ToList();
        var same = named.FirstOrDefault(r => r.Type == made.Type);
        var other = named.FirstOrDefault(r => r.Type is "A" or "CNAME" && r.Type != made.Type);
        // Rigging changing the record's kind (from the DNS page) isn't drift.
        if ((same ?? other) is { Owner: DnsRecordOwner.Rigging } ours)
        {
            return new(key, source, owner, new Seen(Target: string.Join(", ", ours.Values)));
        }

        Observation Changed(string print, string title, string detail, bool canPutBack = false) =>
            new(key, source, owner, Print: print, Finding: new(key, title, detail, false, now, hostId, appId, canPutBack));

        if (same is not null)
        {
            var values = string.Join(", ", same.Values);
            return Changed($"changed:{values}", $"The DNS record for {made.Name} was changed",
                $"It now points at {values}, and wasn't changed by Rigging, so Rigging leaves it alone.");
        }

        if (other is not null)
        {
            var values = string.Join(", ", other.Values);
            return Changed($"other:{other.Type}:{values}", $"The DNS record for {made.Name} was replaced",
                $"A {other.Type} record to {values} took the place of the {made.Type} record Rigging made.");
        }

        return records.Count >= ListedRecords
            ? new(key, source, owner, seen)
            : Changed("gone", $"The DNS record for {made.Name} is gone",
                seen?.Target is { } target ? $"Rigging made it, pointing at {target}." : "Rigging made it, and it isn't in the zone any more.",
                seen?.Target is { } single && !single.Contains(',', StringComparison.Ordinal));
    }

    /// <summary>A record Rigging made (not for a wiring) that someone changed since.</summary>
    public static Observation ChangedRecord(string zone, DnsRecordInfo record, DateTimeOffset now)
    {
        var key = DnsKey(record.FullName, record.Type);
        var values = string.Join(", ", record.Values);
        return new(key, DnsSource(zone), null, Print: $"changed:{values}", Finding: new(key,
            $"The DNS record for {record.FullName} was changed",
            $"It now points at {values}. Rigging made it and someone else changed it since, so Rigging leaves it alone.", false, now));
    }

    /// <summary>The reverse proxy rule a wiring made, against the host's rules.</summary>
    public static Observation Proxy(
        WiringProxy made, string address, IReadOnlyList<ProxyRule> rules, Seen? seen, string owner, string appId, DateTimeOffset now)
    {
        var key = ProxyKey(made.HostId, address);
        var source = ProxySource(made.HostId, made.ConnectionId);
        var proxy = made.ConnectionId == EdgeNames.ConnectionId ? "Caddy" : "DSM";
        var here = rules.Where(r => made.ConnectionId is null || r.ConnectionId == made.ConnectionId).ToList();
        var named = here.Where(r => r.SourceHost.Equals(address, StringComparison.OrdinalIgnoreCase) && r.SourcePort == 443).ToList();
        // By id, else by name: a rule made again has a new one.
        var rule = here.FirstOrDefault(r => r.Id == made.RuleId) ?? named.FirstOrDefault(r => r.Owned) ?? named.FirstOrDefault();
        if (rule is null)
        {
            return new(key, source, owner, Print: "gone", Finding: new(key, $"The reverse proxy rule for {address} is gone",
                seen is null
                    ? $"Rigging made it, and {proxy} doesn't list it any more."
                    : $"Rigging made it, sending to {seen.Scheme}://{seen.Host}:{seen.Port}, and {proxy} doesn't list it any more.",
                false, now, made.HostId, appId, seen is not null));
        }

        var destination = $"{rule.DestinationScheme}://{rule.DestinationHost}:{rule.DestinationPort}";
        if (rule.Owned && rule.SourceHost.Equals(address, StringComparison.OrdinalIgnoreCase))
        {
            return new(key, source, owner, new Seen(destination, Name: rule.Description, Scheme: rule.DestinationScheme,
                Host: rule.DestinationHost, Port: rule.DestinationPort, Connection: rule.ConnectionId));
        }

        return new(key, source, owner, Print: $"changed:{rule.SourceHost}:{rule.SourcePort}>{destination}", Finding: new(key,
            $"The reverse proxy rule for {address} was changed",
            $"It was changed in {proxy}, or made again by hand: {rule.SourceHost} now goes to {destination}. Rigging leaves it alone.",
            false, now, made.HostId, appId));
    }

    /// <summary>
    /// The rule DSM keeps to send a wiring's name on to Rigging's Caddy. Null when there's nothing to say: Caddy holds 443
    /// itself or its route doesn't ask for the rule, or there's no DSM connection to see it with.
    /// </summary>
    public static Observation? Front(
        WiringProxy made, string address, ProxyRuleList rules, string owner, string appId, DateTimeOffset now)
    {
        bool For(ProxyRule r) => r.SourceHost.Equals(address, StringComparison.OrdinalIgnoreCase);
        if (made.ConnectionId != EdgeNames.ConnectionId
            || rules.Rules.FirstOrDefault(r => r.ConnectionId == EdgeNames.ConnectionId && For(r)) is not { SentOn: { } port } route
            || rules.Addresses.Keys.All(id => id == EdgeNames.ConnectionId))
        {
            return null;
        }

        var key = FrontKey(made.HostId, address);
        var source = ProxySource(made.HostId, EdgeNames.ConnectionId);
        // Caddy's own route: saving it again is what asks DSM for the rule.
        var caddy = new Seen($"{route.DestinationScheme}://{route.DestinationHost}:{route.DestinationPort}", Name: route.Description,
            Scheme: route.DestinationScheme, Host: route.DestinationHost, Port: route.DestinationPort, Connection: route.ConnectionId);
        var named = rules.Rules.Where(r => r.ConnectionId != EdgeNames.ConnectionId && For(r) && r.SourcePort == 443).ToList();
        if (named.Exists(r => r.Owned && r.DestinationPort == port && IsThisComputer(r.DestinationHost)))
        {
            return new(key, source, owner, caddy);
        }

        if (named.Count == 0)
        {
            return new(key, source, owner, caddy, "gone", new(key, $"DSM's rule that sends {address} to Caddy is gone",
                $"Rigging made it, and DSM doesn't list it any more, so https://{address} doesn't reach the app.",
                false, now, made.HostId, appId, true));
        }

        var destination = $"{named[0].DestinationScheme}://{named[0].DestinationHost}:{named[0].DestinationPort}";
        return new(key, source, owner, caddy, $"changed:{destination}", new(key, $"DSM's rule that sends {address} to Caddy was changed",
            $"It was changed in DSM, or made again by hand: {address} now goes to {destination}. Rigging leaves it alone.",
            false, now, made.HostId, appId));

        static bool IsThisComputer(string host) =>
            host.Equals("localhost", StringComparison.OrdinalIgnoreCase) || (IPAddress.TryParse(host, out var ip) && IPAddress.IsLoopback(ip));
    }

    /// <summary>
    /// The gate route a wiring made. Null when there's nothing to say: it isn't there, and was never known to be (its plan
    /// may still wait for approval).
    /// </summary>
    /// <param name="was">What's tracked for it, or null when it was never seen.</param>
    public static Observation? Gate(
        WiringRecord record, IReadOnlyList<GateApp> gateApps, Tracked? was, string owner, string hostId, string appId, DateTimeOffset now)
    {
        var seen = was?.Seen;
        var key = GateKey(record.OwnerRef);
        var source = GateSource(record.Portal);
        var address = record.Address;
        Observation Changed(string print, string title, string detail, bool serious = false, Seen? current = null) =>
            new(key, source, owner, current, print, new(key, title, detail, serious, now, hostId, appId));

        if (gateApps.FirstOrDefault(g => g.OwnerRef == record.OwnerRef) is not { } route)
        {
            if (was is null && !record.Wire.Direct)
            {
                return null;
            }

            return gateApps.FirstOrDefault(g => g.Host.Equals(address, StringComparison.OrdinalIgnoreCase)) is { } another
                ? Changed($"replaced:{another.Upstream}:{another.Mode}:{another.Summary}",
                    $"The HomePort gate route for {address} was replaced",
                    $"The route Rigging made is gone, and another one sends it to {another.Upstream} ({ModeWords(another.Mode)}).",
                    another.Mode is WireAccess.Public || (seen?.Access is { } asked && another.Summary != asked))
                : Changed("gone", $"The HomePort gate route for {address} is gone",
                    "It was removed in HomePort. Unrig the app and rig it again to put it back.");
        }

        // A HomePort that stops saying who gets in doesn't forget what it last said.
        var current = new Seen(route.Upstream, route.Mode, route.Host, Access: route.Summary ?? seen?.Access);
        var moved = !route.Host.Equals(address, StringComparison.OrdinalIgnoreCase) && seen?.Name != route.Host;
        // Every change at once: keeping one that's listed remembers them all.
        var changes = new List<string>();
        if (moved)
        {
            changes.Add($"It now answers at {route.Host}.");
        }

        if (!route.Enabled)
        {
            changes.Add("It's turned off in HomePort, so the address no longer reaches the app through the gate.");
        }

        if (seen?.Target is { } before && before != route.Upstream)
        {
            changes.Add($"It now sends people to {route.Upstream} instead of {before}.");
        }

        // The mode alone misses a lower minimum group, more users or groups, and a new public path.
        var mode = seen is not null && seen.Mode != route.Mode;
        var who = seen?.Access is { } said && route.Summary is { } says && said != says;
        if (mode)
        {
            changes.Add($"Who gets in changed from \"{ModeWords(seen!.Mode)}\" to \"{ModeWords(route.Mode)}\".");
        }

        if (who)
        {
            changes.Add($"HomePort said who gets in was \"{seen!.Access}\", and now says \"{route.Summary}\".");
        }

        // What's remembered stays what it was until an admin keeps the change.
        if (changes.Count == 0)
        {
            return new(key, source, owner, current);
        }

        var what = moved ? "was renamed" : !route.Enabled ? "is turned off" : "was changed";
        // Words can't be ranked, so a change in them is red unless the mode says it's fewer people.
        var serious = (mode || who) && !(mode && Tighter(seen!.Mode, route.Mode));
        return Changed($"changed:{route.Host}:{route.Enabled}:{route.Upstream}:{route.Mode}:{route.Summary}",
            $"The HomePort gate route for {address} {what}",
            string.Join(' ', changes), serious, current);
    }

    /// <summary>A wiring's tab. Rigging only knows it made one once it has seen it.</summary>
    public static Observation? Tab(
        WiringRecord record, IReadOnlyList<Tab> tabs, Tracked? was, string owner, string hostId, string appId, DateTimeOffset now)
    {
        var key = TabKey(record.OwnerRef);
        var source = TabSource(record.Portal);
        Observation Changed(string print, string title, string detail, Seen? current = null) =>
            new(key, source, owner, current, print, new(key, title, detail, false, now, hostId, appId));

        if (tabs.FirstOrDefault(t => t.OwnerRef == record.OwnerRef) is not { } tab)
        {
            return was is null
                ? null
                : Changed("gone", $"The HomePort tab for {record.Address} is gone",
                    "It was removed in HomePort. Unrig the app and rig it again to put it back.");
        }

        var current = new Seen(tab.Url);
        return was?.Seen?.Target is { } before && before != tab.Url
            ? Changed($"changed:{tab.Url}", $"The HomePort tab for {record.Address} was changed",
                $"Its address went from {Words(before)} to {Words(tab.Url)}.", current)
            : new(key, source, owner, current);

        static string Words(string url) => url.Length == 0 ? "the gate app" : url;
    }

    /// <summary>
    /// The port forwards Rigging made on one router: the ones changed elsewhere, and the ones it saw before that are gone.
    /// </summary>
    public static IEnumerable<Observation> Forwards(
        string hostId, string connectionId, string connectionName, IReadOnlyList<PortForwardInfo> forwards,
        IReadOnlyDictionary<string, Tracked> tracked, DateTimeOffset now)
    {
        var source = ForwardSource(hostId, connectionId);
        foreach (var info in forwards)
        {
            var key = ForwardKey(hostId, connectionId, info.Id);
            var forward = info.Forward;
            var current = new Seen(Name: forward.Name, Connection: connectionId, ConnectionName: connectionName, Forward: forward);
            if (info.Owner == ForwardOwner.Rigging)
            {
                yield return new(key, source, null, current);
            }
            else if (info.Owner == ForwardOwner.RiggingChangedElsewhere)
            {
                // What Rigging made stays remembered until an admin keeps the change.
                yield return new(key, source, null, current, $"changed:{info.Revision}", new(key,
                    $"The port forward \"{forward.Name}\" was changed",
                    $"It now sends port {forward.ExternalPort} to {forward.ForwardIp}:{forward.ForwardPort}{(forward.Enabled ? "" : ", and is off")}. "
                    + "Rigging made it and someone else changed it since.", false, now, hostId));
            }
        }

        var listed = forwards.Select(f => ForwardKey(hostId, connectionId, f.Id)).ToHashSet(StringComparer.Ordinal);
        foreach (var (key, was) in tracked)
        {
            // One just like it, under another id, is the same forward made again.
            if (was.Source == source && !listed.Contains(key) && was.Seen?.Forward is { } forward
                && !forwards.Any(f => f.Forward == forward))
            {
                yield return new(key, source, null, Print: "gone", Finding: new(key,
                    $"The port forward \"{forward.Name}\" is gone",
                    string.Create(CultureInfo.InvariantCulture,
                        $"Rigging made it, sending port {forward.ExternalPort} to {forward.ForwardIp}:{forward.ForwardPort}, and it was removed outside Rigging."),
                    false, now, hostId, CanPutBack: true));
            }
        }
    }

    public static string ModeWords(string? mode) =>
        mode is null ? "unknown" : WireAccess.All.Contains(mode) ? WireAccess.Name(mode) : mode;

    // Whether the new mode surely lets in fewer people, or asks more of them; any other change of mode is red.
    // "paths" is HomePort's sign-in on some paths only.
    private static bool Tighter(string? before, string? after) =>
        before == WireAccess.Public || (before == WireAccess.LanOpen && after is WireAccess.SignIn or WireAccess.LanOnly)
        || (before == "paths" && after == WireAccess.SignIn);

    /// <summary>
    /// What's tracked after a check. An object whose source couldn't be read is carried over as it was; one that wasn't
    /// seen otherwise is forgotten.
    /// </summary>
    /// <param name="read">The sources that were read.</param>
    /// <param name="owners">The wirings there are now.</param>
    /// <param name="busy">The wirings that are changing, so they're carried over too.</param>
    /// <returns>Also the findings to alert, and the titles of those alerted before that are over.</returns>
    public static (Dictionary<string, Tracked> Tracked, IReadOnlyList<DriftFinding> Started, IReadOnlyList<string> Ended) Merge(
        IReadOnlyDictionary<string, Tracked> before, IReadOnlyList<Observation> observed, IReadOnlySet<string> read,
        IReadOnlySet<string> owners, IReadOnlySet<string> busy, DateTimeOffset now)
    {
        var after = new Dictionary<string, Tracked>(StringComparer.Ordinal);
        var started = new List<DriftFinding>();
        var ended = new List<string>();
        foreach (var seen in observed)
        {
            var was = before.GetValueOrDefault(seen.Key);
            if (seen.Print is null)
            {
                after[seen.Key] = new(seen.Source, seen.Owner, seen.Now);
                if (was is { Announced: not null, Finding: { } over })
                {
                    ended.Add(over.Title);
                }

                continue;
            }

            var finding = seen.Finding!;
            if (was?.Print == seen.Print && was.Finding is { } earlier)
            {
                finding = finding with { Since = earlier.Since };
            }

            var item = new Tracked(seen.Source, seen.Owner, was?.Seen, finding, seen.Print, seen.Now,
                was?.Announced, was?.Kept == seen.Print ? was.Kept : null);
            if (item.Listed && item.Announced != item.Print && now - finding.Since >= AlertAfter)
            {
                item = item with { Announced = item.Print };
                started.Add(finding);
            }

            after[seen.Key] = item;
        }

        foreach (var (key, was) in before)
        {
            if (!after.ContainsKey(key) && (was.Owner is null || owners.Contains(was.Owner))
                && (!read.Contains(was.Source) || (was.Owner is { } owner && busy.Contains(owner))))
            {
                after[key] = was;
            }
        }

        return (after, started, ended);
    }
}
