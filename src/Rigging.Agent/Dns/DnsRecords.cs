using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Dns;

/// <summary>
/// The DNS ops on the configured zones (several Azure DNS connections may each have some). Rigging writes A and CNAME
/// records and marks each with a hash of exactly what it wrote (the <c>rigging</c> metadata); it changes or deletes only
/// records whose mark still matches.
/// </summary>
internal sealed partial class DnsRecords(AgentSettings settings, string stateDirectory, HttpMessageHandler handler, TimeProvider time)
    : IDisposable
{
    private const int MaxRecords = 5000;

    private static readonly TimeSpan WriteLimit = TimeSpan.FromSeconds(60);

    /// <summary>More connections than the first one.</summary>
    internal ConnectionStore? Connections { get; init; }

    /// <summary>How this agent reads its network's public address. Without it, nothing follows the address.</summary>
    internal HomeAddress? Home { get; init; }

    /// <summary>DuckDNS names count as zones of their own when this is set.</summary>
    internal DuckDns? Duck { get; init; }

    private readonly SemaphoreSlim _duck = new(1, 1);

    // When each DuckDNS name's address was last set from here.
    private readonly Dictionary<string, DateTimeOffset> _duckSet = new(StringComparer.Ordinal);

    private IReadOnlyList<(string Zone, string Name, string Token)> DuckZones() =>
        Duck is null ? [] : Connections?.DuckZones() ?? [];

    // The DuckDNS name asked for, or the one the record's name is under. A bare label means the first when there's no
    // other DNS.
    private (string Zone, string Name, string Token)? PickDuck(string? zone, string? name)
    {
        var value = (zone ?? name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        var ducks = DuckZones();
        var found = ducks
            .Where(z => value == z.Zone || (zone is null && value.EndsWith("." + z.Zone, StringComparison.Ordinal)))
            .ToList();
        return found.Count > 0 ? found[0]
            : zone is null && ducks.Count > 0 && value.Length > 0 && !value.Contains('.', StringComparison.Ordinal) && Zones().Count == 0
                ? ducks[0]
                : null;
    }

    private async Task<DnsZone> ListDuckAsync(
        (string Zone, string Name, string Token) duck, bool zonesOnly, IReadOnlyList<string> all, CancellationToken ct)
    {
        var records = new List<DnsRecordInfo>();
        if (!zonesOnly)
        {
            if (await Duck!.ResolveAsync(duck.Name, ct) is not { } found)
            {
                return new(duck.Zone, records, $"{duck.Zone} couldn't be looked up just now.", all);
            }

            foreach (var family in found.GroupBy(a => a.AddressFamily))
            {
                var type = family.Key == AddressFamily.InterNetworkV6 ? "AAAA" : "A";
                IReadOnlyList<string> values = [.. family.Select(a => a.ToString())];
                records.Add(new("@", type, values, 60, DnsRecordOwner.Other, duck.Zone));
                records.Add(new("*", type, values, 60, DnsRecordOwner.Other, "*." + duck.Zone));
            }
        }

        return new(duck.Zone, records, null, all);
    }

    private async Task<DnsChange> UpsertDuckAsync(
        (string Zone, string Name, string Token) duck, DnsUpsertArgs args, CancellationToken ct)
    {
        var target = args.Target.Trim();
        var address = IPAddress.TryParse(target, out var parsed) ? parsed : null;
        DnsChange Result(string state, string message) => new(state, duck.Zone,
            address?.AddressFamily == AddressFamily.InterNetworkV6 ? "AAAA" : "A", target, message);
        if (address is null && target != DuckDns.Automatic)
        {
            return Result(DnsStates.Refused, $"DuckDNS takes an IP address, or \"{DuckDns.Automatic}\" for this host's public one.");
        }

        // Only saving the name itself may replace its address; a name under it can only fill in an empty one.
        var asked = args.Name.Trim().TrimEnd('.').ToLowerInvariant();
        var itself = asked == "@" || asked == "@." + duck.Zone || asked == duck.Zone || asked == duck.Name;
        // One at a time, or two rigs could both find the name empty and the second overwrite the first.
        await _duck.WaitAsync(ct);
        try
        {
            if (args.CreateOnly || !itself)
            {
                if (await Duck!.ResolveAsync(duck.Name, ct) is not { } current)
                {
                    return Result(DnsStates.Refused, $"{duck.Zone} couldn't be looked up, so its address was left alone.");
                }

                // Resolvers can go on saying it's empty for a while after it was set.
                if (current.Count > 0
                    || (_duckSet.TryGetValue(duck.Zone, out var at) && time.GetUtcNow() - at < TimeSpan.FromMinutes(15)))
                {
                    return Result(DnsStates.Unchanged, $"{duck.Zone} already has an address, which every name under it "
                        + "shares. To change it, save the name @.");
                }
            }

            using var writing = new CancellationTokenSource(WriteLimit);
            var answer = await Duck!.AddressAsync(duck.Name, duck.Token, address, writing.Token);
            if (answer.State != DnsStates.Refused)
            {
                _duckSet[duck.Zone] = time.GetUtcNow();
            }

            return Result(answer.State, answer.State != DnsStates.Applied ? answer.Message
                : $"{duck.Zone} now points at {address?.ToString() ?? "this host's public address"}, and so does every name under it.");
        }
        finally
        {
            _duck.Release();
        }
    }

    public void Dispose()
    {
        _duck.Dispose();
        handler.Dispose();
        Home?.Dispose();
    }

    public static HttpMessageHandler CreateHandler() => new SocketsHttpHandler { AllowAutoRedirect = false };

    /// <summary>The mark on a record Rigging wrote.</summary>
    internal static string Mark(string zone, string type, string name, string target, long ttl) =>
        "v2:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Create(CultureInfo.InvariantCulture, $"{zone}\n{type}\n{name}\n{target}\n{ttl}"))))[..32];

    private IReadOnlyList<DnsSettings> Zones() =>
        Connections?.Zones() ?? (settings.Dns().Settings is { } only ? [only] : []);

    /// <summary>The zone asked for, or else the longest zone the name ends in (a bare label goes to the first).</summary>
    private (DnsSettings? Zone, string Problem) Pick(string? zone, string? name)
    {
        var zones = Zones();
        if (zones.Count == 0)
        {
            return (null, settings.Dns().View.Problem ?? "Azure DNS isn't set up on this host's agent.");
        }

        if (zone is not null)
        {
            var wanted = zone.Trim().TrimEnd('.').ToLowerInvariant();
            return (zones.FirstOrDefault(z => z.Zone == wanted), $"Rigging doesn't manage the zone {wanted}.");
        }

        var value = (name ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        var match = zones.Where(z => value == z.Zone || value.EndsWith("." + z.Zone, StringComparison.Ordinal))
            .MaxBy(z => z.Zone.Length);
        return (match ?? (zones.Count == 1 || !value.Contains('.', StringComparison.Ordinal) ? zones[0] : null),
            $"That name is outside the zones {string.Join(", ", zones.Select(z => z.Zone))}.");
    }

    public Task<DnsZone> ListAsync(CancellationToken ct) => ListAsync(new DnsListArgs(), ct);

    public async Task<DnsZone> ListAsync(DnsListArgs args, CancellationToken ct)
    {
        var azureZones = Zones();
        var duckZones = DuckZones();
        var all = azureZones.Select(z => z.Zone).Concat(duckZones.Select(z => z.Zone)).ToList();
        if (PickDuck(args.Zone, null) is { } duck)
        {
            return await ListDuckAsync(duck, args.ZonesOnly, all, ct);
        }

        if (args.Zone is null && azureZones.Count == 0 && duckZones.Count > 0)
        {
            return await ListDuckAsync(duckZones[0], args.ZonesOnly, all, ct);
        }

        var (dns, problem) = Pick(args.Zone, null);
        if (dns is null)
        {
            return new(args.Zone ?? settings.Dns().View.Zone.Value, [], problem, all);
        }

        if (args.ZonesOnly)
        {
            return new(dns.Zone, [], null, all);
        }

        try
        {
            using var azure = Client(dns);
            var records = new List<DnsRecordInfo>();
            await foreach (var record in azure.ListAsync(ct))
            {
                var values = record.Values;
                var owner = record.Tag is null ? DnsRecordOwner.Other
                    : values.Count == 1 && record.Type is "A" or "CNAME"
                        && Owns(dns.Zone, record.Type, record.Name, values[0], record.Ttl, record.Tag)
                        ? DnsRecordOwner.Rigging
                        : DnsRecordOwner.RiggingChangedElsewhere;
                records.Add(new(record.Name, record.Type, values, record.Ttl, owner,
                    record.Name == "@" ? dns.Zone : $"{record.Name}.{dns.Zone}"));
                if (records.Count >= MaxRecords)
                {
                    break;
                }
            }

            return new(dns.Zone, [.. records.OrderBy(r => r.Name, StringComparer.Ordinal).ThenBy(r => r.Type, StringComparer.Ordinal)],
                null, all);
        }
        catch (Exception e) when (IsAzureFailure(e, ct))
        {
            return new(dns.Zone, [], Describe(e), all);
        }
    }

    public async Task<DnsChange> UpsertAsync(DnsUpsertArgs args, CancellationToken ct)
    {
        if (PickDuck(args.Zone, args.Name) is { } duck)
        {
            return await UpsertDuckAsync(duck, args, ct);
        }

        var (dns, problem) = Pick(args.Zone, args.Name);
        DnsChange Refused(string message) => new(DnsStates.Refused, args.Name, "", args.Target, message);
        if (dns is null)
        {
            return Refused(problem);
        }

        var wrote = false;
        try
        {
            var name = DnsNames.Relative(args.Name, dns.Zone);
            var (type, target) = DnsNames.Target(args.Target);
            var fqdn = $"{name}.{dns.Zone}";
            if (target == fqdn)
            {
                return Refused("A record can't point at itself.");
            }

            using var azure = Client(dns);
            var otherType = type == "A" ? "CNAME" : "A";
            var other = await OwnedAsync(azure, dns.Zone, otherType, name, ct);
            var current = await OwnedAsync(azure, dns.Zone, type, name, ct);
            if (other is null && current is not null && current.Target == target && current.Ttl == dns.Ttl)
            {
                return new(DnsStates.Unchanged, fqdn, type, target, "Already in place.");
            }

            if (args.CreateOnly && (other ?? current) is { } there)
            {
                return Refused($"{fqdn} already has a record, pointing at {there.Target}. Change it on the DNS page.");
            }

            // Once writing starts it finishes, even if the request is cancelled or the connection drops.
            using var writing = new CancellationTokenSource(WriteLimit);
            var write = writing.Token;
            wrote = true;

            // A name has either an A or a CNAME, so changing kind removes Rigging's old one first.
            if (other is not null)
            {
                await azure.DeleteAsync(otherType, name, other.ETag, write);
            }

            try
            {
                await azure.PutAsync(type, name, target, dns.Ttl, Mark(dns.Zone, type, name, target, dns.Ttl), current?.ETag, write);
            }
            catch (Exception e) when (other is not null && IsAzureFailure(e, CancellationToken.None))
            {
                // On its own clock: the new record may have failed by running out of time.
                using var restoring = new CancellationTokenSource(WriteLimit);
                try
                {
                    await azure.PutAsync(otherType, name, other.Target!, other.Ttl,
                        Mark(dns.Zone, otherType, name, other.Target!, other.Ttl), null, restoring.Token);
                }
                catch (Exception again) when (IsAzureFailure(again, CancellationToken.None))
                {
                    // An unconfirmed first write stays unconfirmed: the restore may fail because that record is there.
                    throw new AgentRefusal(
                        $"The new record failed, and putting the old {otherType} record for {fqdn} (to {other.Target}) back failed too. Check the zone.",
                        Lost(e) ? e : again);
                }

                throw;
            }

            return new(DnsStates.Applied, fqdn, type, target, current is null && other is null ? "Created." : "Updated.");
        }
        // A write that ran out of time is reported even when the request is already gone, so it's logged.
        catch (Exception e) when (IsAzureFailure(e, CancellationToken.None))
        {
            return wrote && Lost(e) ? Refused(Unconfirmed) with { State = DnsStates.Unknown } : Refused(Describe(e));
        }
    }

    private string FollowPath => Path.Combine(stateDirectory, "dns-follow.json");

    private readonly Lock _followLock = new();

    /// <summary>How long a new keep waits, on this agent's clock, before dns.follow may move the record.</summary>
    public static readonly TimeSpan DefaultKeepDelay = TimeSpan.FromMinutes(15);

    internal TimeSpan KeepDelay { get; set; } = DefaultKeepDelay;

    /// <summary>Whether this host's own alerts work (<see cref="Alerts.AgentAlerts.IsWorking"/>); a keep needs them.</summary>
    internal Func<bool>? AlertsWorking { get; set; }

    /// <summary>Sends an alert to this host's own target (<see cref="Alerts.AgentAlerts.Send"/>).</summary>
    internal Action<Alerts.AgentAlert>? Alert { get; set; }

    /// <param name="Names">Records that follow the public IP now.</param>
    /// <param name="Pending">Records asked for, with when they were (this agent's clock).</param>
    /// <param name="Home">The addresses the agent has read as this network's own, oldest first.</param>
    internal sealed record FollowState(List<string> Names, List<DnsKeepPending> Pending, List<string>? Home = null);

    // Enough for an address that changes daily for weeks.
    private const int HomeKept = 50;

    // The records Rigging didn't make that an admin chose to keep on the public IP, stored by the agent so the control
    // plane alone can't widen what dns.follow may rewrite: a new one waits KeepDelay, and this host's own alerts say so
    // when it's asked for and when it takes effect. Call under _followLock.
    private FollowState ReadFollow() => TryReadFollow() ?? new([], []);

    // Null when there's a list that can't be read, which mustn't be written over in passing.
    private FollowState? TryReadFollow()
    {
        try
        {
            return File.Exists(FollowPath)
                ? JsonSerializer.Deserialize<FollowState>(File.ReadAllText(FollowPath)) ?? new([], [])
                : new([], []);
        }
        catch (Exception e) when (e is IOException or JsonException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void WriteFollow(FollowState state)
    {
        Directory.CreateDirectory(stateDirectory);
        var temp = FollowPath + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(state));
        File.Move(temp, FollowPath, overwrite: true);
    }

    // For writes a move mustn't wait on: an unwritable state folder shouldn't stop it just when the address changes.
    private bool TryWriteFollow(FollowState state)
    {
        try
        {
            WriteFollow(state);
            return true;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    // The addresses read as this network's since the agent started, in case they couldn't be saved. Use under _followLock.
    private readonly HashSet<string> _homeRead = new(StringComparer.Ordinal);

    // The list as it is now: keeps whose wait is over take effect (and are alerted) first.
    private FollowState Follow()
    {
        lock (_followLock)
        {
            var state = ReadFollow();
            var now = time.GetUtcNow();
            var due = state.Pending.Where(p => p.RequestedAt + KeepDelay <= now).ToList();
            if (due.Count == 0)
            {
                return state;
            }

            var applied = state with
            {
                Names = [.. state.Names.Union(due.Select(d => d.Name), StringComparer.Ordinal)],
                Pending = [.. state.Pending.Except(due)],
            };
            if (!TryWriteFollow(applied))
            {
                // They keep waiting; the records already listed still move.
                return state;
            }

            state = applied;
            foreach (var d in due)
            {
                Alert?.Invoke(new(
                    "Dynamic DNS: a record now follows the public IP",
                    $"{d.Name} now follows this network's public IP: Rigging moves it when the address changes. Untick it on Rigging's DNS settings page to stop."));
            }

            return state;
        }
    }

    private HashSet<string> FollowList() => new(Follow().Names, StringComparer.Ordinal);

    /// <summary><c>dns.follow.list</c>: the records on this agent's dynamic DNS list, and the ones still waiting.</summary>
    public DnsFollowList FollowView()
    {
        var state = Follow();
        return new(state.Names, [.. state.Pending.Select(p => p with { At = p.RequestedAt + KeepDelay })]);
    }

    // This network's public address as the agent reads it now, remembered for later moves.
    private async Task<(IPAddress? Address, string? Problem)> ReadHomeAsync(CancellationToken ct)
    {
        if (Home is null)
        {
            return (null, "This host's agent can't check this network's public IP address.");
        }

        var (address, problem) = await Home.ReadAsync(ct);
        if (address is not null)
        {
            Remember(address.ToString());
        }

        return (address, problem);
    }

    private void Remember(string address)
    {
        lock (_followLock)
        {
            _homeRead.Add(address);
            if (TryReadFollow() is not { } state)
            {
                return;
            }

            var seen = state.Home ?? [];
            if (seen.Count > 0 && seen[^1] == address)
            {
                return;
            }

            TryWriteFollow(state with { Home = [.. seen.Where(a => a != address).Append(address).TakeLast(HomeKept)] });
        }
    }

    private bool WasHome(IPAddress address)
    {
        lock (_followLock)
        {
            return _homeRead.Contains(address.ToString()) || ReadFollow().Home?.Contains(address.ToString()) == true;
        }
    }

    /// <summary>
    /// While records are on the follow list, reads this network's address every hour, so the agent knows the one they're
    /// on before it changes.
    /// </summary>
    public async Task WatchHomeAsync(CancellationToken ct)
    {
        try
        {
            while (true)
            {
                var wait = TimeSpan.FromHours(1);
                try
                {
                    FollowState state;
                    lock (_followLock)
                    {
                        state = ReadFollow();
                    }

                    if (state.Names.Count + state.Pending.Count > 0 && (await ReadHomeAsync(ct)).Address is null)
                    {
                        wait = TimeSpan.FromMinutes(5);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException)
                {
                    // The list's folder can't be written just now; the next round tries again.
                }

                await Task.Delay(wait, time, ct);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    // Why dns.follow or dns.keep can't use this address, or null when the agent itself reads it as this network's.
    private async Task<string?> NotHomeAsync(IPAddress address, CancellationToken ct)
    {
        var (home, problem) = await ReadHomeAsync(ct);
        return home is null ? $"{problem} The record was left alone."
            : home.Equals(address) ? null
            : $"This host's agent reads this network's public IP address as {home}, not {address}, so the record was left alone.";
    }

    /// <summary>
    /// <c>dns.keep</c>: asks for an A record Rigging didn't make to go on this agent's dynamic DNS list, or takes it off
    /// (and cancels a waiting one) at once. Only a single-address A record on this network's own public address (as the
    /// agent reads it, <see cref="HomeAddress"/>) in one of the agent's Azure zones can be asked for, the apex and wildcards included, and only while this host's own alerts work: the
    /// request is alerted there, waits <see cref="KeepDelay"/>, and is alerted again when it takes effect.
    /// </summary>
    public async Task<DnsChange> KeepAsync(DnsKeepArgs args, CancellationToken ct)
    {
        DnsChange Result(string state, string name, string message) => new(state, name, "A", "", message);
        var (dns, problem) = Pick(args.Zone, args.Name);
        if (dns is null)
        {
            return Result(DnsStates.Refused, args.Name, problem);
        }

        string fqdn;
        try
        {
            var name = DnsNames.FollowName(args.Name, dns.Zone);
            fqdn = name == "@" ? dns.Zone : $"{name}.{dns.Zone}";
            if (args.Keep)
            {
                if (AlertsWorking?.Invoke() != true)
                {
                    return Result(DnsStates.Refused, fqdn,
                        $"Set up this host's own alerts first ({AgentAlertWords.Where}), so it can tell you when a record is added to its dynamic DNS list.");
                }

                using var azure = Client(dns);
                if (await azure.GetAsync("A", name, ct) is not { Target: { } target } || !IPAddress.TryParse(target, out var at) || !IsPublicV4(at))
                {
                    return Result(DnsStates.Refused, fqdn, $"{fqdn} isn't an A record on one public IPv4 address.");
                }

                // Also for a name already listed: it could be taken off while this runs.
                if (await NotHomeAsync(at, ct) is { } why)
                {
                    return Result(DnsStates.Refused, fqdn, why);
                }
            }
        }
        catch (AgentRefusal refusal)
        {
            return Result(DnsStates.Refused, args.Name, refusal.Message);
        }
        catch (Exception e) when (IsAzureFailure(e, ct))
        {
            return Result(DnsStates.Refused, args.Name, Describe(e));
        }

        var now = time.GetUtcNow();
        lock (_followLock)
        {
            var state = ReadFollow();
            if (!args.Keep)
            {
                var gone = state with
                {
                    Names = [.. state.Names.Where(n => n != fqdn)],
                    Pending = [.. state.Pending.Where(p => p.Name != fqdn)],
                };
                if (gone.Names.Count == state.Names.Count && gone.Pending.Count == state.Pending.Count)
                {
                    return Result(DnsStates.Unchanged, fqdn, "Already so.");
                }

                WriteFollow(gone);
                return Result(DnsStates.Applied, fqdn, $"{fqdn} no longer follows the public IP.");
            }

            if (state.Names.Contains(fqdn) || state.Pending.Any(p => p.Name == fqdn))
            {
                return Result(DnsStates.Unchanged, fqdn, "Already so.");
            }

            WriteFollow(state with { Pending = [.. state.Pending, new(fqdn, now)] });
        }

        var from = (now + KeepDelay).UtcDateTime.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture);
        Alert?.Invoke(new(
            "Dynamic DNS: a record was asked to follow the public IP",
            $"Rigging asked for {fqdn} to follow this network's public IP. It takes effect at {from} UTC. If you didn't ask for this, press Cancel next to it on Rigging's DNS settings page."));
        return Result(DnsStates.Applied, fqdn, $"{fqdn} follows the public IP from {from} UTC.");
    }

    // Public unicast IPv4 only: never local, private, CGNAT, multicast, documentation, 6to4 relay or broadcast.
    internal static bool IsPublicV4(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetwork && !Inventory.RegistryHttp.IsLocal(address)
        && !IPNetwork.Parse("240.0.0.0/4").Contains(address)
        && (AllowDocumentationAddresses || !Documentation.Any(n => n.Contains(address)));

    private static readonly IPNetwork[] Documentation =
    [
        IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("198.51.100.0/24"), IPNetwork.Parse("203.0.113.0/24"),
        IPNetwork.Parse("192.88.99.0/24"),
    ];

    /// <summary>For tests only: their example addresses are documentation ones.</summary>
    internal static bool AllowDocumentationAddresses { get; set; }

    /// <summary>
    /// <c>dns.follow</c> (dynamic DNS): moves one A record from <see cref="DnsFollowArgs.From"/> to
    /// <see cref="DnsFollowArgs.To"/>, the zone apex and wildcards included. Only to this network's public address as the
    /// agent reads it itself, only while the record holds exactly <c>From</c> (checked against its ETag, so a change made
    /// meanwhile wins), never a CNAME or a record with several addresses. A DuckDNS name moves only while it resolves to
    /// exactly <c>From</c>.
    /// </summary>
    public async Task<DnsChange> FollowAsync(DnsFollowArgs args, CancellationToken ct)
    {
        DnsChange Result(string state, string message) => new(state, args.Name, "A", args.To, message);
        if (!IPAddress.TryParse(args.From, out var from) || !IsPublicV4(from)
            || !IPAddress.TryParse(args.To, out var to) || !IsPublicV4(to))
        {
            return Result(DnsStates.Refused, "Dynamic DNS only moves a record between two public IPv4 addresses.");
        }

        if (PickDuck(args.Zone, null) is { } duck)
        {
            await _duck.WaitAsync(ct);
            try
            {
                if (await Duck!.ResolveAsync(duck.Name, ct) is not { } current)
                {
                    return Result(DnsStates.Refused, $"{duck.Zone} couldn't be looked up, so its address was left alone.");
                }

                var v4 = current.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
                if (v4.Count == 1 && v4[0].Equals(to))
                {
                    return Result(DnsStates.Unchanged, "Already in place.");
                }

                if (v4.Count != 1 || !v4[0].Equals(from))
                {
                    return Result(DnsStates.Refused, $"{duck.Zone} doesn't point at {from} any more, so it was left alone.");
                }

                if (await NotHomeAsync(to, ct) is { } why)
                {
                    return Result(DnsStates.Refused, why);
                }

                using var writing = new CancellationTokenSource(WriteLimit);
                var answer = await Duck!.AddressAsync(duck.Name, duck.Token, to, writing.Token);
                if (answer.State != DnsStates.Refused)
                {
                    _duckSet[duck.Zone] = time.GetUtcNow();
                }

                return Result(answer.State, answer.State == DnsStates.Applied ? $"{duck.Zone} now points at {to}." : answer.Message);
            }
            finally
            {
                _duck.Release();
            }
        }

        var (dns, problem) = Pick(args.Zone, args.Name);
        if (dns is null)
        {
            return Result(DnsStates.Refused, problem);
        }

        var wrote = false;
        try
        {
            var name = DnsNames.FollowName(args.Name, dns.Zone);
            var fqdn = name == "@" ? dns.Zone : $"{name}.{dns.Zone}";
            using var azure = Client(dns);
            if (await azure.GetAsync("A", name, ct) is not { } current)
            {
                return Result(DnsStates.Refused, $"{fqdn} has no A record any more.") with { Name = fqdn };
            }

            if (current.Target == to.ToString())
            {
                return Result(DnsStates.Unchanged, "Already in place.") with { Name = fqdn };
            }

            if (current.Target != from.ToString())
            {
                return Result(DnsStates.Refused, $"{fqdn} doesn't point at {from} any more, so it was left alone.") with { Name = fqdn };
            }

            // Rigging's own stays Rigging's (with a new mark); anyone else's only moves when it's on this agent's list.
            var ours = current.Tag is { } mark && Owns(dns.Zone, "A", name, current.Target, current.Ttl, mark);
            if (!ours && !FollowList().Contains(fqdn))
            {
                return Result(DnsStates.Refused, $"{fqdn} isn't Rigging's and isn't on this host's dynamic DNS list, so it was left alone.") with { Name = fqdn };
            }

            // Someone else's record only moves off an address that was this network's: one pointed elsewhere since stays.
            if (!ours && !WasHome(from))
            {
                return Result(DnsStates.Refused, $"{fqdn} points at {from}, which this host's agent has never read as this network's "
                    + "public IP address, so it was left alone. If it should follow, point it at your public IP.") with { Name = fqdn };
            }

            if (await NotHomeAsync(to, ct) is { } why)
            {
                return Result(DnsStates.Refused, why) with { Name = fqdn };
            }

            var tag = ours ? Mark(dns.Zone, "A", name, to.ToString(), current.Ttl) : null;
            using var writing = new CancellationTokenSource(WriteLimit);
            wrote = true;
            await azure.PutAsync("A", name, to.ToString(), current.Ttl, tag, current.ETag, writing.Token, current.Metadata);
            return Result(DnsStates.Applied, $"{fqdn} now points at {to}.") with { Name = fqdn };
        }
        catch (Exception e) when (IsAzureFailure(e, CancellationToken.None))
        {
            return wrote && Lost(e) ? Result(DnsStates.Unknown, Unconfirmed) : Result(DnsStates.Refused, Describe(e));
        }
    }

    /// <summary>A DuckDNS name's TXT record, which certificate challenges use.</summary>
    public async Task<DnsChange> TextAsync(DnsTxtArgs args, CancellationToken ct)
    {
        DnsChange Result(string state, string message) => new(state, args.Zone, "TXT", args.Value ?? "", message);
        if (PickDuck(args.Zone, null) is not { } duck)
        {
            return Result(DnsStates.Refused, "Rigging only writes TXT records on DuckDNS names it manages.");
        }

        ct.ThrowIfCancellationRequested();
        using var writing = new CancellationTokenSource(WriteLimit);
        var answer = await Duck!.TextAsync(duck.Name, duck.Token, args.Value, writing.Token);
        return Result(answer.State, answer.State != DnsStates.Applied ? answer.Message : args.Value is null ? "Cleared." : "Set.");
    }

    public async Task<DnsChange> DeleteAsync(DnsDeleteArgs args, CancellationToken ct)
    {
        if (PickDuck(args.Zone, args.Name) is { } duck)
        {
            // The address is shared by every app under the name, so removing one app must not take it away.
            return new(DnsStates.Unchanged, args.Name, args.Type, "",
                $"Kept {duck.Zone}: every name under it shares its address.");
        }

        var (dns, problem) = Pick(args.Zone, args.Name);
        DnsChange Refused(string message) => new(DnsStates.Refused, args.Name, args.Type, "", message);
        if (dns is null)
        {
            return Refused(problem);
        }

        if (args.Type is not ("A" or "CNAME"))
        {
            return Refused("Rigging only changes A and CNAME records.");
        }

        var wrote = false;
        try
        {
            var name = DnsNames.Relative(args.Name, dns.Zone);
            var fqdn = $"{name}.{dns.Zone}";
            using var azure = Client(dns);
            if (await OwnedAsync(azure, dns.Zone, args.Type, name, ct) is not { } current)
            {
                return new(DnsStates.Unchanged, fqdn, args.Type, "", "Already gone.");
            }

            using var writing = new CancellationTokenSource(WriteLimit);
            wrote = true;
            await azure.DeleteAsync(args.Type, name, current.ETag, writing.Token);
            return new(DnsStates.Applied, fqdn, args.Type, current.Target!, "Deleted.");
        }
        catch (Exception e) when (IsAzureFailure(e, CancellationToken.None))
        {
            return wrote && Lost(e) ? Refused(Unconfirmed) with { State = DnsStates.Unknown } : Refused(Describe(e));
        }
    }

    /// <summary>Signs in and reads the zone with these settings.</summary>
    public async Task<(bool Ok, string Message)> TestAsync(DnsSettings dns, CancellationToken ct)
    {
        try
        {
            using var azure = Client(dns);
            var count = await azure.CountRecordSetsAsync(ct);
            return (true, $"Connected to the zone {dns.Zone} ({count} record sets). Writing also needs the DNS Zone Contributor role on it.");
        }
        catch (Exception e) when (IsAzureFailure(e, ct))
        {
            return (false, Describe(e));
        }
    }

    /// <summary>The record there now, or null when the name is free.</summary>
    /// <exception cref="AgentRefusal">Something there isn't Rigging's to change.</exception>
    private async Task<RecordSet?> OwnedAsync(AzureDnsClient azure, string zone, string type, string name, CancellationToken ct)
    {
        var current = await azure.GetAsync(type, name, ct);
        if (current is null)
        {
            return null;
        }

        return current is { Target: { } target, Tag: { } tag } && Owns(zone, type, name, target, current.Ttl, tag)
            ? current
            : throw new AgentRefusal(
                $"{name}.{zone} already has a {type} record that Rigging didn't create (or that was changed since), so it's left alone.");
    }

    private bool Owns(string zone, string type, string name, string target, long ttl, string tag) =>
        tag == Mark(zone, type, name, target, ttl) || LegacyOwns(zone, type, name, target, ttl, tag);

    /// <summary>Records written before marks were hashes carry the code of an applied plan in <c>plans/</c>.</summary>
    private bool LegacyOwns(string zone, string type, string name, string target, long ttl, string tag)
    {
        if (!PlanCode().IsMatch(tag))
        {
            return false;
        }

        try
        {
            using var plan = JsonDocument.Parse(File.ReadAllText(Path.Combine(stateDirectory, "plans", tag + ".json")));
            var root = plan.RootElement;
            var payload = root.GetProperty("payload");
            return root.GetProperty("state").GetString() is "applied" or "approved" or "failed"
                && payload.GetProperty("zone").GetString() == zone && payload.GetProperty("name").GetString() == name
                && payload.GetProperty("type").GetString() == type && payload.GetProperty("target").GetString() == target
                && payload.GetProperty("ttl").GetInt64() == ttl;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException
            or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            return false;
        }
    }

    private AzureDnsClient Client(DnsSettings dns) =>
        new(dns, AzureDnsClient.CreateHttpClient(handler), time);

    private static bool IsAzureFailure(Exception e, CancellationToken ct) =>
        e is AgentRefusal or HttpRequestException or IOException or UnauthorizedAccessException
        || (e is OperationCanceledException && !ct.IsCancellationRequested);

    private const string Unconfirmed = "Azure didn't confirm the write, so it may or may not have been made. Check the zone.";

    // No answer, or a server error: unlike a refusal, the write may have happened.
    private static bool Lost(Exception? e) =>
        e is HttpRequestException or IOException or OperationCanceledException || (e is AgentRefusal && Lost(e.InnerException));

    private static string Describe(Exception e) =>
        e is AgentRefusal ? e.Message : "The agent couldn't reach Azure or read its files.";

    [GeneratedRegex(@"^[0-9A-F]{4}-[0-9A-F]{4}\z")]
    private static partial Regex PlanCode();
}
