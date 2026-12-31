using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Alerts;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Network;
using Rigging.Web.Settings;

namespace Rigging.Web.DnsRecords;

/// <summary>Where the watcher reads this network's public IPv4 address.</summary>
public enum WanSource
{
    /// <summary>The connected router (UniFi), which knows its own WAN address.</summary>
    Router,

    /// <summary>An address service the admin picks, which answers with the caller's address as plain text.</summary>
    Echo,
}

/// <summary>Dynamic DNS (FEAT-016): off until switched on in Settings > DNS providers.</summary>
public sealed record DynamicDnsSettings
{
    public const string Key = "dns.dynamic";
    public const string SavedAction = "settings.dns.dynamic";

    public bool Enabled { get; init; }

    public WanSource Source { get; init; } = WanSource.Router;

    /// <summary>For <see cref="WanSource.Echo"/>: an https address that answers with the caller's IP, such as <c>https://api.ipify.org</c>.</summary>
    public string? EchoUrl { get; init; }

    /// <summary>A records Rigging didn't make that follow the public IP too (full names, <c>*.zone</c> and the zone itself allowed).</summary>
    public IReadOnlyList<string> Keep { get; init; } = [];

    /// <summary>What's wrong with these settings, or null.</summary>
    public string? Problem()
    {
        if (!Enabled || Source != WanSource.Echo)
        {
            return null;
        }

        return Uri.TryCreate(EchoUrl?.Trim(), UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps
            && uri.UserInfo.Length == 0 && uri.Fragment.Length == 0 && !uri.IsLoopback
            ? null
            : "Enter the address service as an https:// address, such as https://api.ipify.org.";
    }

    public static async Task<DynamicDnsSettings> GetAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == Key).Select(s => s.Value).FirstOrDefaultAsync(ct);
        try
        {
            return stored is null ? new() : JsonSerializer.Deserialize<DynamicDnsSettings>(stored) ?? new();
        }
        catch (JsonException)
        {
            return new();
        }
    }

    /// <summary>Saves and audits; returns <see cref="Problem"/> instead when there is one.</summary>
    public async Task<string?> SaveAsync(RiggingDb db, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        if (Problem() is { } problem)
        {
            return problem;
        }

        var clean = this with { EchoUrl = Source == WanSource.Echo ? EchoUrl?.Trim() : null };
        await HomePortSettings.WriteAsync(db, Key, s => s.Value = JsonSerializer.Serialize(clean), actor, address, SavedAction,
            clean.Describe(), ct);
        return null;
    }

    public string Describe() => !Enabled ? "off"
        : Source == WanSource.Router ? "on, reading the router" : $"on, asking {new Uri(EchoUrl!).Host}";
}

/// <summary>The latest check, for the page.</summary>
public sealed record DynamicDnsCheck(DateTimeOffset At, bool Ok, string Message, string? Address = null);

/// <summary>An A record that isn't Rigging's, offered on the card to keep on the public IP; <see cref="Problem"/> when a kept one moved elsewhere.</summary>
/// <param name="WaitsUntil">A keep the host's agent is still holding back (its clock), cancellable until then.</param>
public sealed record KeepCandidate(string Zone, string FullName, string? Value, bool Kept, string? Problem, string HostId = "", DateTimeOffset? WaitsUntil = null);

/// <summary>
/// Watches this network's public IPv4 address. When a new one is read twice in a row, at least
/// <see cref="ConfirmAfter"/> apart, and records haven't moved in the last <see cref="MoveEvery"/>, it points
/// Rigging's own A records, the records the admin chose to keep on the address (the wildcard and apex included) and
/// DuckDNS names from the old address to the new one, updates "Your public IP", audits it and sends a tier-0 alert.
/// A record moves only while it holds exactly the old address (the agent checks, against the record's ETag), so an edit
/// made meanwhile wins. A move that failed is retried on every check until it's done.
/// </summary>
internal sealed partial class DynamicDnsWatcher(
    IServiceScopeFactory scopes, NetworkService network, DnsService dns, IHttpClientFactory http, IConfirmCheck confirm, TimeProvider time,
    ILogger<DynamicDnsWatcher> log) : BackgroundService
{
    public const string StateKey = "dns.dynamic.state";
    public const string ChangedAction = "dns.public-address.changed";
    public const string HeldAction = "dns.public-address.held";
    public const string RetriedAction = "dns.public-address.retried";
    public const string UnreadableAction = "dns.public-address.unreadable";
    public const string KeptChangedAction = "dns.public-address.kept-changed";
    public const string KeepAction = "settings.dns.dynamic.keep";
    public const string Actor = "system (dynamic DNS)";
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);
    private const int MaxEchoBytes = 256;

    private readonly SemaphoreSlim _one = new(1, 1);
    private DynamicDnsCheck? _last;

    internal TimeSpan FirstDelay { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>A new address must be read again at least this much later before anything moves.</summary>
    internal TimeSpan ConfirmAfter { get; set; } = TimeSpan.FromMinutes(4);

    /// <summary>Records move at most once in this long; a change sooner is held, and alerted.</summary>
    internal TimeSpan MoveEvery { get; set; } = TimeSpan.FromHours(1);

    public DynamicDnsCheck? Last => Volatile.Read(ref _last);

    /// <summary>
    /// What a check remembers: old addresses whose records still have to move, whether the last read failed, a new
    /// address waiting for its second read, when records last moved, an address held by the cap, kept records that
    /// were changed elsewhere, and whether a read was refused for several listed addresses.
    /// </summary>
    internal sealed record State(
        List<string> Pending, bool Failing, string? Candidate = null, DateTimeOffset? CandidateAt = null,
        DateTimeOffset? LastMove = null, string? Held = null, List<string>? Problems = null, bool Several = false)
    {
        public List<string> Problems { get; init; } = Problems ?? [];
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstDelay, time, stoppingToken);
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    await CheckAsync(stoppingToken);
                }
                catch (Exception exception) when (exception is not OperationCanceledException)
                {
                    LogFailed(log, exception.GetType().Name);
                }

                await Task.Delay(Interval, time, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>One check, now; null when dynamic DNS is off.</summary>
    public async Task<DynamicDnsCheck?> CheckAsync(CancellationToken ct)
    {
        await _one.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var settings = await DynamicDnsSettings.GetAsync(db, ct);
            if (!settings.Enabled)
            {
                Volatile.Write(ref _last, null);
                return null;
            }

            var state = await ReadStateAsync(db, ct);
            var now = time.GetUtcNow();
            var (address, problem) = await ReadAddressAsync(settings, ct);
            if (address is null)
            {
                if (!state.Failing)
                {
                    // Once per run of failures, not every five minutes.
                    AgentAudit.Add(db, time, Actor, UnreadableAction, problem, null);
                    await WriteStateAsync(db, state with { Failing = true }, ct);
                }

                return Done(new(now, false, problem!));
            }

            state = state with { Failing = false };
            var text = address.ToString();
            var expected = await PublicAddressSettings.GetAsync(db, ct);
            var listed = expected.Where(a => a.AddressFamily == AddressFamily.InterNetwork).ToList();
            if (listed.Contains(address))
            {
                // Not new. Only moves still owed from an earlier change are retried.
                state = state with { Candidate = null, CandidateAt = null, Held = null, Several = false };
                if (state.Pending.Count == 0)
                {
                    await WriteStateAsync(db, state, ct);
                    return Done(new(now, true, $"Your public IP is still {text}.", text));
                }

                return await MoveAsync(db, settings, state, address, changed: null, ct);
            }

            if (listed.Count > 1)
            {
                // Several listed: Rigging can't tell which one this replaces, so it moves nothing.
                if (!state.Several)
                {
                    AgentAudit.Add(db, time, Actor, UnreadableAction,
                        $"Your public IP reads {text}, and Your public IP lists several IPv4 addresses, so Rigging can't tell which one changed. Nothing moved.", null);
                }

                await WriteStateAsync(db, state with { Several = true }, ct);
                return Done(new(now, false, $"Your public IP reads {text}, but Your public IP lists several IPv4 addresses, "
                    + "so Rigging can't tell which one it replaces. Dynamic DNS follows one: list only that one.", text));
            }

            if (state.Candidate != text || state.CandidateAt is not { } first || first > now)
            {
                await WriteStateAsync(db, state with { Candidate = text, CandidateAt = now }, ct);
                return Done(new(now, true, $"Your public IP reads {text}, which is new. Rigging reads it again in 5 minutes "
                    + "and moves your records only if it still says the same.", text));
            }

            if (now - first < ConfirmAfter)
            {
                return Done(new(now, true, $"Your public IP reads {text} again. Rigging confirms it on the next check, at least "
                    + $"{(int)Math.Ceiling((ConfirmAfter - (now - first)).TotalMinutes)} minutes from now.", text));
            }

            if (state.LastMove is { } moved && now - moved < MoveEvery && now >= moved)
            {
                var until = moved + MoveEvery;
                if (state.Held != text)
                {
                    // Rigging's own words: the tier-0 alert (AlertWatcher) quotes them.
                    AgentAudit.Add(db, time, Actor, HeldAction,
                        $"Your public IP now reads {text}, less than {SpanWords(MoveEvery)} after Rigging last moved your records, "
                        + $"so it held them. They move at {until.UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture)} UTC if it still reads the same.", null);
                }

                await WriteStateAsync(db, state with { Held = text }, ct);
                return Done(new(now, false, $"Your public IP now reads {text}, but records moved less than {SpanWords(MoveEvery)} ago, "
                    + $"so Rigging holds them until {until.ToLocalTime().ToString("HH:mm", CultureInfo.InvariantCulture)}.", text));
            }

            // Confirmed and allowed: the new address replaces the old one; IPv6 addresses stay as they were.
            await PublicAddressSettings.SetAsync(db, [address, .. expected.Where(a => a.AddressFamily != AddressFamily.InterNetwork)], Actor, null, ct);
            state = state with { Candidate = null, CandidateAt = null, Held = null };
            if (listed.Count == 0)
            {
                await WriteStateAsync(db, state, ct);
                return Done(new(now, true, $"Your public IP is {text}. Rigging's records will follow it from now on.", text));
            }

            var old = listed[0].ToString();
            state = state with { Pending = [.. state.Pending.Union([old], StringComparer.Ordinal).Where(a => a != text)], LastMove = now };
            return await MoveAsync(db, settings, state, address, changed: old, ct);
        }
        finally
        {
            _one.Release();
        }
    }

    private static string SpanWords(TimeSpan span) =>
        span.TotalHours >= 1 && span.TotalHours % 1 == 0 ? (span.TotalHours == 1 ? "an hour" : $"{span.TotalHours:0} hours") : $"{span.TotalMinutes:0} minutes";

    private async Task<DynamicDnsCheck> MoveAsync(
        RiggingDb db, DynamicDnsSettings settings, State state, IPAddress address, string? changed, CancellationToken ct)
    {
        var (updated, failed, problems, why) = await MoveRecordsAsync(state.Pending, address, settings.Keep, ct);
        var fresh = problems.Except(state.Problems, StringComparer.Ordinal).ToList();
        foreach (var name in fresh)
        {
            AgentAudit.Add(db, time, Actor, KeptChangedAction,
                $"{name} was changed outside Rigging, so dynamic DNS left it alone. Untick it, or point it back at your public IP.", null);
        }

        var what = Summary(updated, failed, problems, why);
        if (changed is not null || updated.Count > 0)
        {
            // Rigging's own words: the alert (AlertWatcher) quotes them.
            AgentAudit.Add(db, time, Actor, changed is not null ? ChangedAction : RetriedAction,
                changed is not null ? $"Your public IP changed from {changed} to {address}. {what}" : what, null);
        }

        await WriteStateAsync(db, state with
        {
            Pending = failed.Count == 0 ? [] : state.Pending,
            Problems = [.. state.Problems.Union(problems, StringComparer.Ordinal)],
        }, ct);
        return Done(new(time.GetUtcNow(), failed.Count == 0 && problems.Count == 0, $"Your public IP is {address}. {what}", address.ToString()));
    }

    private DynamicDnsCheck Done(DynamicDnsCheck check)
    {
        Volatile.Write(ref _last, check);
        return check;
    }

    internal static string Summary(
        IReadOnlyList<string> updated, IReadOnlyList<string> failed, IReadOnlyList<string>? problems = null, string? why = null)
    {
        var text = new StringBuilder();
        text.Append(updated.Count == 0 ? "No record needed changing." : $"Updated {Names(updated)}.");
        if (failed.Count > 0)
        {
            text.Append(CultureInfo.InvariantCulture, $" Couldn't update {Names(failed)} yet; Rigging tries again in 5 minutes.");
            if (why is not null)
            {
                text.Append(' ').Append(why);
            }
        }

        if (problems is { Count: > 0 })
        {
            text.Append(CultureInfo.InvariantCulture, $" Left {Names(problems)} alone: changed outside Rigging.");
        }

        return text.ToString();

        static string Names(IReadOnlyList<string> names) => names.Count <= 5
            ? string.Join(", ", names)
            : string.Join(", ", names.Take(5)) + $" and {names.Count - 5} more";
    }

    // Rigging's own A records, the kept ones, and DuckDNS names, that point at an old address; each moves only while
    // it's still exactly that (dns.follow checks on the agent).
    private async Task<(List<string> Updated, List<string> Failed, List<string> Problems, string? Why)> MoveRecordsAsync(
        IReadOnlyList<string> pending, IPAddress address, IReadOnlyList<string> keep, CancellationToken ct)
    {
        var updated = new List<string>();
        var failed = new List<string>();
        var problems = new List<string>();
        // Why the first record that didn't move didn't, in the agent's words.
        string? why = null;
        var actor = new Actor(Actor);
        var to = address.ToString();
        foreach (var zone in await dns.ZonesAsync(ct))
        {
            var view = await dns.ListAsync(zone.Host.Id, zone.Zone, ct);
            if (view.Problem is not null)
            {
                failed.Add(zone.Zone);
                continue;
            }

            var duck = IsDuck(zone.Zone);
            foreach (var record in view.Records.Where(r => r.Type == "A"))
            {
                var kept = keep.Contains(record.FullName, StringComparer.Ordinal);
                var ours = record.Owner == DnsRecordOwner.Rigging || kept || (duck && record.Name == "@");
                if (!ours)
                {
                    continue;
                }

                if (record.Values.Count != 1 || !pending.Contains(record.Values[0]))
                {
                    // A kept record that's on neither address was changed by someone else: shown, never overwritten.
                    if (kept && !(record.Values.Count == 1 && record.Values[0] == to))
                    {
                        problems.Add(record.FullName);
                    }

                    continue;
                }

                var change = await dns.FollowAsync(zone.Host.Id, zone.Zone, record.FullName, record.Values[0], to, actor, ct);
                if (change.State is DnsStates.Applied or DnsStates.Unchanged)
                {
                    updated.Add(record.FullName);
                }
                else if (change.State == DnsStates.Refused && change.Message?.Contains("doesn't point at", StringComparison.Ordinal) == true)
                {
                    // Changed between the listing and the write: the edit wins, and a kept one is shown as a problem.
                    if (kept)
                    {
                        problems.Add(record.FullName);
                    }
                }
                else
                {
                    failed.Add(record.FullName);
                    why ??= change.Message;
                }
            }
        }

        return (updated, failed, problems, why);
    }

    private static bool IsDuck(string zone) => zone.EndsWith(".duckdns.org", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The A records in Rigging's zones that aren't Rigging's own and point at Your public IP, plus every kept one, for
    /// the card's "Also keep these records" list. The wildcard and the apex are offered like any other.
    /// </summary>
    public async Task<IReadOnlyList<KeepCandidate>> CandidatesAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var settings = await DynamicDnsSettings.GetAsync(db, ct);
        var state = await ReadStateAsync(db, ct);
        var addresses = (await PublicAddressSettings.GetAsync(db, ct)).Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Select(a => a.ToString()).ToHashSet(StringComparer.Ordinal);
        var list = new List<KeepCandidate>();
        foreach (var zone in (await dns.ZonesAsync(ct)).Where(z => !IsDuck(z.Zone)))
        {
            var view = await dns.ListAsync(zone.Host.Id, zone.Zone, ct);
            var follow = await dns.FollowListAsync(zone.Host.Id, ct);
            foreach (var record in view.Records.Where(r => r.Type == "A" && r.Owner != DnsRecordOwner.Rigging))
            {
                var kept = settings.Keep.Contains(record.FullName, StringComparer.Ordinal);
                var value = record.Values.Count == 1 ? record.Values[0] : null;
                if (kept || (value is not null && addresses.Contains(value)))
                {
                    var problem = kept && (value is null || !addresses.Contains(value)) || state.Problems.Contains(record.FullName)
                        ? "Changed outside Rigging: it points elsewhere now, so it's left alone."
                        : null;
                    var waits = follow?.Pending.FirstOrDefault(p => p.Name == record.FullName)?.At;
                    list.Add(new(zone.Zone, record.FullName, value, kept, problem, zone.Host.Id, kept ? waits : null));
                }
            }
        }

        return list;
    }

    /// <summary>
    /// Ticks or unticks a record to keep on the public IP. Ticking one Rigging didn't make lets dynamic DNS rewrite it,
    /// so it asks the admin to confirm it's them (<paramref name="session"/>); both are audited.
    /// </summary>
    /// <returns>Whether a step-up is needed first, and why it was refused, if it was.</returns>
    public async Task<(bool NeedsStepUp, string? Problem)> KeepAsync(string fullName, bool keep, Actor actor, string? session, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var name = (fullName ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (keep && !await confirm.AllowsAsync(session, ConfirmGroup.DynamicDns, ct))
        {
            return (true, null);
        }

        var candidate = (await CandidatesAsync(ct)).FirstOrDefault(c => c.FullName == name);
        if (keep && candidate is null)
        {
            return (false, $"{name} isn't an A record on your public IP in one of Rigging's zones.");
        }

        // The agent keeps its own list, and dns.follow refuses any record that isn't Rigging's and isn't on it.
        if (candidate is not null)
        {
            var told = await dns.KeepAsync(candidate.HostId, candidate.Zone, name, keep, actor, ct);
            if (told.State is not (DnsStates.Applied or DnsStates.Unchanged))
            {
                return (false, told.Message ?? $"The host's agent didn't take {name}.");
            }
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await _one.WaitAsync(ct);
        try
        {
            var settings = await DynamicDnsSettings.GetAsync(db, ct);
            var list = settings.Keep.Where(k => k != name).ToList();
            if (keep)
            {
                list.Add(name);
            }

            await HomePortSettings.WriteAsync(db, DynamicDnsSettings.Key,
                s => s.Value = JsonSerializer.Serialize(settings with { Keep = list }), actor.Name, actor.Address, KeepAction,
                keep ? $"keep {name} on the public IP" : $"stop keeping {name} on the public IP", ct);
            if (!keep)
            {
                var state = await ReadStateAsync(db, ct);
                await WriteStateAsync(db, state with { Problems = [.. state.Problems.Where(p => p != name)] }, ct);
            }
        }
        finally
        {
            _one.Release();
        }

        return (false, null);
    }

    /// <summary>The address service asked when the admin has picked none.</summary>
    public const string DefaultEchoUrl = "https://api.ipify.org";

    /// <summary>
    /// The public IPv4 address as found now: from the router, else, when <paramref name="askService"/> (the admin asked
    /// for it), from the chosen address service or <see cref="DefaultEchoUrl"/>.
    /// </summary>
    public async Task<(IPAddress? Address, string? Problem)> DetectAsync(bool askService, CancellationToken ct)
    {
        var router = await ReadAddressAsync(new() { Source = WanSource.Router }, ct);
        if (router.Address is not null || !askService)
        {
            return router;
        }

        await using var scope = scopes.CreateAsyncScope();
        var saved = await DynamicDnsSettings.GetAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct);
        return await ReadAddressAsync(
            new() { Enabled = true, Source = WanSource.Echo, EchoUrl = saved.EchoUrl ?? DefaultEchoUrl }, ct);
    }

    /// <summary>This network's public IPv4 address, or why it can't be read.</summary>
    private async Task<(IPAddress? Address, string? Problem)> ReadAddressAsync(DynamicDnsSettings settings, CancellationToken ct)
    {
        string? text;
        string where;
        if (settings.Source == WanSource.Router)
        {
            where = "The router";
            var view = await network.GetAsync(null, ct);
            text = view.Overview?.Router?.PublicIp;
            if (text is null)
            {
                return (null, view.Problem ?? "The router didn't say its public IP.");
            }
        }
        else
        {
            where = "The address service";
            if (settings.Problem() is { } problem)
            {
                return (null, problem);
            }

            try
            {
                text = await EchoAsync(new Uri(settings.EchoUrl!), ct);
            }
            catch (Exception exception) when (exception is HttpRequestException or IOException
                || (exception is TaskCanceledException && !ct.IsCancellationRequested))
            {
                return (null, AlertNetwork.IsBlockedAddress(exception)
                    ? "The address service is on a local or private address, which can't tell your public IP."
                    : $"{new Uri(settings.EchoUrl!).Host} couldn't be reached.");
            }

            if (text is null)
            {
                return (null, $"{new Uri(settings.EchoUrl!).Host} didn't answer with an address.");
            }
        }

        if (!IPAddress.TryParse(text.Trim(), out var address) || address.AddressFamily != AddressFamily.InterNetwork
            || address.ToString() != text.Trim())
        {
            return (null, $"{where} answered with something that isn't an IPv4 address.");
        }

        return IsPublic(address)
            ? (address, null)
            : (null, $"{where} says your public IP is {address}, which is a private or carrier-grade NAT address: "
                + "the internet can't reach it, so Rigging left your records alone.");
    }

    private async Task<string?> EchoAsync(Uri url, CancellationToken ct)
    {
        using var client = http.CreateClient(AlertNetwork.Client);
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        if (!response.IsSuccessStatusCode)
        {
            return null;
        }

        await using var body = await response.Content.ReadAsStreamAsync(ct);
        var buffer = new byte[MaxEchoBytes + 1];
        var read = 0;
        while (read < buffer.Length && await body.ReadAsync(buffer.AsMemory(read), ct) is var n and > 0)
        {
            read += n;
        }

        return read > MaxEchoBytes ? null : Encoding.ASCII.GetString(buffer, 0, read);
    }

    /// <summary>A public unicast IPv4 address: not private, CGNAT, loopback, link-local or multicast.</summary>
    internal bool IsPublic(IPAddress address) => IsPublic(address, AllowDocumentationAddresses);

    internal static bool IsPublic(IPAddress address, bool allowDocumentation) =>
        AlertNetwork.IsAllowed(address, allowLan: false) && (allowDocumentation || !NotRoutable.Any(n => n.Contains(address)));

    /// <summary>For tests only, whose example addresses are all documentation ones.</summary>
    internal bool AllowDocumentationAddresses { get; set; }

    // Documentation and 6to4 relay ranges: never anyone's public IP, so an answer in one is refused.
    private static readonly IPNetwork[] NotRoutable =
    [
        IPNetwork.Parse("192.0.2.0/24"), IPNetwork.Parse("198.51.100.0/24"), IPNetwork.Parse("203.0.113.0/24"), IPNetwork.Parse("192.88.99.0/24"),
    ];

    private static async Task<State> ReadStateAsync(RiggingDb db, CancellationToken ct)
    {
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == StateKey).Select(s => s.Value).FirstOrDefaultAsync(ct);
        try
        {
            return stored is null ? new([], false) : JsonSerializer.Deserialize<State>(stored) ?? new([], false);
        }
        catch (JsonException)
        {
            return new([], false);
        }
    }

    // Saves the audit entries added before it too.
    private async Task WriteStateAsync(RiggingDb db, State state, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == StateKey, ct);
        if (row is null)
        {
            row = new Setting { Key = StateKey };
            db.Settings.Add(row);
        }

        row.Value = JsonSerializer.Serialize(state);
        row.UpdatedAt = time.GetUtcNow();
        await db.SaveChangesAsync(CancellationToken.None);
    }

    public override void Dispose()
    {
        _one.Dispose();
        base.Dispose();
    }

    [LoggerMessage(LogLevel.Warning, "Dynamic DNS check failed: {Error}")]
    private static partial void LogFailed(ILogger logger, string error);
}
