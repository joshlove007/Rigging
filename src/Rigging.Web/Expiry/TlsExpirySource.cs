using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Engine;
using Rigging.Web.Hosting;
using Rigging.Web.Status;

namespace Rigging.Web.Expiry;

/// <summary>How the TLS source reaches a host's agent, as delegates so tests can replace them.</summary>
public sealed class TlsProbes
{
    /// <summary>Asks the agent on a host (by host id) for the certificate served at a name and port, with that name as SNI.</summary>
    public required Func<string, string, int, CancellationToken, Task<CertificateStatus?>> CertificateAsync { get; init; }

    public required Func<string, bool> IsConnected { get; init; }

    public static TlsProbes For(AgentConnections connections)
    {
        ArgumentNullException.ThrowIfNull(connections);
        return new TlsProbes
        {
            CertificateAsync = async (hostId, name, port, ct) =>
                await connections.CallAsync<CertificateStatus?>(hostId, AgentOps.CertStatus, new CertStatusArgs(name, port), ct),
            IsConnected = connections.IsConnected,
        };
    }
}

/// <summary>A name and port to check, and who uses it.</summary>
public sealed record TlsTarget(string Host, int Port, IReadOnlyList<ExpiryUse> UsedBy);

/// <summary>
/// The certificates served on each app's public name and on Rigging's own (<c>Rigging:PublicUrl</c>). A connected
/// agent opens a TLS connection with the name as SNI and reports the leaf's expiry and issuer (<c>cert.status</c>), the
/// edge host's agent first, as for the app status. Names that serve the same certificate (a wildcard) are one item.
/// A name that can't be checked this time keeps what it served last, for up to <see cref="KeepLastFor"/>.
/// </summary>
public sealed class TlsExpirySource(TlsProbes probes, PublicUrl publicUrl) : IExpirySource
{
    public const string SourceId = "tls";

    public static readonly TimeSpan KeepLastFor = TimeSpan.FromHours(24);

    private const int Parallelism = 4;

    private readonly ConcurrentDictionary<(string Host, int Port), Reading> _last = new();

    private volatile IReadOnlyList<TlsTarget> _lastTargets = [];

    public string Id => SourceId;

    internal TimeSpan ProbeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(context);
        var (hosts, inventories, _) = await StatusService.ReadInventoriesAsync(context.Db, ct);
        var (homePort, homePortState) = await StatusService.ReadHomePortAsync(context.Services, context.Db, ct);
        var hostNames = hosts.ToDictionary(h => h.Id, h => h.Name, StringComparer.Ordinal);
        var apps = AppStatusEngine.Compute(inventories, homePort, new Dictionary<string, IReadOnlyList<IPAddress>>(),
            new Dictionary<string, CertificateStatus>(), new StatusOptions(context.Now));

        var targets = new List<TlsTarget>();
        if (publicUrl.Base is { Scheme: "https" } own)
        {
            targets.Add(new TlsTarget(own.IdnHost, own.Port, [new ExpiryUse("Rigging itself")]));
        }

        targets.AddRange(apps.SelectMany(a => a.Address.Hosts.Select(h => new TlsTarget(h, 443,
            [new ExpiryUse($"{a.Name} on {hostNames.GetValueOrDefault(a.HostId, a.HostId)}", a.HostId, a.AppId)]))));

        // Without HomePort or a host's inventory the names are only partly known: the ones known last are checked as well,
        // so their certificates don't drop off the list (or lose their last reading) until the names can be read again.
        var complete = homePortState.Problem is null && inventories.Count == hosts.Count;
        var merged = Merge(complete ? targets : [.. targets, .. _lastTargets]);
        if (complete)
        {
            _lastTargets = merged;
        }

        var prober = StatusService.Prober(inventories, hosts.Select(h => h.Id), probes.IsConnected);
        var result = await CheckAsync(merged, prober, context.Now, ct);
        return complete ? result
            : result with { Notes = [.. result.Notes, "Not every web address could be read (HomePort or a host didn't answer), so the ones known last were checked too."] };
    }

    /// <summary>Checks the targets through <paramref name="prober"/>'s agent (null: none is connected) and makes the items.</summary>
    internal async Task<ExpirySourceResult> CheckAsync(
        IReadOnlyList<TlsTarget> targets, string? prober, DateTimeOffset now, CancellationToken ct)
    {
        var notes = new List<string>();
        var found = new ConcurrentDictionary<(string Host, int Port), (CertificateStatus? Status, string? Problem)>();
        if (prober is null)
        {
            if (targets.Count > 0)
            {
                notes.Add("No agent is connected, so certificates weren't checked.");
            }
        }
        else
        {
            await Parallel.ForEachAsync(targets, new ParallelOptions { MaxDegreeOfParallelism = Parallelism, CancellationToken = ct },
                async (target, token) => found[(target.Host, target.Port)] = await ProbeAsync(prober, target, token));
        }

        // Names that aren't checked any more (an app removed or renamed) are forgotten.
        var current = targets.Select(t => (t.Host, t.Port)).ToHashSet();
        foreach (var gone in _last.Keys.Where(k => !current.Contains(k)).ToList())
        {
            _last.TryRemove(gone, out _);
        }

        var readings = new List<(TlsTarget Target, Reading Reading, bool Stale)>();
        var unknown = new List<ExpiryItem>();
        foreach (var target in targets)
        {
            var key = (target.Host, target.Port);
            var (status, problem) = found.GetValueOrDefault(key);
            if (status is { Reachable: true, NotAfter: not null })
            {
                var reading = new Reading(status, now);
                _last[key] = reading;
                readings.Add((target, reading, false));
                continue;
            }

            if (_last.TryGetValue(key, out var last) && now - last.At < KeepLastFor)
            {
                readings.Add((target, last, true));
                continue;
            }

            _last.TryRemove(key, out _);
            problem ??= status switch
            {
                null when prober is null => "No agent is connected to check it.",
                null => "The agent didn't answer in time.",
                { Reachable: false } => $"Couldn't reach it over TLS: {status.Problem ?? "no answer"}.",
                _ => $"It presented no readable certificate{(status.Problem is { } p ? $": {p}" : "")}.",
            };
            unknown.Add(new ExpiryItem($"{SourceId}:name:{Display(target)}", Display(target), "TLS certificate", target.UsedBy, null,
                Note: problem, Steps: Steps(null), Address: [Display(target)], SoonDays: ExpiryRules.CertificateSoonDays));
        }

        var items = readings
            .GroupBy(r => Identity(r.Reading.Status), StringComparer.Ordinal)
            .Select(g =>
            {
                var status = g.First().Reading.Status;
                var stale = g.Where(r => r.Stale).ToList();
                // The probe's own "expired" is what the status says already.
                var problems = g.Select(r => r.Reading.Status.Problem).OfType<string>()
                    .SelectMany(p => p.Split("; ", StringSplitOptions.RemoveEmptyEntries))
                    .Where(p => !p.Equals("expired", StringComparison.Ordinal)).Distinct(StringComparer.Ordinal).ToList();
                var note = string.Join(" ", [
                    .. problems.Count > 0 ? [$"{string.Join("; ", problems)}."] : Array.Empty<string>(),
                    .. stale.Count > 0
                        ? [$"Couldn't check {string.Join(", ", stale.Select(s => Display(s.Target)))} just now; showing what it served {Format(now - stale.Min(s => s.Reading.At))} ago."]
                        : Array.Empty<string>(),
                ]);
                // From the certificate itself, so a short-lived one isn't "soon" for most of its life.
                // (A reading from an older agent has no start: the first one in the group that does is used.)
                TimeSpan? lifetime = g.Select(r => r.Reading.Status)
                    .Where(s => s is { NotBefore: { } from, NotAfter: { } to } && to > from)
                    .Select(s => (TimeSpan?)(s.NotAfter!.Value - s.NotBefore!.Value)).FirstOrDefault();
                return new ExpiryItem(
                    $"{SourceId}:{Identity(status)}",
                    status.Names.Count > 0 ? status.Names[0] : Display(g.First().Target),
                    "TLS certificate",
                    [.. g.SelectMany(r => r.Target.UsedBy.Select(u => u with { Text = $"{Display(r.Target)} ({u.Text})" }))],
                    status.NotAfter,
                    Lifetime: lifetime,
                    Issuer: ShortIssuer(status.Issuer),
                    Note: note.Length > 0 ? note : null,
                    Steps: Steps(status.Issuer),
                    Address: [.. g.Select(r => Display(r.Target)).Distinct(StringComparer.OrdinalIgnoreCase)],
                    CheckedAt: g.Min(r => r.Reading.At),
                    SoonDays: ExpiryRules.CertificateSoonDaysFor(lifetime),
                    SoonWithin: ExpiryRules.CertificateSoonWithin(lifetime));
            });
        return new ExpirySourceResult([.. items, .. unknown], notes);
    }

    /// <summary>One target per name and port, used by everything that uses it (Rigging's own name can be an app's too).</summary>
    internal static IReadOnlyList<TlsTarget> Merge(IEnumerable<TlsTarget> targets) =>
        [.. targets
            .GroupBy(t => (Host: t.Host.ToLowerInvariant(), t.Port))
            .Select(g => new TlsTarget(g.Key.Host, g.Key.Port, [.. g.SelectMany(t => t.UsedBy).Distinct()]))];

    private async Task<(CertificateStatus?, string?)> ProbeAsync(string prober, TlsTarget target, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(ProbeTimeout);
        try
        {
            return (await probes.CertificateAsync(prober, target.Host, target.Port, timeout.Token).WaitAsync(timeout.Token), null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return (null, $"No answer within {ProbeTimeout.TotalSeconds:0} seconds.");
        }
        catch (AgentCallException e)
        {
            return (null, AgentMessages.Describe(e.Code));
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            return (null, "The agent couldn't check it.");
        }
    }

    private static string Display(TlsTarget target) => target.Port == 443 ? target.Host : $"{target.Host}:{target.Port}";

    // The same certificate (issuer, names and expiry) on several names is one item. Hashed, so the key stays short.
    private static string Identity(CertificateStatus status)
    {
        var text = $"{status.Issuer}\n{string.Join('\n', status.Names.Order(StringComparer.OrdinalIgnoreCase))}\n{status.NotAfter?.UtcTicks}";
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)))[..16];
    }

    /// <summary>"Let's Encrypt (R11)" from <c>CN=R11, O=Let's Encrypt, C=US</c>; the whole name when it has neither part.</summary>
    internal static string? ShortIssuer(string? issuer)
    {
        if (string.IsNullOrWhiteSpace(issuer))
        {
            return null;
        }

        string? Part(string name) => issuer.Split(',', StringSplitOptions.TrimEntries)
            .FirstOrDefault(p => p.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim('"');
        return (Part("O"), Part("CN")) switch
        {
            ({ } o, { } cn) when o != cn => $"{o} ({cn})",
            ({ } o, _) => o,
            (_, { } cn) => cn,
            _ => issuer,
        };
    }

    private static IReadOnlyList<string> Steps(string? issuer) =>
        issuer?.Contains("Let's Encrypt", StringComparison.OrdinalIgnoreCase) == true
            ? ["Let's Encrypt certificates renew themselves while the tool that made them runs: check that it's still running.",
               "Renew it there if it's stuck, then choose Check now."]
            : ["Rigging can't renew certificates yet. Renew it where it's issued (your reverse proxy or certificate tool).",
               "Then choose Check now."];

    private static string Format(TimeSpan age) =>
        age.TotalMinutes < 90 ? $"{Math.Max(1, (int)age.TotalMinutes)} minutes" : $"{(int)age.TotalHours} hours";

    private sealed record Reading(CertificateStatus Status, DateTimeOffset At);
}
