using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Audit;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.DnsRecords;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Hosting;
using Rigging.Web.ReverseProxies;
using Rigging.Web.Settings;
using Rigging.Web.Status;

namespace Rigging.Web.Wiring;

/// <summary><see cref="Warning"/> is done, with something a person should look at.</summary>
public enum StepState { Pending, Running, Ok, Skipped, Waiting, Failed, Warning }

/// <param name="Link">Where to act, for a waiting step (HomePort's approval page).</param>
public sealed record WireStep(string Id, string Title, StepState State, string? Message = null, string? Link = null);

/// <summary>A wire or unwire and its steps as they are now. A new value replaces it on every change.</summary>
public sealed record WireRun(
    string HostId, string AppId, string AppName, string Address, bool Unwire, IReadOnlyList<WireStep> Steps, bool Finished)
{
    public bool Succeeded => Finished && Steps.All(s => s.State is StepState.Ok or StepState.Skipped or StepState.Warning);

    public WireStep Step(string id) => Steps.First(s => s.Id == id);
}

public static class WireSteps
{
    public const string Upstream = "upstream";
    public const string Dns = "dns";
    public const string Proxy = "proxy";
    public const string HomePort = "homeport";
    public const string Verify = "verify";
    public const string Edge = "edge";
}

/// <param name="HostName">The public name, such as <c>photos.example.com</c>.</param>
/// <param name="Group">HomePort group level that gets in; 0 is Admins only.</param>
/// <param name="Upstream">Null lets Rigging pick it.</param>
/// <param name="DnsTarget">Where a new DNS record points; null lets Rigging pick.</param>
/// <param name="SkipDns">Leave DNS alone even if the name doesn't resolve.</param>
/// <param name="Gate">Put HomePort's gate in front.</param>
/// <param name="Tab">Add a HomePort tab.</param>
/// <param name="Access">One of <see cref="WireAccess.All"/>.</param>
/// <param name="HealthPath">The path the last step checks; null is <c>/</c>.</param>
/// <param name="Portal">Which portal; null for the first.</param>
/// <param name="Proxy">A reverse proxy rule in front; null for none.</param>
public sealed record WireRequest(
    string HostId, string AppId, string HostName, string TabName, int Group = 0, string? Category = null,
    string? Upstream = null, string? DnsTarget = null, string? Image = null, bool SkipDns = false, bool Gate = true,
    bool Tab = true, string Access = WireAccess.SignIn, string? HealthPath = null, string? Portal = null,
    WireProxy? Proxy = null);

/// <summary>A rule on a host's reverse proxy sending the name to <see cref="Target"/>.</summary>
/// <param name="ConnectionId">Null for that host's first reverse proxy.</param>
/// <param name="Target">Such as <c>http://192.168.0.10:8080</c>; null picks HomePort's gate, or the app without it.</param>
public sealed record WireProxy(string HostId, string? ConnectionId = null, string? Target = null);

public sealed record RigPortal(string Id, string Name);

/// <param name="KnowsGate">Rigging can tell where this proxy would reach HomePort's gate.</param>
public sealed record RigProxy(string HostId, string HostName, string ConnectionId, string Name, bool KnowsGate = false);

/// <summary>The choices for rigging an app, with what discovery suggests.</summary>
/// <param name="Portal">The portal the groups and categories are from.</param>
/// <param name="Taken">Names other apps are rigged at.</param>
/// <param name="Proxy">The reverse proxy that already fronts the portal, if one does.</param>
public sealed record RigOptions(
    WireSuggestion Suggestion, IReadOnlyList<string> Zones, IReadOnlyList<RigPortal> Portals, string? Portal,
    IReadOnlyList<string> Categories, IReadOnlyList<RigProxy> Proxies, RigProxy? Proxy, IReadOnlySet<string> Taken);

/// <summary>What the Wire form starts with.</summary>
public sealed record WireSuggestion(
    string AppName, string HostName, string? Upstream, string UpstreamNote, string TabName, string? Category, string Image,
    IReadOnlyList<HomePortGroup> Groups, string? DnsTarget, WiringRecord? Existing,
    UpstreamGap Gap = UpstreamGap.None, string? HomePortProblem = null)
{
    /// <summary>The services of a compose project with several, so a person can say which one people open.</summary>
    public IReadOnlyList<RigService> Services { get; init; } = [];
}

/// <summary>
/// One button: picks the upstream, creates the DNS record if the name doesn't resolve, adds the HomePort gate app and
/// tab, and checks the address answers. Unwire reverses what it made. Runs in the background; follow a run with
/// <see cref="Changed"/>, <see cref="Get"/> or <see cref="WaitAsync"/>.
/// </summary>
public sealed partial class WirePipeline(
    IServiceScopeFactory scopes,
    StatusService status,
    StatusProbes probes,
    DnsService dns,
    AgentConnections agents,
    IDataProtectionProvider protection,
    IHttpClientFactory http,
    PublicUrl publicUrl,
    IHostApplicationLifetime lifetime,
    TimeProvider time,
    ILogger<WirePipeline> log,
    RoutesService routes,
    ConnectionsService connections,
    HostingSettings hosting)
{
    internal const string VerifyClient = "wire-verify";

    internal const string DnsOnlyRef = "rigging-dns-";

    private readonly ConcurrentDictionary<(string HostId, string AppId), Running> _runs = new();
    private readonly Lock _starting = new();

    internal TimeSpan PollEvery { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>How long a plan may wait for its approval; HomePort expires them after a day.</summary>
    internal TimeSpan ApprovalLimit { get; set; } = TimeSpan.FromHours(25);

    internal int VerifyAttempts { get; set; } = 8;

    internal TimeSpan VerifyDelay { get; set; } = TimeSpan.FromSeconds(4);

    /// <summary>How long Unwire's edge check waits for the hosts' reverse proxy rules before it skips the check.</summary>
    internal TimeSpan RuleLookupLimit { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>Raised on every change of a run. Handlers must be quick.</summary>
    public event Action<WireRun>? Changed;

    public WireRun? Get(string hostId, string appId) => _runs.TryGetValue((hostId, appId), out var run) ? run.State : null;

    /// <summary>Runs that are waiting for someone to approve them in HomePort, so the pages can say so.</summary>
    public IReadOnlyList<WireRun> Waiting() =>
        [.. _runs.Values.Select(r => r.State).Where(IsWaiting).OrderBy(r => r.AppName, StringComparer.OrdinalIgnoreCase)];

    /// <summary>Still running, and stopped at a step that waits for an approval in HomePort.</summary>
    public static bool IsWaiting(WireRun? run) => run is { Finished: false } && run.Steps.Any(s => s.State == StepState.Waiting);

    /// <summary>Where to approve a waiting run in HomePort, if HomePort gave a link.</summary>
    public static string? ApprovalLink(WireRun run)
    {
        ArgumentNullException.ThrowIfNull(run);
        return run.Steps.FirstOrDefault(s => s.State == StepState.Waiting)?.Link;
    }

    /// <summary>Waits until the app's run finishes.</summary>
    public async Task<WireRun?> WaitAsync(string hostId, string appId, CancellationToken ct)
    {
        if (!_runs.TryGetValue((hostId, appId), out var run))
        {
            return null;
        }

        await run.Task.WaitAsync(ct);
        return run.State;
    }

    /// <summary>Wires the app. A run already in progress for it is returned instead.</summary>
    public WireRun Start(WireRequest request, Actor actor)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(actor);
        var name = request.HostName.Trim().TrimEnd('.').ToLowerInvariant();
        List<WireStep> steps =
        [
            new(WireSteps.Upstream, "Find where the app listens", StepState.Pending),
            new(WireSteps.Dns, "DNS record", StepState.Pending),
        ];
        if (request.Proxy is not null)
        {
            steps.Add(new(WireSteps.Proxy, "Reverse proxy rule", StepState.Pending));
        }

        steps.Add(new(WireSteps.HomePort, "HomePort gate and tab", StepState.Pending));
        steps.Add(new(WireSteps.Verify, "Check the address", StepState.Pending));
        var run = new WireRun(request.HostId, request.AppId, request.TabName.Trim(), name, false, steps, false);
        return Begin(run, false, (r, ct) => WireAsync(r, request with { HostName = name }, actor, ct));
    }

    /// <summary>Removes what wiring the app made. A wire run in progress for it is stopped first.</summary>
    public WireRun Unwire(string hostId, string appId, Actor actor)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var run = new WireRun(hostId, appId, appId, "", true,
        [
            new(WireSteps.HomePort, "Remove the HomePort gate and tab", StepState.Pending),
            new(WireSteps.Dns, "Remove the DNS record", StepState.Pending),
        ], false);
        return Begin(run, true, (r, ct) => UnwireAsync(r, actor, ct));
    }

    public Task<WireSuggestion?> SuggestAsync(string hostId, string appId, CancellationToken ct) =>
        SuggestAsync(hostId, appId, null, ct);

    /// <summary>Everything the Rig form offers, with defaults from discovery.</summary>
    /// <param name="portal">Which portal's groups and categories; null for the first.</param>
    public async Task<RigOptions?> OptionsAsync(string hostId, string appId, string? portal, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<RiggingDb>();
        var portals = await Portals.ListAsync(db, protection, ct);
        var chosen = portals.FirstOrDefault(p => portal is null || p.Id == portal);
        if (await SuggestAsync(hostId, appId, chosen?.Id, ct) is not { } suggestion)
        {
            return null;
        }

        var connection = new HomePortConnection(chosen?.Url, chosen?.Token);
        IReadOnlyList<string> categories = connection is { Url: { } url, Token: { } token }
            ? await services.GetRequiredService<WiringService>().CategoriesAsync(url, token, ct)
            : [];
        var configured = (await connections.ListConnectionsAsync(ct)).Connections
            .Where(c => c is { Provider: ProviderCatalog.SynologyProxy or ProviderCatalog.CaddyEdge, Configured: true, HostId: not null })
            .ToList();
        // Rigging serves https://name, so a Caddy that isn't on 443 is only offered with a DSM there to send the name on.
        var proxies = configured
            .Where(c => c.Provider == ProviderCatalog.SynologyProxy || c.Values.GetValueOrDefault("port")?.Value == "443"
                || configured.Exists(d => d.Provider == ProviderCatalog.SynologyProxy && d.HostId == c.HostId))
            .Select(c => new RigProxy(c.HostId!, c.HostName!, c.Key[(c.HostId!.Length + 1)..], c.Name))
            .ToList();
        RigProxy? fronting = null;
        if (proxies.Count > 0 && connection.Url is { } front)
        {
            var rules = (await routes.ListRulesAsync(ct)).Rules;
            fronting = proxies.FirstOrDefault(p => rules.Any(r => r.HostId == p.HostId && r.Rule.ConnectionId == p.ConnectionId
                && Serves(r.Rule, front)));
            proxies = [.. proxies.Select(p => p with { KnowsGate = GateAddress(front, rules, p.HostId, p.ConnectionId) is not null })];
            fronting = fronting is null ? null : proxies.First(p => p.HostId == fronting.HostId && p.ConnectionId == fronting.ConnectionId);
        }

        var taken = await WiringStore.OtherAddressesAsync(db, WiringStore.Key(hostId, appId), ct);
        return new(suggestion, [.. (await dns.ZonesAsync(ct)).Select(z => z.Zone)],
            [.. portals.Select(p => new RigPortal(p.Id, p.Name))], chosen?.Id, categories, proxies, fronting, taken);
    }

    private async Task<WireSuggestion?> SuggestAsync(string hostId, string appId, string? portal, CancellationToken ct)
    {
        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(r => r.Status.HostId == hostId && r.Status.AppId == appId) is not { } row)
        {
            return null;
        }

        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<RiggingDb>();
        var connection = await PortalAsync(db, portal, ct);
        var picker = await PickerAsync(db, row.Status.HostId, connection, ct);
        var choice = picker.Pick(row.Containers, row.Status.Known?.HttpPort);
        var name = row.Status.Known?.Name ?? row.Status.Name;
        var label = row.Status.Known?.Suggest ?? row.Status.Name;
        var hostName = WiringDefaults.Host(label, connection.Url, publicUrl.Base);
        var zones = await dns.ZonesAsync(ct);
        if (zones.Count > 0 && !zones.Any(z => hostName.EndsWith("." + z.Zone, StringComparison.Ordinal)))
        {
            hostName = WiringDefaults.Host(label, new Uri($"https://any.{zones[0].Zone}"));
        }

        IReadOnlyList<HomePortGroup> groups = [new(0, "Admins only")];
        string? homePortProblem = null;
        if (connection is { Url: { } url, Token: { } token })
        {
            (groups, homePortProblem) = await services.GetRequiredService<WiringService>().GroupsAsync(url, token, ct);
        }

        return new(name, hostName, choice.Upstream, choice.Note, name, row.Status.Known?.Category,
            StatusChips.IconUrl(row.Status)?.AbsoluteUri ?? WiringDefaults.FallbackImage, groups,
            await DnsTargetAsync(db, connection, hostName, ct),
            await WiringStore.GetAsync(db, WiringStore.Key(hostId, appId), ct), choice.Gap, homePortProblem)
        {
            Services = picker.Services(row.Containers),
        };
    }

    private WireRun Begin(WireRun run, bool unwire, Func<Running, CancellationToken, Task> work)
    {
        lock (_starting)
        {
            var key = (run.HostId, run.AppId);
            Task previous = Task.CompletedTask;
            if (_runs.TryGetValue(key, out var current) && !current.State.Finished)
            {
                if (current.State.Unwire || !unwire)
                {
                    return current.State;
                }

                current.Cancel.Cancel();
                previous = current.Task;
            }

            var running = new Running(run, CancellationTokenSource.CreateLinkedTokenSource(lifetime.ApplicationStopping));
            // Two apps wiring one name at once would overwrite each other's route, so the second is refused.
            running.NameTaken = !unwire && _runs.Values.Any(r => r.State is { Finished: false, Unwire: false }
                && r.State.Address == run.Address && (r.State.HostId, r.State.AppId) != key);
            _runs[key] = running;
            running.Task = Task.Run(async () =>
            {
                await previous.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                await RunAsync(running, work);
            });
            return run;
        }
    }

    private async Task RunAsync(Running run, Func<Running, CancellationToken, Task> work)
    {
        var message = "Stopped.";
        try
        {
            await work(run, run.Cancel.Token);
        }
        catch (OperationCanceledException) when (run.Cancel.IsCancellationRequested)
        {
        }
#pragma warning disable CA1031 // A background run must always end with a state someone can see.
        catch (Exception e)
#pragma warning restore CA1031
        {
            LogFailed(e);
            message = "Something went wrong; see Rigging's log.";
        }

        // A run that ends with work left undone didn't succeed: the first such step says why.
        var steps = run.State.Steps.ToList();
        var first = steps.FindIndex(s => s.State is StepState.Running or StepState.Pending or StepState.Waiting);
        for (var i = Math.Max(first, 0); first >= 0 && i < steps.Count; i++)
        {
            if (steps[i].State is StepState.Running or StepState.Pending or StepState.Waiting)
            {
                steps[i] = steps[i] with
                {
                    State = i == first || steps[i].State != StepState.Pending ? StepState.Failed : StepState.Skipped,
                    Message = message,
                };
            }
        }

        Publish(run, run.State with { Finished = true, Steps = steps });
        status.MarkStale();
    }

    private async Task WireAsync(Running run, WireRequest request, Actor actor, CancellationToken ct)
    {
        Set(run, WireSteps.Upstream, StepState.Running);
        void Stop(string message)
        {
            Set(run, WireSteps.Upstream, StepState.Failed, message);
            foreach (var step in new[] { WireSteps.Dns, WireSteps.HomePort, WireSteps.Verify })
            {
                Set(run, step, StepState.Skipped, "Nothing was changed.");
            }
        }

        var name = request.HostName;
        var tabName = request.TabName.Trim();
        if (!IsHostName(name) || tabName.Length is 0 or > 50 || request.Category?.Trim().Length > 50)
        {
            Stop("Enter a full host name like app.example.com, and a tab name and category of at most 50 characters.");
            return;
        }

        var healthPath = string.IsNullOrWhiteSpace(request.HealthPath) ? "/" : request.HealthPath.Trim();
        if (!IsHealthPath(healthPath) || !WireAccess.All.Contains(request.Access))
        {
            Stop("The health path starts with / and has no spaces, and who gets in is one of the offered choices.");
            return;
        }

        if (request.Proxy?.Target is { } asked && !IsAddress(asked.Trim()))
        {
            Stop("The reverse proxy's destination must be an address like http://192.168.0.20:8080.");
            return;
        }

        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(r => r.Status.HostId == request.HostId && r.Status.AppId == request.AppId) is not { } row)
        {
            Stop("There's no such app.");
            return;
        }

        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<RiggingDb>();
        var key = WiringStore.Key(request.HostId, request.AppId);
        var record = await WiringStore.GetAsync(db, key, ct);
        if (record is not null && record.Address != name)
        {
            Stop($"This app is already rigged at {record.Address}. Unrig it first.");
            return;
        }

        if (run.NameTaken || await WiringStore.IsTakenAsync(db, key, name, ct))
        {
            Stop($"Another app is rigged, or being rigged, at {name}. Choose another name.");
            return;
        }

        var portal = request.Portal is Portals.DefaultId ? null : request.Portal;
        if (record is not null && !record.OwnerRef.StartsWith(DnsOnlyRef, StringComparison.Ordinal) && record.Portal != portal)
        {
            Stop("This app is rigged in another portal. Unrig it first.");
            return;
        }

        if (ProxyChangeRefused(record, request.Proxy, request.Gate))
        {
            // The old rule would be lost track of, or would send the name past a new gate.
            Stop("This app has a reverse proxy rule from before. Unrig it first to change that.");
            return;
        }

        var connection = await PortalAsync(db, portal, ct);
        if (portal is not null && connection.Url is null)
        {
            Stop("There's no such portal.");
            return;
        }

        request = request with { Portal = portal, HealthPath = healthPath };
        var upstream = "";
        if (!request.Gate && (request.Proxy is null || request.Proxy.Target is not null))
        {
            Set(run, WireSteps.Upstream, StepState.Skipped, request.Proxy is null
                ? "Not needed without a gate or a reverse proxy."
                : "Not needed: the reverse proxy's destination was given.");
        }
        else if (!string.IsNullOrWhiteSpace(request.Upstream))
        {
            upstream = request.Upstream.Trim();
            if (!IsUpstream(upstream))
            {
                Stop("The upstream must be an address like http://192.168.0.20:8080.");
                return;
            }

            Set(run, WireSteps.Upstream, StepState.Ok, $"Using {upstream}, as chosen.");
        }
        else
        {
            var choice = (await PickerAsync(db, row.Status.HostId, connection, ct)).Pick(row.Containers, row.Status.Known?.HttpPort);
            if (choice.Upstream is null)
            {
                Stop(choice.Note);
                return;
            }

            upstream = choice.Upstream;
            if (!request.Gate && request.Proxy is { Target: null } && !IsLanName(upstream))
            {
                Stop($"{upstream} only works inside Docker, so the reverse proxy can't reach it. Publish a port, or give the destination.");
                return;
            }

            Set(run, WireSteps.Upstream, StepState.Ok, $"{upstream}. {choice.Note}");
        }

        record = await DnsStepAsync(run, db, key, record, connection, request, actor, ct);
        var proxied = true;
        if (request.Proxy is not null)
        {
            (record, proxied) = await ProxyStepAsync(run, db, key, record, connection, request, upstream, actor, ct);
        }

        var wired = true;
        if (!proxied && request.Gate && record?.Proxy is { ToGate: false, RuleId: not null })
        {
            // The rule from before still goes straight to the app, so a gate now would only look like one.
            Set(run, WireSteps.HomePort, StepState.Skipped, "The reverse proxy still bypasses the gate.");
            wired = false;
        }
        else
        {
            wired = await HomePortStepAsync(run, services, db, key, record, connection, request, upstream, actor, ct);
        }
        if (!request.Gate && !request.Tab && proxied && record is not null && run.State.Step(WireSteps.Dns).State != StepState.Failed)
        {
            // Nothing in HomePort by choice, which isn't the same as unfinished.
            await SaveAsync(db, key, record with { Done = true }, isNew: false, actor, "wiring.wire");
        }

        await VerifyStepAsync(run, name, healthPath, upstream, wired && proxied, ct);
    }

    /// <summary>A rule from before would be lost track of, or would send the name past a new gate.</summary>
    internal static bool ProxyChangeRefused(WiringRecord? record, WireProxy? next, bool gate)
    {
        if (record?.Proxy is not { } old)
        {
            return false;
        }

        var hasHomePort = !record.OwnerRef.StartsWith(DnsOnlyRef, StringComparison.Ordinal);
        return next is not null
            ? next.HostId != old.HostId || (next.ConnectionId is not null && old.ConnectionId is not null && next.ConnectionId != old.ConnectionId)
                // A rule never confirmed may be sent again when HomePort already has the gate it should point at.
                || (hasHomePort && !old.ToGate && gate && !(old.RuleId is null && record.Gated))
            : !old.ToGate && gate;
    }

    internal static bool IsHostName(string name) => HostShape().IsMatch(name);

    internal static bool IsUpstream(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var given) && given.Scheme is "http" or "https"
        && given.UserInfo.Length + given.Query.Length + given.Fragment.Length == 0;

    internal static bool IsLanName(string address) =>
        Uri.TryCreate(address, UriKind.Absolute, out var uri)
        && (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 || uri.Host.Contains('.', StringComparison.Ordinal));

    private async Task<HomePortConnection> PortalAsync(RiggingDb db, string? portal, CancellationToken ct) =>
        portal is null or Portals.DefaultId ? await HomePortSettings.GetAsync(db, protection, ct)
        : await Portals.GetAsync(db, protection, portal, ct) is { } other ? new(other.Url, other.Token)
        : new(null, null);

    private async Task<(WiringRecord? Record, bool Ok)> ProxyStepAsync(
        Running run, RiggingDb db, string key, WiringRecord? record, HomePortConnection connection, WireRequest request,
        string upstream, Actor actor, CancellationToken ct)
    {
        var proxy = request.Proxy!;
        var name = request.HostName;
        Set(run, WireSteps.Proxy, StepState.Running);
        // A null connection means the host's first; settled now, so discovery, the rule and the record agree.
        var connectionId = proxy.ConnectionId ?? record?.Proxy?.ConnectionId
            ?? (await connections.ListConnectionsAsync(ct)).Connections
                .Where(c => c.HostId == proxy.HostId && c.Provider is ProviderCatalog.SynologyProxy or ProviderCatalog.CaddyEdge)
                // DSM's own, when the host has one.
                .OrderBy(c => c.Provider == ProviderCatalog.CaddyEdge)
                .FirstOrDefault()?.Key[(proxy.HostId.Length + 1)..];
        var target = proxy.Target?.Trim()
            ?? (request.Gate ? await GateAddressAsync(connection, proxy.HostId, connectionId, ct) : upstream);
        if (target is null)
        {
            Set(run, WireSteps.Proxy, StepState.Failed,
                "Rigging can't tell where HomePort's gate listens. Give the reverse proxy's destination.");
            return (record, false);
        }

        if (!IsAddress(target))
        {
            Set(run, WireSteps.Proxy, StepState.Failed, $"A reverse proxy can't send to {target}: it takes a host and port, without a path.");
            return (record, false);
        }

        var destination = new Uri(target);
        ct.ThrowIfCancellationRequested();
        // Noted before it's sent, like a DNS record: if the answer is lost, Unwire still looks for the rule by name.
        var reference = DnsOnlyRef + Guid.NewGuid().ToString("N");
        var tracked = (record ?? new WiringRecord(request.TabName.Trim(), name, reference, new PlanRef(reference, Direct: true)))
            with
        {
            Proxy = new(proxy.HostId, connectionId, record?.Proxy?.RuleId, ToGate: record?.Proxy?.ToGate == true && request.Gate),
            HealthPath = request.HealthPath,
            // Without the gate the rule goes straight to the app, so its destination says where the app listens.
            Upstream = request.Gate ? upstream : target,
            Portal = record?.Portal ?? request.Portal,
        };
        await SaveAsync(db, key, tracked, isNew: record is null, actor, "wiring.wire");
        // Rigging checks the name on port 443, so where Caddy isn't on it, DSM sends the name there.
        var change = await routes.SaveRuleAsync(proxy.HostId, new ProxySaveArgs(connectionId, name,
            destination.Scheme, destination.IdnHost, destination.Port, request.TabName.Trim(),
            Front: connectionId == EdgeNames.ConnectionId ? true : null), actor, CancellationToken.None);
        if (!change.Ok)
        {
            Set(run, WireSteps.Proxy, StepState.Failed, change.Message);
            return (tracked, false);
        }

        tracked = tracked with { Proxy = new(proxy.HostId, change.ConnectionId, change.Id, request.Gate) };
        await SaveAsync(db, key, tracked, isNew: false, actor, "wiring.wire");
        Set(run, WireSteps.Proxy, StepState.Ok, change.Message);
        return (tracked, true);
    }

    // Where the reverse proxy already sends HomePort's names, else the portal's own address when it's a LAN one.
    private async Task<string?> GateAddressAsync(
        HomePortConnection connection, string hostId, string? connectionId, CancellationToken ct)
    {
        if (connection.Url is not { } url)
        {
            return null;
        }

        return GateAddress(url, (await routes.ListRulesAsync(ct)).Rules, hostId, connectionId);
    }

    private static string? GateAddress(Uri url, IReadOnlyList<HostProxyRule> all, string hostId, string? connectionId)
    {
        var rules = all
            .Where(r => r.HostId == hostId && r.Rule.ConnectionId == connectionId)
            .Select(r => r.Rule);
        if (rules.FirstOrDefault(r => Serves(r, url)) is { } rule)
        {
            return new UriBuilder(rule.DestinationScheme, rule.DestinationHost.Trim('[', ']'), rule.DestinationPort)
                .Uri.GetLeftPart(UriPartial.Authority);
        }

        return url.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 || !url.IsDefaultPort
            ? url.GetLeftPart(UriPartial.Authority)
            : null;
    }

    // Whether this rule is how the address is reached: its scheme, name and port.
    private static bool Serves(ProxyRule rule, Uri address) =>
        rule.SourceHost.Equals(address.IdnHost, StringComparison.OrdinalIgnoreCase) && rule.SourcePort == address.Port
        && rule.SourceScheme == address.Scheme;

    internal static bool IsHealthPath(string path) => HealthPaths.IsValid(path);

    internal static bool IsAddress(string text) =>
        Uri.TryCreate(text, UriKind.Absolute, out var uri) && uri.Scheme is "http" or "https"
        && uri.UserInfo.Length + uri.Query.Length + uri.Fragment.Length == 0 && uri.AbsolutePath == "/";

    /// <summary>
    /// The app's wiring record afterwards. A record it creates is written there first, so it's tracked even if the run
    /// is stopped or the agent's answer is lost.
    /// </summary>
    private async Task<WiringRecord?> DnsStepAsync(
        Running run, RiggingDb db, string key, WiringRecord? record, HomePortConnection connection, WireRequest request,
        Actor actor, CancellationToken ct)
    {
        var name = request.HostName;
        Set(run, WireSteps.Dns, StepState.Running);
        if (request.SkipDns)
        {
            Set(run, WireSteps.Dns, StepState.Skipped, "Left DNS as it is.");
            return record;
        }

        if (await ResolveAsync(name, ct) is { Length: > 0 } addresses)
        {
            Set(run, WireSteps.Dns, StepState.Skipped, $"{name} already resolves ({string.Join(", ", addresses.Select(a => a.ToString()))}).");
            return record;
        }

        var zones = await dns.ZonesAsync(ct);
        if (zones.Count == 0)
        {
            Set(run, WireSteps.Dns, StepState.Skipped, $"DNS isn't set up, so add a record for {name} yourself.");
            return record;
        }

        if (zones.Where(z => name.EndsWith("." + z.Zone, StringComparison.Ordinal)).MaxBy(z => z.Zone.Length) is not { } managed)
        {
            var names = string.Join(", ", zones.Select(z => z.Zone));
            Set(run, WireSteps.Dns, StepState.Skipped,
                $"{name} is outside the zone{(zones.Count == 1 ? "" : "s")} {names}, so add its record yourself.");
            return record;
        }

        var (host, zone) = (managed.Host, managed.Zone);

        if (zone.EndsWith(".duckdns.org", StringComparison.Ordinal))
        {
            // Every name under a DuckDNS name shares its address, so there's no record to track or take back.
            var address = string.IsNullOrWhiteSpace(request.DnsTarget)
                ? await PublicAddressSettings.DuckDnsTargetAsync(db, ct)
                : request.DnsTarget.Trim();
            var set = await dns.CreateAsync(host.Id, zone, address, actor, CancellationToken.None);
            Set(run, WireSteps.Dns, set.State is DnsStates.Applied or DnsStates.Unchanged ? StepState.Ok : StepState.Failed,
                set.Message);
            return record;
        }

        var target = string.IsNullOrWhiteSpace(request.DnsTarget)
            ? await DnsTargetAsync(db, connection, name, ct)
            : request.DnsTarget.Trim();
        if (target is null)
        {
            Set(run, WireSteps.Dns, StepState.Skipped,
                $"Rigging doesn't know where {name} should point. Set the expected public address in Settings, or give a DNS target.");
            return record;
        }

        ct.ThrowIfCancellationRequested();
        var intent = new WiringDns(host.Id, name,
            IPAddress.TryParse(target, out var ip) && ip.AddressFamily == AddressFamily.InterNetwork ? "A" : "CNAME", zone);
        // One record is tracked per wiring, so another kind, or another agent, would lose sight of one of them.
        if (record?.Dns is { } made && made with { Zone = zone } != intent)
        {
            Set(run, WireSteps.Dns, StepState.Failed,
                $"This rig already made a {made.Type} record for {made.Name}. Unrig it before changing where it points.");
            return record;
        }

        var reference = DnsOnlyRef + Guid.NewGuid().ToString("N");
        var tracked = record is null
            ? new WiringRecord(request.TabName.Trim(), name, reference, new PlanRef(reference, Direct: true), Dns: intent,
                HealthPath: request.HealthPath)
            : record with { Dns = intent };
        await SaveAsync(db, key, tracked, isNew: record is null, actor, "wiring.wire");

        // Not cancelled once sent: the agent finishes the write either way.
        var change = await dns.CreateAsync(host.Id, name, target, actor, CancellationToken.None);
        if (change.State == DnsStates.Applied)
        {
            Set(run, WireSteps.Dns, StepState.Ok, $"Created {name} {change.Type} {change.Target}.");
            tracked = tracked with { Dns = intent };
            await SaveAsync(db, key, tracked, isNew: false, actor, "wiring.wire");
            return tracked;
        }

        if (change.State == DnsStates.Unknown)
        {
            Set(run, WireSteps.Dns, StepState.Failed, $"{change.Message} The record may have been made; Unrig removes it.");
            return tracked;
        }

        Set(run, WireSteps.Dns, change.State == DnsStates.Unchanged ? StepState.Ok : StepState.Failed,
            change.State == DnsStates.Unchanged ? $"{name} is already set to {change.Target}." : change.Message);
        if (record is null)
        {
            await WiringStore.DeleteAsync(db, key, actor.Name, actor.Address, CancellationToken.None);
        }
        else
        {
            await SaveAsync(db, key, record, isNew: false, actor, "wiring.wire");
        }

        return record;
    }

    private async Task<bool> HomePortStepAsync(
        Running run, IServiceProvider services, RiggingDb db, string key, WiringRecord? record, HomePortConnection connection,
        WireRequest request, string upstream, Actor actor, CancellationToken ct)
    {
        var name = request.HostName;
        var tabName = request.TabName.Trim();
        Set(run, WireSteps.HomePort, StepState.Running);
        if (!request.Gate && !request.Tab)
        {
            Set(run, WireSteps.HomePort, StepState.Skipped, "No gate route or tab wanted.");
            return true;
        }

        if (connection is not { Url: { } url, Token: { } token })
        {
            Set(run, WireSteps.HomePort, StepState.Skipped, "HomePort isn't set up, so there's no gate route or tab.");
            return true;
        }

        var wiring = services.GetRequiredService<WiringService>();
        var created = record?.Dns;
        if (record is not null && !record.OwnerRef.StartsWith(DnsOnlyRef, StringComparison.Ordinal))
        {
            if (record.Unwire is not null)
            {
                Set(run, WireSteps.HomePort, StepState.Failed, "Unrigging this app is waiting for approval in HomePort.", record.Unwire.ApprovalUrl);
                return false;
            }

            var polled = await wiring.PollAsync(url, token, record.Wire, ct);
            if (polled.Status == "applied")
            {
                Set(run, WireSteps.HomePort, StepState.Ok, "Already rigged in HomePort.");
                return true;
            }

            if (polled.Status is null)
            {
                Set(run, WireSteps.HomePort, StepState.Failed, polled.Problem);
                return false;
            }

            if (polled.Status == "pending")
            {
                return await ApprovalAsync(run, wiring, db, key, record with { Wire = polled.Plan }, url, token, actor, ct);
            }
        }

        var drafted = await wiring.DraftWireAsync(url, token,
            new WireForm(name, upstream, request.Group, tabName, request.Category, request.Image ?? await ImageAsync(request, ct),
                request.Access, request.Gate, request.Tab), ct);
        if (drafted.Draft is not { } draft)
        {
            Set(run, WireSteps.HomePort, StepState.Failed, drafted.Problem);
            return false;
        }

        // Saved before anything is sent, so whatever happens Unwire can find the items by their reference.
        var made = new WiringRecord(tabName, name, draft.ClientRef, new PlanRef(draft.ClientRef), Dns: created,
            Proxy: record?.Proxy, Portal: request.Portal, HealthPath: request.HealthPath, Gated: request.Gate,
            Upstream: upstream.Length > 0 ? upstream : record?.Upstream);
        await SaveAsync(db, key, made, isNew: record is null, actor, "wiring.wire");
        var applied = await wiring.ApplyAsync(url, token, draft, CancellationToken.None);
        if (applied.Problem is null && applied.Remaining is null)
        {
            await SaveAsync(db, key, made with { Wire = new PlanRef(draft.ClientRef, Direct: true) }, isNew: false, actor, "wiring.wire");
            Set(run, WireSteps.HomePort, StepState.Ok, "Added the gate route and tab in HomePort.");
            return true;
        }

        var problem = applied.Problem;
        var definite = applied.Definite;
        Sent? sent = null;
        if (applied.Remaining is { } remaining)
        {
            sent = await wiring.SendPlanAsync(url, token, remaining, CancellationToken.None);
            // A lost answer comes back as a plan to look for, so a problem here means nothing was made.
            problem = sent.Plan is null ? sent.Problem : null;
        }

        if (problem is not null)
        {
            // Only a clear refusal of the first write means nothing was made. Otherwise the record stays, unsettled, so
            // a later Wire or Unwire finds what there is.
            if (applied.Done == 0 && definite && created is null && record?.Proxy is null)
            {
                await WiringStore.DeleteAsync(db, key, actor.Name, actor.Address, CancellationToken.None);
            }

            Set(run, WireSteps.HomePort, StepState.Failed,
                applied.Done == 0 && definite ? problem : $"{problem} Some of it may have been made: Unrig, then Rig again.");
            return false;
        }

        made = made with { Wire = sent!.Plan! };
        await SaveAsync(db, key, made, isNew: false, actor, "wiring.wire");
        return await ApprovalAsync(run, wiring, db, key, made, url, token, actor, ct);
    }

    private async Task<bool> ApprovalAsync(
        Running run, WiringService wiring, RiggingDb db, string key, WiringRecord record, Uri url, string token, Actor actor,
        CancellationToken ct)
    {
        var (plan, outcome) = await FollowAsync(run, WireSteps.HomePort, wiring, url, token, record.Wire, ct);
        if (plan != record.Wire)
        {
            record = record with { Wire = plan };
            await SaveAsync(db, key, record, isNew: false, actor, "wiring.found");
        }

        if (outcome == "applied")
        {
            Set(run, WireSteps.HomePort, StepState.Ok, "Approved in HomePort: the gate route and tab are there.");
            return true;
        }

        Set(run, WireSteps.HomePort, StepState.Failed, outcome is null
            ? "The plan is still waiting in HomePort. Rig it again after approving it."
            : $"The HomePort plan is {outcome}. Rig it again for a new one.");
        return false;
    }

    /// <summary>Follows a plan until HomePort settles it; the outcome is null when it's still waiting at the limit.</summary>
    private async Task<(PlanRef Plan, string? Outcome)> FollowAsync(
        Running run, string step, WiringService wiring, Uri url, string token, PlanRef plan, CancellationToken ct,
        string detail = "")
    {
        var waiting = "Waiting for approval in HomePort." + detail;
        Set(run, step, StepState.Waiting, waiting, plan.ApprovalUrl);
        var deadline = time.GetUtcNow() + ApprovalLimit;
        var missing = 0;
        while (time.GetUtcNow() < deadline)
        {
            var polled = await wiring.PollAsync(url, token, plan, ct);
            if (polled.Plan != plan)
            {
                plan = polled.Plan;
                Set(run, step, StepState.Waiting, waiting, plan.ApprovalUrl);
            }

            // A plan sent without an answer may still be arriving.
            if (polled.Status == "missing" && plan.PlanId is null && ++missing < 12)
            {
                polled = polled with { Status = "pending" };
            }

            if (polled.Status is not (null or "pending"))
            {
                return (plan, polled.Status);
            }

            await Task.Delay(PollEvery, ct);
        }

        return (plan, null);
    }

    private async Task VerifyStepAsync(
        Running run, string name, string healthPath, string upstream, bool wired, CancellationToken ct)
    {
        if (!wired)
        {
            Set(run, WireSteps.Verify, StepState.Skipped, "Rigging stopped at an earlier step, so there's nothing to check yet.");
            return;
        }

        Set(run, WireSteps.Verify, StepState.Running);
        var address = new Uri($"https://{name}{healthPath}");
        string? problem = null;
        for (var attempt = 0; attempt < VerifyAttempts; attempt++)
        {
            if (attempt > 0)
            {
                await Task.Delay(VerifyDelay, ct);
            }

            if (await ResolveAsync(name, ct) is not { Length: > 0 })
            {
                // Waiting only helps when a record was made, or may have been.
                problem = run.State.Step(WireSteps.Dns).State is StepState.Ok or StepState.Failed
                    ? $"{name} doesn't resolve yet. A new DNS record can take a few minutes; rig it again to check."
                    : $"{name} doesn't resolve. Add a DNS record for it, then rig it again to check.";
                continue;
            }

            try
            {
                using var client = http.CreateClient(VerifyClient);
                using var response = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, ct);
                var code = (int)response.StatusCode;
                if (code < 500)
                {
                    Set(run, WireSteps.Verify, StepState.Ok, $"{address} answers (HTTP {code}).");
                    return;
                }

                problem = $"{address} answers HTTP {code}. Check that {(upstream.Length > 0 ? upstream : "the app")} is reachable.";
            }
            catch (HttpRequestException e)
            {
                problem = e.HttpRequestError == HttpRequestError.SecureConnectionError
                    ? $"{address} has no trusted certificate yet."
                    : $"Rigging couldn't connect to {address}.";
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                problem = $"{address} didn't answer in time.";
            }
        }

        Set(run, WireSteps.Verify, StepState.Failed, problem);
    }

    private async Task UnwireAsync(Running run, Actor actor, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var services = scope.ServiceProvider;
        var db = services.GetRequiredService<RiggingDb>();
        var key = WiringStore.Key(run.State.HostId, run.State.AppId);
        if (await WiringStore.GetAsync(db, key, ct) is not { } record)
        {
            Set(run, WireSteps.HomePort, StepState.Skipped, "Rigging didn't make anything for this app.");
            Set(run, WireSteps.Dns, StepState.Skipped, "Rigging didn't make anything for this app.");
            return;
        }

        Publish(run, run.State with { AppName = record.AppName, Address = record.Address });
        var inHomePort = !record.OwnerRef.StartsWith(DnsOnlyRef, StringComparison.Ordinal);
        // Only a name HomePort's gate routed falls back to its catch-all, so only then is the edge worth asking.
        var gated = record.Gated && inHomePort;
        var steps = run.State.Steps.ToList();
        if (record.Proxy is not null)
        {
            steps.Insert(steps.FindIndex(s => s.Id == WireSteps.Dns),
                new(WireSteps.Proxy, "Remove the reverse proxy rule", StepState.Pending));
        }

        if (gated)
        {
            steps.Insert(steps.FindIndex(s => s.Id == WireSteps.Dns),
                new(WireSteps.Edge, "Check what answers for the name", StepState.Pending));
        }

        Publish(run, run.State with { Steps = steps });
        var connection = inHomePort ? await PortalAsync(db, record.Portal, ct) : new HomePortConnection(null, null);
        if (!await RemoveFromHomePortAsync(run, services, db, key, record, connection, actor, ct))
        {
            foreach (var step in new[] { WireSteps.Proxy, WireSteps.Edge, WireSteps.Dns })
            {
                Set(run, step, StepState.Skipped, "Kept, because HomePort may still route it.");
            }

            return;
        }

        if (record.Dns is not null || record.Proxy is not null)
        {
            // HomePort's side is gone: a later Wire must not think it's still wired.
            var reference = DnsOnlyRef + Guid.NewGuid().ToString("N");
            record = record with { OwnerRef = reference, Wire = new PlanRef(reference, Direct: true), Unwire = null, Portal = null };
            await SaveAsync(db, key, record, isNew: false, actor, "wiring.unwire");
        }

        WiringProxy? ownRule = null;
        if (record.Proxy is { } rule)
        {
            Set(run, WireSteps.Proxy, StepState.Running);
            var removed = await routes.DeleteRuleAsync(
                rule.HostId, rule.ConnectionId, rule.RuleId, actor, ct, sourceHost: record.Address);
            if (!removed.Ok && !removed.Kept)
            {
                Set(run, WireSteps.Proxy, StepState.Failed, removed.Message);
                Set(run, WireSteps.Edge, StepState.Skipped, "Not checked, because the reverse proxy rule is still there.");
                Set(run, WireSteps.Dns, StepState.Skipped, "Kept, because the reverse proxy may still answer for it.");
                return;
            }

            record = record with { Proxy = null };
            await SaveAsync(db, key, record, isNew: false, actor, "wiring.unwire");
            Set(run, WireSteps.Proxy, removed.Ok ? StepState.Ok : StepState.Skipped,
                removed.Ok ? removed.Message : $"{removed.Message} Remove it in DSM if it shouldn't stay.");
            ownRule = removed.Ok ? rule : null;
        }

        if (gated)
        {
            // A diagnosis, never a gate: HomePort's part is confirmed gone, so the rest goes whatever the edge says.
            await EdgeCheckAsync(run, record.Address, record.Dns is not null, ownRule, connection, ct);
        }

        if (record.Dns is not { } made)
        {
            Set(run, WireSteps.Dns, StepState.Skipped, "Rigging didn't create a DNS record for this.");
        }
        else
        {
            Set(run, WireSteps.Dns, StepState.Running);
            var change = await dns.DeleteAsync(made.HostId, made.Zone, made.Name, made.Type, actor, ct);
            if (change.State is DnsStates.Refused or DnsStates.Unknown)
            {
                Set(run, WireSteps.Dns, StepState.Failed, change.Message);
                return;
            }

            Set(run, WireSteps.Dns, StepState.Ok, $"Removed {made.Name}.");
        }

        await WiringStore.DeleteAsync(db, key, actor.Name, actor.Address, CancellationToken.None);
    }

    private async Task<bool> RemoveFromHomePortAsync(
        Running run, IServiceProvider services, RiggingDb db, string key, WiringRecord record, HomePortConnection connection,
        Actor actor, CancellationToken ct)
    {
        if (record.OwnerRef.StartsWith(DnsOnlyRef, StringComparison.Ordinal))
        {
            Set(run, WireSteps.HomePort, StepState.Skipped, "Nothing was added to HomePort.");
            return true;
        }

        Set(run, WireSteps.HomePort, StepState.Running);
        bool Fail(string? message)
        {
            Set(run, WireSteps.HomePort, StepState.Failed, message);
            return false;
        }

        if (connection is not { Url: { } url, Token: { } token })
        {
            return Fail("HomePort isn't set up, so its gate route and tab can't be removed.");
        }

        var wiring = services.GetRequiredService<WiringService>();
        if (record.Unwire is null && !record.Wire.Direct)
        {
            var polled = await wiring.PollAsync(url, token, record.Wire, ct);
            // A plan whose answer was lost may still be arriving, and mustn't be approved after the cleanup.
            for (var again = 0; again < 3 && polled is { Status: "missing", Plan.PlanId: null }; again++)
            {
                await Task.Delay(PollEvery, ct);
                polled = await wiring.PollAsync(url, token, record.Wire, ct);
            }

            if (polled.Status is null)
            {
                return Fail(polled.Problem);
            }

            if (polled is { Status: "pending", Plan.PlanId: { } planId }
                && await wiring.CancelPlanAsync(url, token, planId, ct) is { } refused)
            {
                return Fail(refused);
            }
        }

        if (record.Unwire is null)
        {
            var drafted = await wiring.DraftUnwireAsync(url, token, record.OwnerRef, ct);
            if (drafted.Problem is not null)
            {
                return Fail(drafted.Problem);
            }

            if (drafted.Draft is not { } draft)
            {
                Set(run, WireSteps.HomePort, StepState.Ok, "Nothing of this rig is left in HomePort.");
                return true;
            }

            // Saved before any write, so it's audited and a lost answer or restart still finds what was asked.
            await SaveAsync(db, key, record with { Unwire = new PlanRef(draft.ClientRef) }, isNew: false, actor, "wiring.unwire");
            // A wiring that needed approval is removed the same way: both deletes in one plan, neither going ahead of it.
            var applied = record.Wire.Direct || draft.Lines.Count == 1
                ? await wiring.ApplyAsync(url, token, draft, CancellationToken.None)
                : new Applied(0, draft);
            if (applied.Problem is not null)
            {
                await SaveAsync(db, key, record, isNew: false, actor, "wiring.unwire-dropped");
                return Fail(applied.Done == 0
                    ? applied.Problem
                    : applied.Problem + await StillThereAsync(wiring, url, token, record.OwnerRef, ct));
            }

            if (applied.Remaining is not { } remaining)
            {
                return await ConfirmGoneAsync(run, wiring, db, key, record, url, token, "Removed the gate route and tab.", actor, ct);
            }

            var sent = await wiring.SendPlanAsync(url, token, remaining, CancellationToken.None);
            if (sent.Plan is null)
            {
                await SaveAsync(db, key, record, isNew: false, actor, "wiring.unwire-dropped");
                return Fail(applied.Done == 0
                    ? sent.Problem
                    : sent.Problem + await StillThereAsync(wiring, url, token, record.OwnerRef, ct));
            }

            record = record with { Unwire = sent.Plan };
            await SaveAsync(db, key, record, isNew: false, actor, "wiring.unwire");
        }

        var (plan, outcome) = await FollowAsync(run, WireSteps.HomePort, wiring, url, token, record.Unwire!, ct,
            await StillThereAsync(wiring, url, token, record.OwnerRef, ct));
        if (outcome == "applied")
        {
            return await ConfirmGoneAsync(run, wiring, db, key, record, url, token,
                "Approved in HomePort: the gate route and tab are gone.", actor, ct);
        }

        // A settled plan that didn't apply leaves the app wired; a pending one is followed again next time.
        await SaveAsync(db, key, record with { Unwire = outcome is null ? plan : null }, isNew: false, actor, "wiring.unwire-dropped");
        return Fail((outcome is null
            ? "The plan to unrig it is still waiting in HomePort."
            : $"The plan to unrig it is {outcome}.") + await StillThereAsync(wiring, url, token, record.OwnerRef, ct));
    }

    /// <summary>
    /// What HomePort still lists of a wiring, as a sentence to end an unrig's message with; empty when there's nothing or
    /// it can't be read. Part of it may have gone ahead of a plan.
    /// </summary>
    private static async Task<string> StillThereAsync(
        WiringService wiring, Uri url, string token, string ownerRef, CancellationToken ct) =>
        (await wiring.DraftUnwireAsync(url, token, ownerRef, ct)).Draft is { } left
            ? $" Still in HomePort: {string.Join(", ", left.Lines.Select(line => line["Delete ".Length..]))}."
            : "";

    /// <summary>
    /// Whether HomePort's own lists show nothing left with this wiring's <c>ownerRef</c>, after its delete was read as
    /// applied. Only that read lets the rest of Unwire go on (v1 §7); until then the DNS record and proxy rule stay.
    /// </summary>
    private async Task<bool> ConfirmGoneAsync(
        Running run, WiringService wiring, RiggingDb db, string key, WiringRecord record, Uri url, string token, string done,
        Actor actor, CancellationToken ct)
    {
        // Items still listed may only lag the delete; a refusal to read won't change by waiting.
        var left = await wiring.DraftUnwireAsync(url, token, record.OwnerRef, ct);
        for (var again = 0; again < 2 && left.Draft is not null; again++)
        {
            await Task.Delay(PollEvery, ct);
            left = await wiring.DraftUnwireAsync(url, token, record.OwnerRef, ct);
        }

        if (left is { Draft: null, Problem: null })
        {
            Set(run, WireSteps.HomePort, StepState.Ok, done);
            return true;
        }

        // That delete is settled, so the next Unwire drafts a new one from what HomePort lists then.
        await SaveAsync(db, key, record with { Unwire = null }, isNew: false, actor, "wiring.unwire-dropped");
        Set(run, WireSteps.HomePort, StepState.Failed, left.Problem is { } problem
            ? $"{problem} Rigging can't confirm HomePort's part is gone, so it keeps the rest for now. Unrig again to retry."
            : "HomePort says the removal applied but still lists this rig's gate app or tab, so Rigging keeps the rest for now. Unrig again to retry.");
        return false;
    }

    /// <summary>
    /// Tells what answers for a name HomePort no longer routes. HomePort's catch-all gives its unknown-host 404 (or its
    /// redirect home); anything else means an exact rule, usually DSM's, claims the name. It's named when Rigging's DSM
    /// adapter can see it. Only ever a diagnosis: whatever goes wrong here, Unwire goes on.
    /// </summary>
    /// <param name="ownRecord">Rigging made the name's DNS record, and removes it next.</param>
    /// <param name="ownRule">Rigging's own rule for the name, removed just now, so not a claim.</param>
    /// <param name="connection">The HomePort this wiring was in, whose home page a redirect may lead to.</param>
    private async Task EdgeCheckAsync(
        Running run, string name, bool ownRecord, WiringProxy? ownRule, HomePortConnection connection, CancellationToken ct)
    {
        Set(run, WireSteps.Edge, StepState.Running);
        if (await ResolveAsync(name, ct) is not { Length: > 0 })
        {
            Set(run, WireSteps.Edge, StepState.Ok, $"{name} doesn't resolve, so nothing answers for it.");
            return;
        }

        var gone = "HomePort's part is gone, so Unrig went on.";
        var after = ownRecord ? " Rigging still removes the DNS record it made, so the name stops resolving for that rule too." : "";
        var address = new Uri($"https://{name}/");
        try
        {
            // Only an HTTPS rule on 443 takes the name from the catch-all. A host that stops answering mustn't hold up
            // the cleanup after this, so the lookup gets a short deadline of its own.
            ProxyRulesView? view = null;
            using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                deadline.CancelAfter(RuleLookupLimit);
                try
                {
                    view = await routes.ListRulesAsync(deadline.Token);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                }

                // A host that timed out is only a problem in the list, which would hide a rule it has.
                if (deadline.IsCancellationRequested)
                {
                    ct.ThrowIfCancellationRequested();
                    view = null;
                }
            }

            if (view is null)
            {
                Set(run, WireSteps.Edge, StepState.Skipped,
                    $"Rigging's hosts didn't list their reverse proxy rules in time, so it didn't check what answers for {name}. {gone}{after}");
                return;
            }

            var claims = view.Rules.Where(r => r.Rule.SourceHost.Equals(name, StringComparison.OrdinalIgnoreCase)
                && r.Rule is { SourceScheme: "https", SourcePort: 443 }
                && !(ownRule is not null && r.HostId == ownRule.HostId && r.Rule.ConnectionId == ownRule.ConnectionId
                    && r.Rule.Id == ownRule.RuleId)).ToList();
            if (claims.Count > 0)
            {
                var named = string.Join("; ", claims.Select(c => $"\"{c.Rule.Description}\" on {c.HostName} sends it to "
                    + $"{c.Rule.DestinationScheme}://{c.Rule.DestinationHost}:{c.Rule.DestinationPort}"));
                Set(run, WireSteps.Edge, StepState.Warning,
                    $"A DSM rule now claims this name: {named}. {gone} Remove the rule in DSM if it shouldn't stay.{after}");
                return;
            }

            using var client = http.CreateClient(VerifyClient);
            using var response = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, ct);
            if (response.StatusCode == HttpStatusCode.NotFound
                || (RedirectHome(response, name) is { } home && HomePortOrigins(connection).Contains(Origin(home))))
            {
                Set(run, WireSteps.Edge, StepState.Ok, $"HomePort no longer routes {name}.");
                return;
            }

            if (RedirectHome(response, name) is { } elsewhere)
            {
                Set(run, WireSteps.Edge, StepState.Warning,
                    $"{name} now redirects to {elsewhere.GetLeftPart(UriPartial.Authority)}/, which Rigging can't confirm "
                    + $"is HomePort's home page, so a DSM rule or another proxy may claim this name. {gone}{after}");
                return;
            }

            var unseen = view.Problems.Count == 0 ? ", one Rigging can't see" : "";
            Set(run, WireSteps.Edge, StepState.Warning,
                $"Something other than HomePort answers for {name} (HTTP {(int)response.StatusCode}), so a DSM rule or "
                + $"another proxy now claims this name{unseen}. {gone}{after}");
        }
        catch (HttpRequestException)
        {
            Set(run, WireSteps.Edge, StepState.Skipped, $"Rigging couldn't connect to {address} to check.");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            Set(run, WireSteps.Edge, StepState.Skipped, $"{address} didn't answer in time.");
        }
#pragma warning disable CA1031 // A diagnosis must never stop the cleanup after it.
        catch (Exception e) when (e is not OperationCanceledException)
#pragma warning restore CA1031
        {
            LogFailed(e);
            Set(run, WireSteps.Edge, StepState.Skipped, "Rigging couldn't check; see Rigging's log.");
        }
    }

    // HomePort answers a name it doesn't know with a plain 404, or (when set to) with a redirect to its own home page,
    // which is on another name. Any backend can redirect to some other site's root, so only HomePort's own names count.
    private static Uri? RedirectHome(HttpResponseMessage response, string name) =>
        (int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { IsAbsoluteUri: true } to
            && to.AbsolutePath == "/" && to.Query.Length == 0
            && !string.Equals(to.IdnHost, name, StringComparison.OrdinalIgnoreCase)
            ? to
            : null;

    // Rigging may know HomePort only by its LAN address; when docked, HomePort's public origin is a frame ancestor.
    // Whole origins are compared, so another service on HomePort's machine (DSM on another port) doesn't count.
    private HashSet<string> HomePortOrigins(HomePortConnection connection)
    {
        var origins = new HashSet<string>(StringComparer.Ordinal);
        if (connection.Url is { } url)
        {
            origins.Add(Origin(url));
        }

        foreach (var origin in hosting.FrameAncestors.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            if (Uri.TryCreate(origin, UriKind.Absolute, out var framer))
            {
                origins.Add(Origin(framer));
            }
        }

        return origins;
    }

    private static string Origin(Uri uri) => $"{uri.Scheme}://{uri.IdnHost}:{uri.Port}".ToLowerInvariant();

    // What a pick on one host needs, gathered once for the app and each of its services.
    private sealed record Picker(IReadOnlyList<ContainerInfo> Host, HostWiring Wiring, IReadOnlyList<string> Inferred)
    {
        public UpstreamChoice Pick(IReadOnlyList<ContainerInfo> app, int? httpPort) =>
            UpstreamPicker.Pick(app, Host, Wiring, Inferred, httpPort);

        public IReadOnlyList<RigService> Services(IReadOnlyList<ContainerInfo> app) =>
            UpstreamPicker.Services(app, Host, Wiring, Inferred);
    }

    private async Task<Picker> PickerAsync(RiggingDb db, string hostId, HomePortConnection connection, CancellationToken ct)
    {
        var wiring = await HostWirings.GetAsync(db, hostId, ct);
        var host = (await status.GetAsync(ct)).Apps.Where(a => a.Status.HostId == hostId)
            .SelectMany(a => a.Containers).ToList();

        var known = new List<KnownService>();
        if (publicUrl.Base is { } self)
        {
            known.Add(new(self, c => LastSegment(c.Image.Reference) == "rigging"));
        }

        if (agents.IsConnected(hostId))
        {
            try
            {
                var settings = await agents.AskAsync<AgentSettingsView>(hostId, AgentOps.SettingsGet, null, ct);
                if (settings.Arcane.Url.Value is { } arcane && Uri.TryCreate(arcane, UriKind.Absolute, out var arcaneUrl))
                {
                    known.Add(new(arcaneUrl, c => LastSegment(c.Image.Reference).StartsWith("arcane", StringComparison.Ordinal)));
                }
            }
            catch (AgentCallException)
            {
                // Then Arcane's address tells nothing.
            }
        }

        if (connection.Url is { } url)
        {
            known.Add(new(url, c => LastSegment(c.Image.Reference) == "homeport"));
        }

        return new(host, wiring, UpstreamPicker.InferAddresses(host, known));

        static string LastSegment(string image)
        {
            var repository = image.Split('@')[0];
            var segment = repository[(repository.LastIndexOf('/') + 1)..];
            return segment.Split(':')[0];
        }
    }

    /// <summary>
    /// Where a new record points: the expected public IPv4 address, else HomePort's host name (its gate serves it).
    /// </summary>
    private static async Task<string?> DnsTargetAsync(
        RiggingDb db, HomePortConnection connection, string name, CancellationToken ct)
    {
        if ((await PublicAddressSettings.GetAsync(db, ct)).FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) is { } ip)
        {
            return ip.ToString();
        }

        return connection.Url is { HostNameType: UriHostNameType.Dns } url && url.IdnHost.Contains('.', StringComparison.Ordinal)
            && !string.Equals(url.IdnHost, name, StringComparison.OrdinalIgnoreCase)
            ? url.IdnHost.ToLowerInvariant()
            : null;
    }

    private async Task<string> ImageAsync(WireRequest request, CancellationToken ct)
    {
        var row = (await status.GetAsync(ct)).Apps
            .FirstOrDefault(r => r.Status.HostId == request.HostId && r.Status.AppId == request.AppId);
        return (row is null ? null : StatusChips.IconUrl(row.Status)?.AbsoluteUri) ?? WiringDefaults.FallbackImage;
    }

    private async Task<IPAddress[]> ResolveAsync(string name, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            return await probes.ResolveAsync(name, timeout.Token).WaitAsync(timeout.Token);
        }
        catch (Exception e) when (e is SocketException or ArgumentException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return [];
        }
    }

    private static Task SaveAsync(RiggingDb db, string key, WiringRecord record, bool isNew, Actor actor, string action) =>
        WiringStore.SaveAsync(db, key, record, isNew, actor.Name, actor.Address, action, CancellationToken.None);

    private void Set(Running run, string id, StepState state, string? message = null, string? link = null) =>
        Publish(run, run.State with
        {
            Steps = [.. run.State.Steps.Select(s => s.Id == id ? s with { State = state, Message = message, Link = link } : s)],
        });

    private void Publish(Running run, WireRun state)
    {
        run.State = state;
        Changed?.Invoke(state);
    }

    [LoggerMessage(LogLevel.Error, "A wiring run failed")]
    private partial void LogFailed(Exception e);

    [GeneratedRegex(@"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$")]
    private static partial Regex HostShape();

    private sealed class Running(WireRun state, CancellationTokenSource cancel)
    {
        private volatile WireRun _state = state;

        public WireRun State
        {
            get => _state;
            set => _state = value;
        }

        public CancellationTokenSource Cancel => cancel;

        /// <summary>Another app was being wired at this name when the run started.</summary>
        public bool NameTaken { get; set; }

        public Task Task { get; set; } = Task.CompletedTask;
    }
}
