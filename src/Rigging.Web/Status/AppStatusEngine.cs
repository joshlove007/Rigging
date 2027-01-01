using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;

namespace Rigging.Web.Status;

/// <summary>
/// Works out the "wired" status of every app on one or more hosts (docs/design.md §6.2). Pure: everything it needs is
/// passed in, so the caller decides when to read HomePort, resolve DNS and ask agents for certificates.
/// </summary>
public static class AppStatusEngine
{
    /// <param name="dns">Resolved addresses per host name (empty: doesn't resolve; missing: not checked).</param>
    /// <param name="certificates">The agent's <c>cert.status</c> per host name (missing: not checked).</param>
    /// <param name="backups">What Arcane has backed up, per host id (missing: unknown).</param>
    /// <param name="checks">Rigging's own HTTP check per app (<see cref="AppChecks"/>; missing: not checked).</param>
    public static IReadOnlyList<AppStatus> Compute(
        IReadOnlyList<HostInventory> hosts,
        HomePortSnapshot? homePort,
        IReadOnlyDictionary<string, IReadOnlyList<IPAddress>> dns,
        IReadOnlyDictionary<string, CertificateStatus> certificates,
        StatusOptions options,
        IReadOnlyDictionary<string, HostBackups>? backups = null,
        IReadOnlyDictionary<(string HostId, string AppId), AppCheck>? checks = null)
    {
        ArgumentNullException.ThrowIfNull(hosts);
        ArgumentNullException.ThrowIfNull(dns);
        ArgumentNullException.ThrowIfNull(certificates);
        ArgumentNullException.ThrowIfNull(options);

        var apps = hosts.SelectMany(h => AppGrouping.Group(h.Snapshot).Select(a => new HostedApp(h, a))).ToList();
        var matches = homePort?.GateApps is { } gateApps
            ? EndpointMatcher.Match(apps, gateApps, options.Index)
            : null;
        var dnsByHost = ByHostName(dns);
        var certsByHost = ByHostName(certificates);
        var publicSubnets = new Dictionary<HostInventory, IReadOnlyList<PublicSubnet>>(ReferenceEqualityComparer.Instance);
        foreach (var host in hosts)
        {
            publicSubnets.TryAdd(host, PublicSubnets.Find(host.Snapshot.Networks, host.Addresses));
        }

        return [.. apps.Select(app =>
        {
            var gateMatches = matches?[app] ?? [];
            // The parser already strips credentials from upstreams; this keeps statuses clean for any other source too.
            var routes = gateMatches.Where(m => m.Kind == GateMatchKind.Exact)
                .Select(m => m.Gate with { Upstream = HomePortJson.SafeUrl(m.Gate.Upstream, requirePort: true) ?? "" })
                .ToList();
            // Every gate upstream that matched this app, exactly or not: a container one of them names isn't a one-shot step.
            // Unknown (null) when HomePort is connected but its routes couldn't be read; no HomePort means no gate routes.
            IReadOnlySet<string>? upstreamHosts = homePort is { GateApps: null }
                ? null
                : gateMatches.Select(m => EndpointMatcher.ParseUpstream(m.Gate.Upstream)?.Host).OfType<string>()
                    .ToHashSet(StringComparer.Ordinal);
            // Only routes the running gate serves are a gate in front of the app: for health evidence and for exposure.
            var servedRoutes = routes.Where(r => r is { Enabled: true, Served: true }).ToList();
            var address = Address(homePort, gateMatches, app.App.Containers);
            var recognized = options.Index.MatchAll(app.App.Containers.Select(c => c.Image.Reference));

            var health = StatusColumns.Health(app.App.Containers, servedRoutes, upstreamHosts,
                checks?.GetValueOrDefault((app.Host.HostId, app.App.Id)));

            return new AppStatus(
                app.Host.HostId,
                app.App.Id,
                app.App.Name,
                app.App.Kind,
                [.. app.App.Containers.Select(AppGrouping.ContainerName)],
                recognized,
                address,
                [.. address.Hosts.Select(h => StatusColumns.Dns(h, dnsByHost.GetValueOrDefault(h), options.ExpectedPublicAddresses))],
                [.. address.Hosts.Select(h => StatusColumns.Certificate(h, certsByHost.GetValueOrDefault(h), options.Now))],
                Route(address, routes),
                StatusColumns.Tab(homePort, address.Hosts, routes),
                StatusColumns.SignIn(recognized),
                health,
                BackupStatuses.Of(backups?.GetValueOrDefault(app.Host.HostId), app.App.Id, options.Now),
                [.. app.App.Containers.SelectMany(c => StatusColumns.Exposure(c, servedRoutes.Count > 0, options.Index, publicSubnets[app.Host]))])
            {
                // Not while the gate's routes are unknown: one of them may lead here.
                StoppedOnPurpose = health.Overall == HealthVerdict.NotRunning && upstreamHosts is not null
                    // A route that only may lead here counts too: better listed than a dead address hidden.
                    && !gateMatches.Any(m => m.Gate.Enabled)
                    && app.App.Containers.All(StoppedCleanly),
            };
        })];
    }

    // Exit 0, or the signals a stop sends (SIGTERM, then SIGKILL). A crash, or an exit code Rigging wasn't told, isn't;
    // nor is the out-of-memory killer or a start Docker couldn't make. The killer exits 137 too, so that one needs the
    // runtime facts, which older agents don't send.
    private static bool StoppedCleanly(ContainerInfo container) =>
        container is { State: ContainerState.Exited, Inspected: true, ExitCode: 0 or 137 or 143 }
        && (container.Runtime is { OomKilled: false, StartFailed: false } || (container.Runtime is null && container.ExitCode != 137));

    /// <summary>The public host names Compute will report, so the caller knows what to resolve and probe first.</summary>
    public static IReadOnlyList<string> HostNamesToCheck(
        IReadOnlyList<HostInventory> hosts, HomePortSnapshot? homePort, StatusOptions options) =>
        HostNames(Compute(hosts, homePort, new Dictionary<string, IReadOnlyList<IPAddress>>(), new Dictionary<string, CertificateStatus>(), options));

    internal static IReadOnlyList<string> HostNames(IReadOnlyList<AppStatus> apps) =>
        [.. apps.SelectMany(a => a.Address.Hosts).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal)];

    private static AddressStatus Address(HomePortSnapshot? homePort, List<GateMatch> matches, IReadOnlyList<ContainerInfo> containers)
    {
        if (homePort is null)
        {
            return new AddressStatus(AddressState.Unknown, [], "HomePort isn't connected, so routes can't be seen");
        }

        if (homePort.GateApps is null)
        {
            return new AddressStatus(AddressState.Unknown, [], $"Couldn't read HomePort's gate apps: {homePort.Problem ?? "no answer"}");
        }

        var hosts = matches.Where(m => m.Kind == GateMatchKind.Exact)
            .Select(m => m.Gate.Host).Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal).ToList();

        // Its ports and networks aren't known, so "no route" can't be said; routes that matched exactly still count.
        var uninspected = containers.Where(c => !c.Inspected).Select(AppGrouping.ContainerName).ToList();
        if (uninspected.Count > 0)
        {
            var why = $"Rigging couldn't inspect {string.Join(", ", uninspected)}, so it can't tell which routes point at this app";
            return new AddressStatus(AddressState.Unknown, hosts, hosts.Count > 0 ? $"{string.Join(", ", hosts)}; {why}" : why);
        }

        var unknown = matches.Where(m => m.Kind == GateMatchKind.Unknown).ToList();
        if (unknown.Count > 0)
        {
            return new AddressStatus(AddressState.Unknown, hosts, Unknown(unknown), unknown.Any(m => m.EdgeUnknown),
                [.. unknown.Select(m => m.Gate)]);
        }

        return hosts.Count > 0
            ? new AddressStatus(AddressState.Known, hosts, string.Join(", ", hosts))
            : new AddressStatus(AddressState.None, [], "No HomePort route points at this app");
    }

    /// <summary>
    /// Why routes may lead here, each cause said once: "3 HomePort routes might lead here (a, b, c), but Rigging doesn't
    /// know HomePort's edge container on this host, so it can't tell where they go. Name it on the host page." One
    /// route keeps its own sentence; routes with another doubt each get theirs.
    /// </summary>
    internal static string Unknown(IReadOnlyList<GateMatch> unknown)
    {
        if (unknown.Count == 1)
        {
            return unknown[0].Reason;
        }

        var edge = unknown.Where(m => m.EdgeUnknown && m.Doubt is not null).ToList();
        var parts = new List<string>();
        if (edge.Count > 1)
        {
            parts.Add($"{edge.Count} HomePort routes might lead here ({Names(edge)}), but Rigging doesn't know HomePort's edge container "
                + "on this host, so it can't tell where they go. Name it on the host page");
        }

        foreach (var group in unknown.Except(edge.Count > 1 ? edge : []).GroupBy(m => m.Doubt ?? m.Reason, StringComparer.Ordinal))
        {
            var same = group.ToList();
            parts.Add(same.Count == 1 || group.Key == same[0].Reason
                ? string.Join("; ", same.Select(m => m.Reason).Distinct(StringComparer.Ordinal))
                : $"{same.Count} HomePort routes might lead here ({Names(same)}); {group.Key}");
        }

        return string.Join(". ", parts);

        static string Names(IEnumerable<GateMatch> matches) =>
            string.Join(", ", matches.Select(m => $"{m.Gate.Host}{m.Gate.PathPrefix?.TrimEnd('/')}").Distinct(StringComparer.Ordinal));
    }

    private static RouteStatus Route(AddressStatus address, List<GateApp> routes)
    {
        if (routes.Count > 0)
        {
            var text = string.Join("; ", routes.Select(r => $"{r.Host}{r.PathPrefix}: " + (r switch
            {
                { Enabled: false } => "route turned off in HomePort",
                { Served: false } => "set up in HomePort, but the gate isn't serving it",
                { Maintenance: true } => "in maintenance",
                _ => r.Summary ?? r.Mode ?? "no rule summary",
            }) + StatusColumns.OwnerText(r.Owner)));
            var state = routes.Any(r => r is { Enabled: true, Served: true, Maintenance: false }) ? RouteState.Routed
                : routes.Any(r => r is { Enabled: true, Served: true }) ? RouteState.Maintenance
                : routes.Any(r => r.Enabled) ? RouteState.NotServed
                : RouteState.Disabled;
            return new RouteStatus(state, routes, text);
        }

        return address.State == AddressState.Unknown
            ? new RouteStatus(RouteState.Unknown, [], address.Text)
            : new RouteStatus(RouteState.None, [], "No gate route");
    }

    private static Dictionary<string, T> ByHostName<T>(IReadOnlyDictionary<string, T> byName)
    {
        var result = new Dictionary<string, T>(StringComparer.Ordinal);
        foreach (var (name, value) in byName)
        {
            result.TryAdd(name.Trim().TrimEnd('.').ToLowerInvariant(), value);
        }

        return result;
    }
}
