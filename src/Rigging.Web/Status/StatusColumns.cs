using System.Globalization;
using System.Net;
using Rigging.Contracts;
using Rigging.Web.Expiry;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>The columns of §6.2 that only need an app's own facts.</summary>
internal static class StatusColumns
{
    private const int ExpiringWithinDays = 14;

    public static DnsCheck Dns(string host, IReadOnlyList<IPAddress>? resolved, IReadOnlyList<IPAddress> expected)
    {
        if (resolved is null)
        {
            return new DnsCheck(host, DnsState.NotChecked, [], $"{host}: DNS not checked");
        }

        var addresses = resolved.Select(a => a.ToString()).ToList();
        if (addresses.Count == 0)
        {
            return new DnsCheck(host, DnsState.DoesNotResolve, [], $"{host} doesn't resolve");
        }

        // Compared per address family, so an AAAA record isn't "wrong" when only an IPv4 address is expected.
        var wrong = resolved.Where(a => expected.Any(e => e.AddressFamily == a.AddressFamily) && !expected.Contains(a)).ToList();
        var list = string.Join(", ", addresses);
        return wrong.Count > 0
            ? new DnsCheck(host, DnsState.WrongIp, addresses, $"{host} resolves to {list}, expected {string.Join(", ", expected)}")
            : new DnsCheck(host, DnsState.Resolves, addresses, $"{host} resolves to {list}");
    }

    public static CertificateCheck Certificate(string host, CertificateStatus? cert, DateTimeOffset now)
    {
        if (cert is null)
        {
            return new CertificateCheck(host, CertificateState.NotChecked, null, null, $"{host}: certificate not checked");
        }

        if (!cert.Reachable)
        {
            return new CertificateCheck(host, CertificateState.Unreachable, null, null, $"Couldn't reach {host} over TLS");
        }

        if (cert.NotAfter is not { } notAfter)
        {
            return new CertificateCheck(host, CertificateState.Invalid, null, cert.Issuer, $"The certificate for {host} has no expiry date");
        }

        var days = (int)Math.Floor((notAfter - now).TotalDays);
        var date = notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
        if (notAfter <= now)
        {
            return new CertificateCheck(host, CertificateState.Invalid, days, cert.Issuer, $"The certificate for {host} expired on {date}");
        }

        if (cert.Names.Count > 0 && !cert.Names.Any(n => NameCovers(n, host)))
        {
            return new CertificateCheck(host, CertificateState.NameMismatch, days, cert.Issuer, $"The certificate doesn't cover {host}");
        }

        if (!cert.ChainValid)
        {
            return new CertificateCheck(host, CertificateState.Invalid, days, cert.Issuer, $"The certificate for {host} isn't trusted");
        }

        // "in 5 hours" on the last day, not "in 0 days": short-lived certificates get there.
        var when = ExpiryRules.When(notAfter, now);
        // A short-lived certificate (NotBefore known) is "expiring" from a quarter of its life left, as the expiry list
        // warns; otherwise under 14 days.
        var lifetime = cert.NotBefore is { } from && notAfter > from ? notAfter - from : (TimeSpan?)null;
        var expiring = ExpiryRules.CertificateExpiringWithin(lifetime) is { } within
            ? notAfter - now <= within
            : days < ExpiringWithinDays;
        return expiring
            ? new CertificateCheck(host, CertificateState.Expiring, days, cert.Issuer, $"The certificate for {host} expires {when}")
            : new CertificateCheck(host, CertificateState.Valid, days, cert.Issuer, $"Valid, expires {when}");
    }

    /// <summary>A certificate name covers a host when it's the same name, or a wildcard for exactly one more label.</summary>
    internal static bool NameCovers(string certName, string host)
    {
        var name = certName.Trim().TrimEnd('.').ToLowerInvariant();
        host = host.TrimEnd('.').ToLowerInvariant();
        if (!name.StartsWith("*.", StringComparison.Ordinal))
        {
            return name == host;
        }

        var suffix = name[1..];
        return host.EndsWith(suffix, StringComparison.Ordinal)
            && host.Length > suffix.Length
            && !host[..^suffix.Length].Contains('.', StringComparison.Ordinal);
    }

    /// <summary>
    /// The tabs that lead to the app. A tab linked to one of the app's gate routes (<see cref="Tab.GatedAppId"/>) is the
    /// strongest evidence and matches whatever its URL says; a tab linked to another gate app never matches here. A
    /// tab without such a link is resolved as HomePort's gate routes requests: against every gate route HomePort has
    /// (not only this app's), by host and, on a host with path-mode routes, the longest path prefix that covers its
    /// path. Only live routes (enabled and served) compete, so a turned-off <c>/apps/x</c> never takes a tab from a
    /// live <c>/apps</c>; inactive routes are tried only when no live one covers the URL (with the gate proxy off,
    /// none is served). It matches when the route it reaches is one of the app's.
    /// </summary>
    public static TabStatus Tab(HomePortSnapshot? homePort, IReadOnlyList<string> hosts, IReadOnlyList<GateApp> routes)
    {
        if (homePort?.Tabs is not { } tabs)
        {
            return new TabStatus(TabState.Unknown, [], homePort switch
            {
                null => "HomePort isn't connected",
                { TabsNotOffered: true } => "HomePort doesn't offer tabs yet",
                _ => "HomePort's tabs couldn't be read",
            });
        }

        var routeIds = routes.Select(r => r.Id).OfType<int>().ToHashSet();
        if (hosts.Count == 0 && routeIds.Count == 0)
        {
            return new TabStatus(TabState.Unknown, [], "No known address to match tabs against");
        }

        // The app's own addresses; a host with no route here (only in tests) falls back to matching by host.
        var fallback = hosts.Where(h => !routes.Any(r => KeyOf(r).Host == h)).Select(h => new RouteKey(h, null)).ToList();
        var appKeys = routes.Select(KeyOf).Concat(fallback).ToHashSet();
        var everyRoute = routes.Concat(homePort.GateApps ?? []).ToList();
        var live = everyRoute.Where(IsLive).Select(KeyOf).Concat(fallback).ToHashSet();
        var inactive = everyRoute.Where(r => !IsLive(r)).Select(KeyOf).ToHashSet();

        var found = tabs.Where(t => t.GatedAppId is { } gatedAppId
                ? routeIds.Contains(gatedAppId)
                : (Resolve(t.Url, live) ?? Resolve(t.Url, inactive)) is { } route && appKeys.Contains(route))
            .ToList();
        if (found.Count == 0)
        {
            return new TabStatus(TabState.None, [], "No tab");
        }

        var text = string.Join("; ", found.Select(TabText));
        return new TabStatus(found.Any(t => t.Enabled) ? TabState.Found : TabState.Disabled, found, text);
    }

    /// <summary>A gate route's address: its host (as the parser stored it, IPv6 without brackets) and path prefix.</summary>
    private readonly record struct RouteKey(string Host, string? PathPrefix);

    private static RouteKey KeyOf(GateApp route) => new(HomePortJson.NormalizeHost(route.Host) ?? route.Host, route.PathPrefix);

    private static bool IsLive(GateApp route) => route is { Enabled: true, Served: true };

    /// <summary>The route a URL reaches: same host, and of the prefixes covering its path the longest (no prefix covers any path).</summary>
    private static RouteKey? Resolve(string url, IEnumerable<RouteKey> routes) =>
        routes.Select(r => (Route: r, Length: MatchLength(url, r.Host, r.PathPrefix)))
            .Where(m => m.Length is not null)
            .OrderByDescending(m => m.Length)
            .Select(m => (RouteKey?)m.Route)
            .FirstOrDefault();

    /// <summary>
    /// Whether a tab's URL leads to this address: the same host and, for a path-mode route, a path that is the prefix
    /// or under it, by whole segments and ignoring case (<c>/jellyfin</c> covers <c>/Jellyfin/web</c>, not
    /// <c>/jellyfin2</c>, and not <c>/jellyfin%2Fweb</c>, whose encoded slash is part of one segment).
    /// </summary>
    internal static bool UrlMatches(string url, string host, string? pathPrefix) => MatchLength(url, host, pathPrefix) is not null;

    /// <summary>How many prefix segments the URL matches (0 for a route without a prefix), or null when it doesn't match.</summary>
    private static int? MatchLength(string url, string host, string? pathPrefix)
    {
        if (HomePortJson.NormalizeHost(url) != host)
        {
            return null;
        }

        if (pathPrefix is null)
        {
            return 0;
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            return null;
        }

        var prefix = Segments(pathPrefix);
        var path = Segments(uri.AbsolutePath);
        return path.Length >= prefix.Length
            && prefix.Select((segment, i) => string.Equals(segment, path[i], StringComparison.OrdinalIgnoreCase)).All(same => same)
            ? prefix.Length
            : null;
    }

    /// <summary>
    /// A path's segments, each decoded on its own: split on real slashes first, so an encoded one (<c>%2F</c>) stays
    /// inside its segment, as HomePort (ASP.NET Core) keeps it. Only the leading slash and trailing slashes are
    /// dropped: an empty segment inside (<c>/apps//x</c>) is a segment of its own, so that path isn't under <c>/apps/x</c>.
    /// </summary>
    private static string[] Segments(string path)
    {
        var trimmed = (path.StartsWith('/') ? path[1..] : path).TrimEnd('/');
        return trimmed.Length == 0 ? [] : [.. trimmed.Split('/').Select(Uri.UnescapeDataString)];
    }

    /// <summary>"Photos (Media): turned off in HomePort, docked, seen by Admins only (managed by Rigging)", in fixed words but the names.</summary>
    private static string TabText(Tab tab)
    {
        var text = tab.Category is null ? tab.Name : $"{tab.Name} ({tab.Category})";
        var notes = new List<string>();
        if (!tab.Enabled)
        {
            notes.Add("turned off in HomePort");
        }

        if (tab.Docked)
        {
            notes.Add("docked");
        }

        if (WhoSees(tab) is { } whoSees)
        {
            notes.Add(whoSees);
        }

        if (notes.Count > 0)
        {
            text += $": {string.Join(", ", notes)}";
        }

        return text + OwnerText(tab.Owner);
    }

    /// <summary>
    /// Who sees a tab, from its group levels (0 Admin, 1 Co-Admin, 998 anyone signed in, 999 Guest; a lower level is
    /// more privileged), in Rigging's own words: group names are HomePort's data and aren't fetched. HomePort shows a
    /// tab to levels <c>GroupMax..Group</c>, and with <c>AddToAdmin</c> to Admins and Co-Admins too
    /// (<c>TabVisibility.IsVisible</c>), so those two levels join the range when it reaches down to level 2.
    /// </summary>
    internal static string? WhoSees(Tab tab)
    {
        var most = tab.GroupMax ?? 0;
        if (tab.Group is not { } least || most < 0)
        {
            return null;
        }

        var empty = most > least;
        var plusAdmins = false;
        if (tab.AddToAdmin)
        {
            if (empty)
            {
                (most, least, empty) = (0, 1, false);
            }
            else if (most <= 2)
            {
                (most, least) = (0, Math.Max(least, 1));
            }
            else
            {
                plusAdmins = true;
            }
        }

        if (empty)
        {
            return "seen by nobody";
        }

        var who = (most, least) switch
        {
            (0, 0) => "Admins only",
            (0, 1) => "Admins and Co-Admins",
            (1, 1) => "Co-Admins only",
            (0, 998) => "everyone signed in",
            (0, >= 999) => "everyone, guests included",
            (0, _) => $"groups at level {least} or more privileged",
            _ when most == least => $"group level {least} only",
            _ => $"groups at levels {most} to {least}",
        };

        return plusAdmins ? $"seen by {who}, plus Admins and Co-Admins" : $"seen by {who}";
    }

    /// <summary>Who manages a route or tab, as a suffix: " (managed by Rigging)", or nothing when HomePort didn't say.</summary>
    internal static string OwnerText(HomePortOwner owner) => owner switch
    {
        HomePortOwner.Rigging => " (managed by Rigging)",
        HomePortOwner.HomePort => " (managed in HomePort)",
        HomePortOwner.External => " (managed by another tool)",
        _ => "",
    };

    public static SignInStatus SignIn(IReadOnlyList<KnownApp> recognized)
    {
        var supports = recognized.Select(r => r.SignIn).Distinct().ToList();
        var support = supports.Count == 1 ? supports[0] : SignInSupport.Unknown;
        var notes = recognized.Count == 1 ? recognized[0].OidcNotes : null;
        var text = support switch
        {
            SignInSupport.Oidc => "Supports OIDC; configured: unknown",
            SignInSupport.GateOnly => "Relies on the gate for sign-in; configured: unknown",
            SignInSupport.Own => "Has its own sign-in; configured: unknown",
            _ => "Sign-in support unknown",
        };
        return new SignInStatus(support, SignInConfigured.Unknown, notes, text);
    }

    /// <summary>
    /// A one-shot step of a compose app that ran to completion, like an init or migration container. Exit code 0 with
    /// restart policy <c>no</c> (the default) or <c>on-failure</c> isn't evidence on its own: a service stopped with
    /// <c>docker stop</c> exits 0 too, an internal database included. So it takes positive evidence from Compose: a
    /// running container of the same project waits for this one's service with <c>service_completed_successfully</c>
    /// (its <c>com.docker.compose.depends_on</c> label), directly or through other finished steps (web waits for seed,
    /// seed for migrate), or this one is a <c>docker compose run</c> one-off (<c>com.docker.compose.oneoff=True</c>)
    /// next to a running container of its project. As extra guards it publishes no ports and no gate route (matched or
    /// only possibly) names it or its aliases. A standalone container is never "finished", and nothing is while the
    /// gate's routes are unknown (<paramref name="upstreamHosts"/> null).
    /// </summary>
    /// <returns>The app's finished steps, in the order of <paramref name="app"/>.</returns>
    /// <param name="upstreamHosts">The hosts of every gate upstream that matched the app, exactly or not; null when unknown.</param>
    internal static List<ContainerInfo> FinishedSteps(IReadOnlyList<ContainerInfo> app, IReadOnlySet<string>? upstreamHosts)
    {
        if (upstreamHosts is null)
        {
            return [];
        }

        var projects = app.Where(c => c.Compose is not null).GroupBy(c => c.Compose!.Project, StringComparer.Ordinal).ToDictionary(
            g => g.Key,
            g => (Running: g.Any(c => c.State == ContainerState.Running), Awaited: AwaitedServices([.. g], upstreamHosts)),
            StringComparer.Ordinal);
        return [.. app.Where(c => c.Compose is { } compose && CouldBeFinished(c, upstreamHosts) && projects[compose.Project] is var project
            && ((IsOneOff(c) && project.Running) || (!IsHook(c) && project.Awaited.Contains(compose.Service))))];
    }

    /// <summary>A compose container that stopped the way a finished one-shot step does, whether or not anything waits for it.</summary>
    private static bool CouldBeFinished(ContainerInfo container, IReadOnlySet<string> upstreamHosts) =>
        container is { State: ContainerState.Exited, ExitCode: 0, Compose: not null, Ports.Count: 0 }
        && (container.RestartPolicy == "no" || container.RestartPolicy.StartsWith("on-failure", StringComparison.Ordinal))
        && !container.Networks.SelectMany(n => n.Aliases).Append(AppGrouping.ContainerName(container))
            .Any(name => upstreamHosts.Contains(name.ToLowerInvariant()));

    /// <summary>
    /// The services of one compose project that its running containers wait for to complete, directly or through a
    /// chain of steps that each look finished themselves. Each service is visited once, so a cycle ends the walk.
    /// A <c>docker compose run</c> one-off is no step in a chain: Compose ignores one-offs when it waits for a service.
    /// A service only extends the chain when every one of its replicas looks finished, since Compose fails the wait
    /// as soon as any replica exits nonzero. Compose's lifecycle-hook runners (<c>com.docker.compose.hook</c>) carry
    /// the service label too, but Compose doesn't wait for them, so they aren't replicas.
    /// </summary>
    private static HashSet<string> AwaitedServices(List<ContainerInfo> project, IReadOnlySet<string> upstreamHosts)
    {
        var steps = project.Where(c => !IsOneOff(c) && !IsHook(c)).GroupBy(c => c.Compose!.Service, StringComparer.Ordinal)
            .Where(g => g.All(c => CouldBeFinished(c, upstreamHosts)))
            .SelectMany(g => g).ToLookup(c => c.Compose!.Service, StringComparer.Ordinal);
        var awaited = new HashSet<string>(StringComparer.Ordinal);
        var pending = new Queue<string>(project.Where(c => c.State == ContainerState.Running).SelectMany(CompletedDependencies));
        while (pending.TryDequeue(out var service))
        {
            if (!awaited.Add(service))
            {
                continue;
            }

            foreach (var next in steps[service].SelectMany(CompletedDependencies))
            {
                pending.Enqueue(next);
            }
        }

        return awaited;
    }

    private static IReadOnlyList<string> CompletedDependencies(ContainerInfo container) =>
        LabelPolicy.CompletedDependencies(container.AllowedLabels.GetValueOrDefault(DependsOnLabel));

    private static bool IsOneOff(ContainerInfo container) =>
        string.Equals(container.AllowedLabels.GetValueOrDefault(OneOffLabel), "true", StringComparison.OrdinalIgnoreCase);

    private static bool IsHook(ContainerInfo container) => container.LabelKeys.Contains(HookLabel, StringComparer.Ordinal);

    private const string DependsOnLabel = "com.docker.compose.depends_on";
    private const string HookLabel = "com.docker.compose.hook";
    private const string OneOffLabel = "com.docker.compose.oneoff";

    /// <param name="upstreamHosts">
    /// The hosts of every gate upstream that matched the app, exactly or not: a container they name is never taken for a
    /// finished one-shot step. Null when HomePort's routes couldn't be read: then no container counts as finished.
    /// </param>
    public static HealthStatus Health(
        IReadOnlyList<ContainerInfo> containers, IReadOnlyList<GateApp> routes, IReadOnlySet<string>? upstreamHosts = null,
        AppCheck? check = null)
    {
        // Finished one-shot steps are left out of the verdict and only named in the text.
        var finished = FinishedSteps(containers, upstreamHosts);
        var counted = containers.Except(finished).ToList();
        var total = counted.Count;
        // Docker keeps a stopped container's last health status; only a running container's check means anything now.
        var live = counted.Where(c => c.State == ContainerState.Running).ToList();
        var running = live.Count;
        var state =
            running == 0 ? ContainerHealth.NotRunning
            : running < total ? ContainerHealth.PartlyRunning
            : live.Any(c => c.Health == HealthState.Unhealthy) ? ContainerHealth.SomeUnhealthy
            : live.Any(c => c.Health == HealthState.Starting) ? ContainerHealth.Starting
            : live.Any(c => c.Health == HealthState.Unknown) ? ContainerHealth.Unknown
            : live.Any(c => c.Health == HealthState.Healthy) ? ContainerHealth.AllHealthy
            : ContainerHealth.NoCheck;

        // Any unhealthy route wins; otherwise any healthy one is evidence, and routes not checked yet add nothing.
        GateHealth? gate = routes.Count == 0 ? null
            : routes.Any(r => r.Health == GateHealth.Unhealthy) ? GateHealth.Unhealthy
            : routes.Any(r => r.Health == GateHealth.Healthy) ? GateHealth.Healthy
            : GateHealth.Unknown;

        // The status code of the route the text describes: the first unhealthy one, or the first healthy one.
        var gateStatusCode = gate switch
        {
            GateHealth.Unhealthy => routes.First(r => r.Health == GateHealth.Unhealthy).HealthStatusCode,
            GateHealth.Healthy => routes.Where(r => r.Health == GateHealth.Healthy).Select(r => r.HealthStatusCode).FirstOrDefault(c => c is not null),
            _ => null,
        };

        // Rigging's own check stands in for the gate's where the gate doesn't list the app. Only an answer, or something
        // that takes the connection or refuses it without one, says anything about the app.
        bool? answers = check?.Outcome switch
        {
            HttpProbeOutcome.Answered => check.StatusCode < 500,
            HttpProbeOutcome.NoAnswer or HttpProbeOutcome.Refused => false,
            _ => null,
        };

        // A container that isn't running decides the verdict; the gate's check is extra evidence for a running app,
        // but "unknown" from the gate adds nothing: never invent up. Nor does a healthy gate vouch for a container whose
        // health couldn't be read.
        var overall =
            state == ContainerHealth.NotRunning ? HealthVerdict.NotRunning
            : state == ContainerHealth.PartlyRunning ? HealthVerdict.PartlyRunning
            : state == ContainerHealth.SomeUnhealthy || gate == GateHealth.Unhealthy ? HealthVerdict.Unhealthy
            : state == ContainerHealth.Starting ? HealthVerdict.Starting
            // Not before: an app that's still starting needn't answer yet.
            : answers == false ? HealthVerdict.Unhealthy
            : state == ContainerHealth.Unknown ? HealthVerdict.Unknown
            : state == ContainerHealth.AllHealthy || gate == GateHealth.Healthy || answers == true ? HealthVerdict.Healthy
            : gate == GateHealth.Unknown ? HealthVerdict.Unknown
            : HealthVerdict.NoCheck;

        var text = state switch
        {
            ContainerHealth.SomeUnhealthy => "Unhealthy",
            ContainerHealth.NotRunning => "Not running",
            ContainerHealth.PartlyRunning => "Partly running",
            ContainerHealth.Starting => "Starting",
            ContainerHealth.AllHealthy => "Healthy",
            ContainerHealth.Unknown => "Health unknown: " + string.Join(", ", live.Where(c => c.Health == HealthState.Unknown)
                .Select(AppGrouping.ContainerName)) + " couldn't be inspected",
            _ => "No health check",
        };
        text += $" ({running} of {total} running)";
        if (finished.Count > 0)
        {
            text += $"; finished: {string.Join(", ", finished.Select(AppGrouping.ContainerName))}";
        }
        // In a partly running app, a running container's failing check is still worth saying.
        if (state == ContainerHealth.PartlyRunning
            && live.Where(c => c.Health == HealthState.Unhealthy).Select(AppGrouping.ContainerName).ToList() is { Count: > 0 } sick)
        {
            text += $"; {string.Join(", ", sick)} {(sick.Count == 1 ? "is" : "are")} unhealthy";
        }
        if (gate is { } g)
        {
            text += g switch
            {
                GateHealth.Healthy when gateStatusCode is { } code => $"; gate: up (HTTP {code})",
                GateHealth.Healthy => "; gate: up",
                GateHealth.Unhealthy when gateStatusCode is { } code => $"; gate: the app answers HTTP {code}",
                GateHealth.Unhealthy => "; gate: can't reach the app",
                _ => "; gate: unknown",
            };
        }

        if (check is not null)
        {
            text += CheckText(check);
        }

        return new HealthStatus(overall, state, gate, gateStatusCode, running, total, text, [.. finished.Select(AppGrouping.ContainerName)],
            check);
    }

    private static string CheckText(AppCheck check)
    {
        var at = check.Path == "/" ? $"port {check.Port}" : $"{check.Path} on port {check.Port}";
        return check.Outcome switch
        {
            HttpProbeOutcome.Answered when check.StatusCode < 500 => $"; Rigging's check: HTTP {check.StatusCode} from {at}",
            HttpProbeOutcome.Answered => $"; Rigging's check: the app answers HTTP {check.StatusCode} on {at}",
            HttpProbeOutcome.NoAnswer => $"; Rigging's check: no HTTP answer on {at}",
            HttpProbeOutcome.Refused => $"; Rigging's check: nothing accepts connections on {at}",
            HttpProbeOutcome.Unreachable => $"; Rigging couldn't connect to {at} to check it",
            HttpProbeOutcome.NoAddress => "; not checked over HTTP: the agent doesn't know this host's LAN address",
            _ => "",
        };
    }

    /// <param name="publicSubnets">The host's networks in public address space (<see cref="PublicSubnets.Find"/>).</param>
    public static IEnumerable<ExposureWarning> Exposure(
        ContainerInfo container, bool hasRoute, KnownAppIndex? index = null, IReadOnlyList<PublicSubnet>? publicSubnets = null)
    {
        var name = AppGrouping.ContainerName(container);
        if (!container.Inspected)
        {
            // Its empty ports and risk flags mean "not known", never "safe".
            yield return new ExposureWarning(ExposureKind.NotInspected, name,
                $"Couldn't inspect {name}; its ports, mounts and risk aren't known");
            yield break;
        }

        foreach (var port in container.Ports.Where(p => !p.IsLoopback))
        {
            var ip = port.HostIp.Length == 0 ? "0.0.0.0" : port.HostIp;
            var endpoint = EndpointMatcher.FormatEndpoint(ip, port.HostPort);
            if (!string.Equals(port.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
            {
                endpoint += $"/{port.Protocol}";
            }

            var text = hasRoute ? $"{name} is reachable on {endpoint}, bypassing the gate" : $"{name} is published on {endpoint}";
            yield return new ExposureWarning(ExposureKind.PublishedPort, name, text, ip, port.HostPort, hasRoute);
        }

        if (container.Networks.Any(n => n.IsDefaultBridge))
        {
            yield return new ExposureWarning(ExposureKind.DefaultBridge, name,
                $"{name} is on Docker's default bridge network, which every container there can reach");
        }

        foreach (var finding in (publicSubnets ?? []).Where(p => container.Networks.Any(n => n.Name == p.Network)))
        {
            yield return new ExposureWarning(ExposureKind.PublicSubnet, name,
                $"{name} is on Docker network {finding.Network}, whose subnet {finding.Subnet} is public internet address space. " +
                PublicSubnets.Impact(finding),
                Network: finding.Network, Subnet: finding.Subnet, SuggestedSubnet: finding.Suggestion);
        }

        var risk = container.Risk;
        if (risk.Privileged)
        {
            yield return new ExposureWarning(ExposureKind.Privileged, name, $"{name} runs privileged, with full access to the host");
        }

        if (risk.HostNetwork)
        {
            yield return new ExposureWarning(ExposureKind.HostNetwork, name,
                $"{name} uses the host's network, so every port it listens on is exposed");
        }

        if (risk.HostPid)
        {
            yield return new ExposureWarning(ExposureKind.HostPid, name, $"{name} shares the host's processes");
        }

        if (risk.DockerSocketMounted && IsRiggingAgentReadingDocker(container, index ?? KnownAppIndex.Default))
        {
            // Expected, so not a warning. Still says the socket is there: an image name proves nothing on its own.
            yield return new ExposureWarning(ExposureKind.RiggingAgentSocket, name,
                $"{name} runs Rigging's agent image with the Docker socket mounted read-only, which the agent needs to read " +
                "Docker. The socket is still root on this host, and anyone can name an image like this: make sure it's your agent");
        }
        else if (risk.DockerSocketMounted)
        {
            yield return new ExposureWarning(ExposureKind.DockerSocket, name, $"{name} has the Docker socket, which is root on the host");
        }

        if (risk.Devices)
        {
            yield return new ExposureWarning(ExposureKind.Devices, name, $"{name} has host devices mapped in");
        }

        if (risk.CapAdd.Count > 0)
        {
            yield return new ExposureWarning(ExposureKind.CapAdd, name, $"{name} adds capabilities: {string.Join(", ", risk.CapAdd)}");
        }
    }

    private static readonly string[] DaemonSockets = ["/var/run/docker.sock", "/run/docker.sock"];

    /// <summary>
    /// Rigging's own agent exactly as documented: its image, nothing elevated, the default socket bind-mounted
    /// read-only, and every other mount that touches the host read-only except a single writable one at
    /// <c>/state</c> (which mustn't reach a socket itself). Anything else keeps the red warning: with a custom
    /// <c>DOCKER_HOST</c> the server can't tell which host folder holds the socket, so it doesn't try.
    /// </summary>
    internal static bool IsRiggingAgentReadingDocker(ContainerInfo container, KnownAppIndex index)
    {
        if (index.Match(container.Image.Reference)?.Id != RiggingAgentId
            || container.Risk is { Privileged: true } or { HostNetwork: true } or { HostPid: true } or { Devices: true }
            || container.Risk.CapAdd.Count > 0 || container.Risk.Loosened().Count > 0)
        {
            return false;
        }

        // A tmpfs lives in memory only; every other kind can reach the host.
        var writable = container.Mounts.Where(m => m.Kind != MountKind.Tmpfs && !m.ReadOnly).ToList();
        return container.Mounts.Any(m => m is { Kind: MountKind.Bind, ReadOnly: true } && DaemonSockets.Contains(NormalizePath(m.Source)))
            && writable.Count <= 1
            && writable.All(m => NormalizePath(m.Destination) == StateFolder && !ReachesSocket(m));
    }

    internal const string RiggingAgentId = "rigging-agent";

    private const string StateFolder = "/state";

    // A mount that can reach the socket, counted as widely as the agent's check: a source or destination that ends in
    // docker.sock or docker_engine (wherever it lives), or a host folder above one of the usual socket paths.
    private static bool ReachesSocket(MountInfo mount) =>
        IsSocketPath(NormalizePath(mount.Source))
        || IsSocketPath(NormalizePath(mount.Destination))
        || (NormalizePath(mount.Source) is { } source
            && DaemonSockets.Any(s => source == "/" || s.StartsWith(source + "/", StringComparison.Ordinal)));

    private static bool IsSocketPath(string? path) =>
        path is not null
        && (path.EndsWith("docker.sock", StringComparison.OrdinalIgnoreCase)
            || path.EndsWith("docker_engine", StringComparison.OrdinalIgnoreCase));

    // Lexical, like the agent's: repeated separators collapse, "." goes, ".." removes the part before it.
    private static string? NormalizePath(string? path)
    {
        if (path is null || !path.StartsWith('/'))
        {
            return path;
        }

        var parts = new List<string>();
        foreach (var part in path.Split('/', StringSplitOptions.RemoveEmptyEntries))
        {
            if (part == "..")
            {
                if (parts.Count > 0)
                {
                    parts.RemoveAt(parts.Count - 1);
                }
            }
            else if (part != ".")
            {
                parts.Add(part);
            }
        }

        return "/" + string.Join('/', parts);
    }
}
