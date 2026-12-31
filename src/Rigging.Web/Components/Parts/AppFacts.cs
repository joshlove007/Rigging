using Rigging.Contracts;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Web.Components.Parts;

/// <summary>Colour of a status, worst last.</summary>
public enum Tone { Neutral, Good, Warn, Bad }

/// <summary>Something worth a look, in plain words, with where to deal with it. Neutral ones are notes, not problems.</summary>
/// <param name="CertificateHost">For "certificate expires soon": the name, so the expiry list can stand in for it.</param>
public sealed record Issue(Tone Tone, string Title, string Detail, string? Href = null, string Action = "Open", string? CertificateHost = null)
{
    /// <summary>For an app that's down: the app, so it can be quieted from the list.</summary>
    public (string HostId, string AppId)? App { get; init; }

    /// <summary>For a container's problem over time: whose it is, so it can go into its app's item.</summary>
    public ContainerTrouble? Trouble { get; init; }
}

/// <summary>What one container of an app has been doing, as a sentence that names it.</summary>
public sealed record ContainerTrouble(string HostId, string AppId, string Sentence);

/// <summary>How an app is reached, for one line of a list: a short label and a sentence.</summary>
public sealed record Access(string Label, Tone Tone, string Detail);

/// <summary>The addresses of the admin pages, built from ids that are untrusted text.</summary>
public static class Links
{
    public static string App(string hostId, string appId, string? section = null) =>
        $"/apps/{Uri.EscapeDataString(hostId)}/{Uri.EscapeDataString(appId)}" + (section switch { null => "", "containers" or "ports" => $"?tab={section}", _ => $"#{section}" });

    public static string Publish(string hostId, string appId) =>
        $"/rig?host={Uri.EscapeDataString(hostId)}&app={Uri.EscapeDataString(appId)}";

    public static string Host(string hostId) => $"/hosts/{Uri.EscapeDataString(hostId)}";

    /// <summary>Where a host's own alerts are set, with that host already picked.</summary>
    public static string AgentAlerts(string? hostId) =>
        "/settings/alerts" + (string.IsNullOrEmpty(hostId) ? "" : $"?host={Uri.EscapeDataString(hostId)}") + "#agent-alerts";

    /// <summary>Arcane's page for a container, opened on its logs or stats; the page's address already has a query.</summary>
    public static string ArcaneTab(string containerUrl, string tab) => $"{containerUrl}&tab={tab}";
}

/// <summary>Turns an app's status into plain words. Names inside are untrusted text: show them as text only.</summary>
public static class AppFacts
{
    /// <summary>
    /// An app's run state in the suite's container words (OwnWaters docs/glossary.md, D4): Running, Stopped or
    /// Restarting, or a dash while nobody knows. <see cref="StateDetail"/> says more after the dot.
    /// </summary>
    public static (string Label, Tone Tone) State(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var (label, tone) = StateNow(app);
        return (label, tone == Tone.Bad && (app.StoppedOnPurpose || app.Quiet) ? Tone.Neutral : tone);
    }

    private static (string Label, Tone Tone) StateNow(AppStatus app) =>
        app.Health.Overall switch
        {
            HealthVerdict.NotRunning => ("Stopped", Tone.Bad),
            HealthVerdict.PartlyRunning or HealthVerdict.Unhealthy => ("Running", Tone.Bad),
            HealthVerdict.Starting => ("Running", Tone.Warn),
            HealthVerdict.Unknown when app.Health.Containers == ContainerHealth.Unknown => (Unknown, Tone.Neutral),
            _ => ("Running", Tone.Good),
        };

    // The run state alone would read "media is running" for an app that's only partly up, or unhealthy.
    private static string Trouble(HealthVerdict verdict, string state) => verdict switch
    {
        HealthVerdict.PartlyRunning => "only partly running",
        HealthVerdict.Unhealthy => "unhealthy",
        _ => state.ToLowerInvariant(),
    };

    /// <summary>What follows the run state after a dot ("Running · unhealthy"); null when the word says it all.</summary>
    public static string? StateDetail(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var detail = app.Health.Overall switch
        {
            HealthVerdict.PartlyRunning => "some stopped",
            HealthVerdict.Unhealthy => "unhealthy",
            HealthVerdict.Starting => "starting",
            HealthVerdict.Healthy => "healthy",
            _ => null,
        };
        return app.Quiet && StateNow(app).Tone == Tone.Bad ? (detail is null ? "quieted" : $"{detail}, quieted") : detail;
    }

    /// <summary>What a status shows while nobody knows it yet: a dash, never a fifth word (glossary, D4).</summary>
    public const string Unknown = "—";

    /// <summary>
    /// One container's state chip (<see cref="StatusChips.ContainerState"/>, "running, healthy", "exited", "finished")
    /// as the container words: Running, Restarting or Stopped, with the rest as the detail.
    /// </summary>
    public static (string Label, string? Detail) ContainerWords(string chip)
    {
        ArgumentNullException.ThrowIfNull(chip);
        var parts = chip.Split(", ", 2);
        return parts[0] switch
        {
            "running" => ("Running", parts.Length > 1 ? parts[1] : null),
            "restarting" => ("Restarting", null),
            "exited" => ("Stopped", null),
            var other => ("Stopped", other),
        };
    }

    /// <summary>A DNS check in the status words: OK, Problem with what's wrong, or a dash before it's checked.</summary>
    public static (Tone Tone, string Label, string? Detail) Dns(DnsState? state) => state switch
    {
        DnsState.Resolves => (Tone.Good, "OK", null),
        DnsState.WrongIp => (Tone.Bad, "Problem", "wrong address"),
        DnsState.DoesNotResolve => (Tone.Bad, "Problem", "no record"),
        _ => (Tone.Neutral, Unknown, "not checked"),
    };

    /// <summary>
    /// A certificate check in the status words. One that expires soon is amber with its own words: renewal usually
    /// fixes it by itself, so it isn't "Needs setup".
    /// </summary>
    public static (Tone Tone, string Label, string? Detail) Certificate(CertificateCheck? check) => check switch
    {
        { State: CertificateState.Valid, DaysLeft: { } days } => (Tone.Good, "OK", DaysText(days)),
        { State: CertificateState.Valid } => (Tone.Good, "OK", null),
        { State: CertificateState.Expiring, DaysLeft: { } days } => (Tone.Warn, "Expires soon", DaysText(days)),
        { State: CertificateState.Expiring } => (Tone.Warn, "Expires soon", null),
        null or { State: CertificateState.NotChecked } => (Tone.Neutral, Unknown, "not checked"),
        { State: CertificateState.NameMismatch } => (Tone.Bad, "Problem", "wrong name"),
        { State: CertificateState.Unreachable } => (Tone.Bad, "Problem", "can't be reached"),
        _ => (Tone.Bad, "Problem", "not valid"),
    };

    private static string DaysText(int days) => days == 1 ? "1 day left" : $"{days} days left";

    /// <summary>A route's address, with its path for HomePort's path-mode apps; IPv6 hosts are bracketed.</summary>
    public static string RouteUrl(string host, string? pathPrefix = null) =>
        new UriBuilder(Uri.UriSchemeHttps, host) { Port = -1, Path = $"{pathPrefix?.TrimEnd('/')}/" }.Uri.AbsoluteUri;

    /// <summary>The address as people say it: <c>home.example.com/jellyfin</c>.</summary>
    public static string RouteName(string host, string? pathPrefix = null) => $"{host}{pathPrefix?.TrimEnd('/')}";

    /// <summary>The address people open: the first gate route that's on and served.</summary>
    public static string? PublicUrl(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Route.Routes.Where(r => r is { Enabled: true, Served: true })
            .Select(r => RouteUrl(r.Host, r.PathPrefix))
            .FirstOrDefault();
    }

    /// <summary>The app's own port on its host's address, when both are known.</summary>
    public static string? LocalUrl(AppRow row, IReadOnlyList<string> hostAddresses)
    {
        ArgumentNullException.ThrowIfNull(row);
        var url = UpstreamPicker.Pick(row.Containers, row.Containers, new HostWiring(false, null, hostAddresses), [],
            row.Status.Known?.HttpPort).Upstream;
        // A container name only works inside Docker, not in a browser.
        return url is not null && Uri.TryCreate(url, UriKind.Absolute, out var uri)
            && (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 || hostAddresses.Contains(uri.Host))
                ? url
                : null;
    }

    public static IReadOnlyList<int> OpenPorts(IReadOnlyList<ContainerInfo> containers) =>
        [.. containers.SelectMany(c => c.Ports).Where(p => !p.IsLoopback).Select(p => p.HostPort).Distinct().Order()];

    /// <summary>Ports published on a loopback address only, such as <c>127.0.0.1:5432</c>: only the host itself opens them.</summary>
    public static IReadOnlyList<int> HostOnlyPorts(IReadOnlyList<ContainerInfo> containers)
    {
        ArgumentNullException.ThrowIfNull(containers);
        var open = OpenPorts(containers).ToHashSet();
        return [.. containers.SelectMany(c => c.Ports).Where(p => p.IsLoopback && !open.Contains(p.HostPort)).Select(p => p.HostPort).Distinct().Order()];
    }

    /// <summary>"Only this host can open it: port 5432 is published on 127.0.0.1." The same words as the Ports tab.</summary>
    public static string HostOnlyText(IReadOnlyList<int> ports) =>
        $"Only this host can open it: {(ports.Count == 1 ? "port" : "ports")} {List(ports)} {(ports.Count == 1 ? "is" : "are")} published on 127.0.0.1.";

    private static string List(IReadOnlyList<int> ports) => string.Join(", ", ports.Take(3)) + (ports.Count > 3 ? ", …" : "");

    public static Access Access(AppRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        var app = row.Status;
        var served = app.Route.Routes.FirstOrDefault(r => r is { Enabled: true, Served: true });
        if (served is not null)
        {
            var who = served.Summary ?? served.Mode ?? "Sign-in required";
            return served.Maintenance
                ? new Access("In maintenance", Tone.Warn, "HomePort shows its maintenance page at this address.")
                : new Access(who, Tone.Good, "Through HomePort's sign-in gate.");
        }

        if (app.Route.Routes.Count > 0)
        {
            return new Access("Address turned off", Tone.Warn, "HomePort has a gate route for it that isn't serving.");
        }

        var ports = OpenPorts(row.Containers);
        if (ports.Count > 0)
        {
            return new Access($"Port {List(ports)}", Tone.Neutral, "Reachable on your network by port, without a web address.");
        }

        if (row.Containers.Any(c => c.Risk.HostNetwork))
        {
            return new Access("Host network", Tone.Neutral, "Shares the host's network, so its ports are the host's.");
        }

        if (row.Containers.Any(c => !c.Inspected))
        {
            return new Access("Unknown", Tone.Neutral, "Docker couldn't inspect a container, so its ports aren't known.");
        }

        // Published, but on 127.0.0.1: the Ports tab calls these "This host only", so this says so too.
        return HostOnlyPorts(row.Containers) is { Count: > 0 } local
            ? new Access("This host only", Tone.Neutral, HostOnlyText(local))
            : new Access("Internal only", Tone.Neutral, "No published ports: only other containers can reach it.");
    }

    /// <summary>What's wrong with an app, worst first. Port bypasses are included; the overview groups them.</summary>
    public static IReadOnlyList<Issue> Issues(AppRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        var app = row.Status;
        var issues = new List<Issue>();
        var containers = Links.App(app.HostId, app.AppId, "containers");
        var reach = Links.App(app.HostId, app.AppId, "access");

        var (state, tone) = State(app);
        if (tone == Tone.Bad)
        {
            var broken = row.Containers
                .Where(c => c.State == ContainerState.Running ? c.Health == HealthState.Unhealthy
                    : app.Health.Finished?.Contains(c.Name.TrimStart('/')) != true)
                .Select(c => c.Name.TrimStart('/'))
                .ToList();
            var detail = broken.Count == 0 ? app.Health.Text : $"{string.Join(", ", broken)}: {app.Health.Text}";
            issues.Add(new Issue(Tone.Bad, $"{app.Name} is {Trouble(app.Health.Overall, state)}", detail, containers, "See containers")
            {
                App = (app.HostId, app.AppId),
            });
        }

        foreach (var dns in app.Dns)
        {
            if (dns.State == DnsState.DoesNotResolve)
            {
                issues.Add(new Issue(Tone.Bad, $"{dns.Host} doesn't resolve", "People can't open it until a DNS record points at you.", reach, "See DNS"));
            }
            else if (dns.State == DnsState.WrongIp)
            {
                issues.Add(new Issue(Tone.Warn, $"{dns.Host} points somewhere else", dns.Text, reach, "See DNS"));
            }
        }

        foreach (var certificate in app.Certificates)
        {
            if (certificate.State == CertificateState.Expiring)
            {
                issues.Add(new Issue(Tone.Warn, $"Certificate for {certificate.Host} expires soon", certificate.Text, reach, "See certificate",
                    CertificateHost: certificate.Host));
            }
            else if (certificate.State is CertificateState.Invalid or CertificateState.NameMismatch or CertificateState.Unreachable)
            {
                issues.Add(new Issue(Tone.Bad, $"Certificate problem at {certificate.Host}", certificate.Text, reach, "See certificate"));
            }
        }

        if (app.Backups.Failed)
        {
            issues.Add(new Issue(Tone.Warn, $"{app.Name}'s last backup failed", app.Backups.Text, Links.App(app.HostId, app.AppId), "See backups"));
        }

        var unserved = app.Route.Routes.Any(r => r is { Enabled: true, Served: false });
        if (unserved || app.Route.State is RouteState.NotServed or RouteState.Disabled or RouteState.Maintenance)
        {
            var title = app.Route.State switch
            {
                RouteState.Maintenance => $"{app.Name} is in maintenance mode",
                RouteState.Disabled => $"{app.Name}'s address is turned off",
                _ => $"{app.Name}'s address isn't being served",
            };
            issues.Add(new Issue(Tone.Warn, title, app.Route.Text, reach, "See route"));
        }

        foreach (var warning in app.Exposure)
        {
            var (title, severity) = warning.Kind switch
            {
                ExposureKind.PublishedPort when warning.BypassesGate =>
                    ($"{warning.Container} can be opened on port {warning.HostPort} without signing in", Tone.Warn),
                ExposureKind.PublishedPort => ((string?)null, Tone.Neutral),
                ExposureKind.PublicSubnet => ($"{warning.Container} uses a public address range", Tone.Warn),
                ExposureKind.NotInspected => ($"{warning.Container} couldn't be inspected", Tone.Warn),
                ExposureKind.Privileged => ($"{warning.Container} runs privileged", Tone.Neutral),
                ExposureKind.HostNetwork => ($"{warning.Container} uses the host network", Tone.Neutral),
                ExposureKind.DockerSocket => ($"{warning.Container} can control Docker", Tone.Neutral),
                ExposureKind.RiggingAgentSocket => ((string?)null, Tone.Neutral),
                ExposureKind.DefaultBridge => ($"{warning.Container} is on Docker's default network", Tone.Neutral),
                _ => ($"{warning.Container} has extra host access", Tone.Neutral),
            };
            if (title is not null)
            {
                var ports = warning.Kind is ExposureKind.PublishedPort or ExposureKind.PublicSubnet or ExposureKind.DefaultBridge;
                issues.Add(ports
                    ? new Issue(severity, title, warning.Text, Links.App(app.HostId, app.AppId, "ports"), "See ports")
                    : new Issue(severity, title, warning.Text, containers, "See containers"));
            }
        }

        return [.. issues.OrderByDescending(i => i.Tone)];
    }
}

/// <summary>What the overview lists under "Needs attention", worst first.</summary>
public static class Attention
{
    /// <summary>
    /// One item for an app that's down: what's known about its containers over time (since when, what stopped them)
    /// is added to what the item already says, not listed beside it. Problems of apps without such an item stay as they are.
    /// </summary>
    public static IReadOnlyList<Issue> Fold(IEnumerable<Issue> issues, IEnumerable<Issue> containerProblems)
    {
        var left = containerProblems.ToList();
        var folded = issues.Select(issue =>
        {
            if (issue.App is not { } app)
            {
                return issue;
            }

            var its = left.Where(p => p.Trouble is { } t && (t.HostId, t.AppId) == app).ToList();
            if (its.Count == 0)
            {
                return issue;
            }

            left.RemoveAll(its.Contains);
            var sentences = string.Join(" ", its.Select(p => p.Trouble!.Sentence));
            // The item's own words stay: they carry what HomePort's gate found and what is wrong right now.
            return issue with { Detail = $"{issue.Detail.TrimEnd('.')}. {sentences}" };
        }).ToList();
        return [.. folded, .. left];
    }

    /// <param name="offline">Paired hosts whose agent isn't connected, as (id, name).</param>
    public static IReadOnlyList<Issue> Find(StatusReport report, IReadOnlyList<(string Id, string Name)> offline)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(offline);
        var issues = new List<Issue>();
        foreach (var (id, name) in offline)
        {
            issues.Add(new Issue(Tone.Bad, $"{name} is offline",
                "Its agent isn't connected, so what's shown for it may be out of date.", Links.Host(id), "Open host"));
        }

        if (!report.HomePort.Configured)
        {
            issues.Add(new Issue(Tone.Warn, "HomePort isn't connected",
                "Rigging can't see web addresses, who gets in or tabs until it is.", "/settings/portals", "Connect"));
        }
        else if (report.HomePort.Problem is { } problem)
        {
            issues.Add(new Issue(Tone.Bad, "HomePort can't be read", problem, "/settings/portals", "Fix connection"));
        }

        var bypassed = new List<AppStatus>();
        foreach (var row in report.Apps)
        {
            foreach (var issue in AppFacts.Issues(row))
            {
                if (issue.Tone == Tone.Neutral)
                {
                    continue;
                }

                // Homelab apps nearly all publish a port; one line for all of them beats one each.
                if (issue.Title.EndsWith("without signing in", StringComparison.Ordinal))
                {
                    bypassed.Add(row.Status);
                    continue;
                }

                issues.Add(issue);
            }
        }

        var apps = bypassed.DistinctBy(a => (a.HostId, a.AppId)).ToList();
        if (apps.Count > 0)
        {
            var names = string.Join(", ", apps.Select(a => a.Name).Take(6)) + (apps.Count > 6 ? $" and {apps.Count - 6} more" : "");
            issues.Add(new Issue(Tone.Warn,
                apps.Count == 1 ? $"{apps[0].Name} can be opened by port without signing in" : $"{apps.Count} apps can be opened by port without signing in",
                $"{names}: anyone on your network can skip HomePort's gate. Binding the port to the gate's network closes it.",
                apps.Count == 1 ? Links.App(apps[0].HostId, apps[0].AppId, "access") : "/apps?show=direct",
                apps.Count == 1 ? "See access" : "List them"));
        }

        return [.. issues.OrderByDescending(i => i.Tone)];
    }
}
