using System.Text.RegularExpressions;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

public enum ChipTone { Neutral, Good, Warning, Bad }

/// <summary>A status as the Apps page shows it: a short label, a tone for its colour, and the honest sentence behind it.</summary>
public sealed record StatusChip(string Label, ChipTone Tone, string Explanation);

/// <summary>How the Apps page shows each §6.2 column, which rows count as problems, and the filter.</summary>
public static partial class StatusChips
{
    public const string IconBaseUrl = "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/";

    public static StatusChip Address(AddressStatus address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return address.State switch
        {
            AddressState.Known => new StatusChip(string.Join(", ", address.Hosts), ChipTone.Good, address.Text),
            AddressState.None => new StatusChip("none", ChipTone.Neutral, address.Text),
            _ => new StatusChip("unknown", ChipTone.Neutral, address.Text),
        };
    }

    public static IReadOnlyList<StatusChip> Dns(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Dns.Count == 0
            ? [new StatusChip("n/a", ChipTone.Neutral, "No known address to resolve")]
            : [.. app.Dns.Select(d => d.State switch
            {
                DnsState.Resolves => new StatusChip("resolves", ChipTone.Good, d.Text),
                DnsState.WrongIp => new StatusChip("wrong IP", ChipTone.Warning, d.Text),
                DnsState.DoesNotResolve => new StatusChip("doesn't resolve", ChipTone.Bad, d.Text),
                _ => new StatusChip("not checked", ChipTone.Neutral, d.Text),
            })];
    }

    public static IReadOnlyList<StatusChip> Certificates(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Certificates.Count == 0
            ? [new StatusChip("n/a", ChipTone.Neutral, "No known address to check a certificate for")]
            : [.. app.Certificates.Select(c => c.State switch
            {
                CertificateState.Valid => new StatusChip(Days(c.DaysLeft), ChipTone.Good, Issued(c)),
                CertificateState.Expiring => new StatusChip(Days(c.DaysLeft), ChipTone.Warning, Issued(c)),
                CertificateState.Invalid => new StatusChip("invalid", ChipTone.Bad, c.Text),
                CertificateState.NameMismatch => new StatusChip("wrong name", ChipTone.Bad, c.Text),
                CertificateState.Unreachable => new StatusChip("unreachable", ChipTone.Bad, c.Text),
                _ => new StatusChip("not checked", ChipTone.Neutral, c.Text),
            })];
    }

    public static StatusChip Route(RouteStatus route)
    {
        ArgumentNullException.ThrowIfNull(route);
        return route.State switch
        {
            // Routed means at least one route is served; another that's enabled but not served is still a problem.
            RouteState.Routed when route.Routes.Any(r => r is { Enabled: true, Served: false }) =>
                new StatusChip("partly served", ChipTone.Warning, route.Text),
            RouteState.Routed => new StatusChip(
                route.Routes.Count == 1 ? route.Routes[0].Summary ?? route.Routes[0].Mode ?? "routed" : $"{route.Routes.Count} routes",
                ChipTone.Good, route.Text),
            RouteState.Maintenance => new StatusChip("maintenance", ChipTone.Warning, route.Text),
            RouteState.NotServed => new StatusChip("not served", ChipTone.Warning, route.Text),
            RouteState.Disabled => new StatusChip("turned off", ChipTone.Warning, route.Text),
            RouteState.None => new StatusChip("no route", ChipTone.Neutral, route.Text),
            _ => new StatusChip("unknown", ChipTone.Neutral, route.Text),
        };
    }

    /// <summary>
    /// Who manages the app's routes, as a short line under the Route chip ("managed in HomePort"), or null when
    /// HomePort doesn't say. Routes with different owners read "managed by several".
    /// </summary>
    public static string? RouteOwner(RouteStatus route)
    {
        ArgumentNullException.ThrowIfNull(route);
        return OwnerLine(route.Routes.Select(r => r.Owner));
    }

    public static StatusChip Tab(TabStatus tab)
    {
        ArgumentNullException.ThrowIfNull(tab);
        return tab.State switch
        {
            TabState.Found => new StatusChip(
                string.Join(", ", tab.Tabs.Where(t => t.Enabled).Select(t => t.Name)), ChipTone.Good, $"HomePort tab: {tab.Text}"),
            TabState.Disabled => new StatusChip("turned off", ChipTone.Warning,
                $"HomePort's tab for this app is turned off, so nobody sees it: {tab.Text}"),
            TabState.None => new StatusChip("no tab", ChipTone.Neutral, "HomePort has no tab for this app's address or gate route"),
            _ => new StatusChip("unknown", ChipTone.Neutral, tab.Text),
        };
    }

    /// <summary>
    /// A short line under the Tab chip, in fixed words: who manages the app's tabs, whether one is docked, and, for a
    /// single tab, who sees it ("managed by Rigging, seen by Admins and Co-Admins"). Null when there's nothing to add.
    /// </summary>
    public static string? TabNote(TabStatus tab)
    {
        ArgumentNullException.ThrowIfNull(tab);
        var shown = tab.Tabs.Where(t => t.Enabled).ToList() is { Count: > 0 } enabled ? enabled : [.. tab.Tabs];
        var notes = new List<string>();
        if (OwnerLine(shown.Select(t => t.Owner)) is { } owner)
        {
            notes.Add(owner);
        }

        if (shown.Any(t => t.Docked))
        {
            notes.Add("docked");
        }

        if (shown is [var single] && StatusColumns.WhoSees(single) is { } whoSees)
        {
            notes.Add(whoSees);
        }

        return notes.Count == 0 ? null : string.Join(", ", notes);
    }

    /// <summary>"managed by Rigging", "managed in HomePort", "managed by another tool" or "managed by several"; null when HomePort doesn't say.</summary>
    private static string? OwnerLine(IEnumerable<HomePortOwner> owners) =>
        owners.Where(o => o != HomePortOwner.Unknown).Distinct().ToList() switch
        {
            [] => null,
            [HomePortOwner.Rigging] => "managed by Rigging",
            [HomePortOwner.HomePort] => "managed in HomePort",
            [HomePortOwner.External] => "managed by another tool",
            _ => "managed by several",
        };

    public static StatusChip SignIn(SignInStatus signIn)
    {
        ArgumentNullException.ThrowIfNull(signIn);
        var label = signIn.Supports switch
        {
            SignInSupport.Oidc => "supports OIDC",
            SignInSupport.GateOnly => "gate only",
            SignInSupport.Own => "own sign-in",
            _ => "unknown",
        };
        var explanation = signIn.Supports switch
            {
                SignInSupport.Oidc => "Supports OIDC.",
                SignInSupport.GateOnly => "Relies on the gate for sign-in.",
                SignInSupport.Own => "Has its own sign-in.",
                _ => "The image isn't in Rigging's index, so what it supports is unknown.",
            } +
            " Rigging v0 can't see inside an app, so what's configured is unknown." +
            (signIn.Notes is { Length: > 0 } notes ? $" {notes}" : "");
        return new StatusChip(label, ChipTone.Neutral, explanation);
    }

    /// <summary>
    /// From <see cref="HealthStatus.Overall"/>, the verdict from containers and gate together. When only the gate's
    /// check fails, the label says so ("HTTP 503 at the gate", "gate can't reach it"); the sentence has the rest.
    /// </summary>
    public static StatusChip Health(HealthStatus health)
    {
        ArgumentNullException.ThrowIfNull(health);
        var gateOnly = health is { Overall: HealthVerdict.Unhealthy, Gate: GateHealth.Unhealthy }
            && health.Containers != ContainerHealth.SomeUnhealthy;
        // Likewise when it's only Rigging's own check that fails.
        var checkOnly = health is { Overall: HealthVerdict.Unhealthy, Check.Outcome: not HttpProbeOutcome.Unreachable }
            && health.Containers != ContainerHealth.SomeUnhealthy;
        var (label, tone) = health.Overall switch
        {
            HealthVerdict.Healthy => ("healthy", ChipTone.Good),
            HealthVerdict.Starting => ("starting", ChipTone.Warning),
            HealthVerdict.Unhealthy when gateOnly && health.GateStatusCode is { } code => ($"HTTP {code} at the gate", ChipTone.Bad),
            HealthVerdict.Unhealthy when gateOnly => ("gate can't reach it", ChipTone.Bad),
            HealthVerdict.Unhealthy when checkOnly && health.Check!.StatusCode is { } code => ($"HTTP {code}", ChipTone.Bad),
            HealthVerdict.Unhealthy when checkOnly => ("no answer", ChipTone.Bad),
            HealthVerdict.Unhealthy => ("unhealthy", ChipTone.Bad),
            HealthVerdict.NotRunning => ("not running", ChipTone.Bad),
            HealthVerdict.PartlyRunning => ("partly running", ChipTone.Bad),
            HealthVerdict.Unknown when health.Containers == ContainerHealth.Unknown => ("unknown", ChipTone.Neutral),
            HealthVerdict.Unknown => ("not checked yet", ChipTone.Neutral),
            _ => ("no check", ChipTone.Neutral),
        };
        return new StatusChip(label, tone, health.Text);
    }

    public static StatusChip Backups(BackupStatus backups)
    {
        ArgumentNullException.ThrowIfNull(backups);
        var (label, tone) = backups.State switch
        {
            _ when backups.Failed => ("last failed", ChipTone.Bad),
            BackupState.BackedUp => ("backed up", ChipTone.Good),
            BackupState.Partly => ("partly backed up", ChipTone.Warning),
            BackupState.None => ("no backup", ChipTone.Warning),
            BackupState.NothingToBackUp => ("no data", ChipTone.Neutral),
            _ => ("unknown", ChipTone.Neutral),
        };
        return new StatusChip(label, tone, backups.Text);
    }

    public static IReadOnlyList<StatusChip> Exposure(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return [.. app.Exposure.Select(w => w.Kind switch
        {
            ExposureKind.PublishedPort => new StatusChip(
                $"port {EndpointMatcher.FormatEndpoint(w.HostIp ?? "0.0.0.0", w.HostPort ?? 0)}",
                w.BypassesGate ? ChipTone.Bad : ChipTone.Warning, w.Text),
            ExposureKind.DefaultBridge => new StatusChip("default bridge", ChipTone.Warning, w.Text),
            ExposureKind.Privileged => new StatusChip("privileged", ChipTone.Bad, w.Text),
            ExposureKind.HostNetwork => new StatusChip("host network", ChipTone.Bad, w.Text),
            ExposureKind.HostPid => new StatusChip("host PID", ChipTone.Bad, w.Text),
            ExposureKind.DockerSocket => new StatusChip("Docker socket", ChipTone.Bad, w.Text),
            // Expected for Rigging's own agent set up as documented, so not a problem; the sentence still names the socket.
            ExposureKind.RiggingAgentSocket => new StatusChip("Rigging agent (reads Docker)", ChipTone.Neutral, w.Text),
            ExposureKind.Devices => new StatusChip("devices", ChipTone.Warning, w.Text),
            ExposureKind.NotInspected => new StatusChip("not inspected", ChipTone.Warning, w.Text),
            ExposureKind.PublicSubnet => new StatusChip("public subnet", ChipTone.Warning, w.Text),
            _ => new StatusChip("added capabilities", ChipTone.Warning, w.Text),
        })];
    }

    /// <summary>Something is wrong (a warning or worse), not merely unknown.</summary>
    public static bool HasProblem(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        var chips = Dns(app).Concat(Certificates(app)).Concat(Exposure(app)).Append(Route(app.Route)).Append(Tab(app.Tab));
        // Down on purpose, or quieted, isn't a problem.
        return (app.StoppedOnPurpose || app.Quiet ? chips : chips.Append(Health(app.Health)))
            .Any(c => c.Tone is ChipTone.Warning or ChipTone.Bad);
    }

    /// <summary>
    /// Every column with its chips, for the row's details: the table hides some columns on narrow screens, and the
    /// details are where each sentence (including why something is unknown) can be read without hovering.
    /// </summary>
    public static IReadOnlyList<(string Column, StatusChip Chip)> Columns(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return
        [
            ("Address", Address(app.Address)),
            .. Dns(app).Select(c => ("DNS", c)),
            .. Certificates(app).Select(c => ("Certificate", c)),
            ("Route and gate", Route(app.Route)),
            ("Tab", Tab(app.Tab)),
            ("Sign-in", SignIn(app.SignIn)),
            ("Health", Health(app.Health)),
            ("Backups", Backups(app.Backups)),
        ];
    }

    /// <summary>Rows whose app name (or recognised name) contains the text, and optionally only those with problems.</summary>
    public static IEnumerable<AppRow> Filter(IEnumerable<AppRow> rows, string? text, bool problemsOnly)
    {
        ArgumentNullException.ThrowIfNull(rows);
        var query = text?.Trim() ?? "";
        return rows.Where(r =>
            (query.Length == 0
                || r.Status.Name.Contains(query, StringComparison.OrdinalIgnoreCase)
                || r.Status.Recognized.Any(k => k.Name.Contains(query, StringComparison.OrdinalIgnoreCase)))
            && (!problemsOnly || HasProblem(r.Status)));
    }

    /// <summary>
    /// The dashboard-icons URL for a recognised app: <c>svg/name.svg</c>, or <c>png/name.png</c> when the index says
    /// <c>name.png</c> (some icons only exist as PNG). Null without an icon; the page shows a letter instead.
    /// </summary>
    public static Uri? IconUrl(AppStatus app)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (app.Known?.Icon is not { } icon || IconSlug().Match(icon) is not { Success: true } match)
        {
            return null;
        }

        var slug = match.Groups["slug"].Value;
        return match.Groups["png"].Success ? new Uri($"{IconBaseUrl}png/{slug}.png") : new Uri($"{IconBaseUrl}svg/{slug}.svg");
    }

    /// <summary>
    /// A container's state for the row's details: "running, healthy", "exited", or "finished" for a one-shot step the
    /// app's <paramref name="health"/> counts as done (<see cref="HealthStatus.Finished"/>). Docker keeps a stopped
    /// container's last health status, which is stale, so health is only added while it runs.
    /// </summary>
    public static string ContainerState(ContainerInfo container, HealthStatus? health = null)
    {
        ArgumentNullException.ThrowIfNull(container);
        if (health?.Finished?.Contains(AppGrouping.ContainerName(container)) == true)
        {
            return "finished";
        }

        var state = container.State.ToString().ToLowerInvariant();
        if (container.State != Rigging.Contracts.ContainerState.Running)
        {
            return state;
        }

        return container.Health switch
        {
            HealthState.Healthy => $"{state}, healthy",
            HealthState.Unhealthy => $"{state}, unhealthy",
            HealthState.Starting => $"{state}, starting",
            HealthState.Unknown => $"{state}, health unknown",
            _ => state,
        };
    }

    /// <summary>
    /// What the details say instead of a port list: "none published", or "unknown (not inspected)" when the container
    /// couldn't be inspected, so its empty list means nothing. Null when there are ports to list.
    /// </summary>
    public static string? NoPortsText(ContainerInfo container)
    {
        ArgumentNullException.ThrowIfNull(container);
        return !container.Inspected ? "unknown (not inspected)" : container.Ports.Count == 0 ? "none published" : null;
    }

    /// <summary>The first letter or digit of the name, upper case, for apps without an icon.</summary>
    public static string Initial(string name) =>
        name?.FirstOrDefault(char.IsLetterOrDigit) is { } c and not '\0' ? char.ToUpperInvariant(c).ToString() : "?";

    private static string Days(int? days) => days == 1 ? "1 day" : $"{days} days";

    private static string Issued(CertificateCheck check) =>
        check.Issuer is { Length: > 0 } issuer ? $"{check.Text}; issued by {issuer}" : check.Text;

    [GeneratedRegex(@"^(?<slug>[a-z0-9][a-z0-9-]{0,63})(?<png>\.png)?$")]
    private static partial Regex IconSlug();
}
