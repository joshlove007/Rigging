using Rigging.Contracts;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>
/// Whether an app behind HomePort's gate can also be reached around it, and what closing that "side door" would change
/// (docs/design-isolation.md stage 1). Read from the inventory alone: it changes nothing, and it never says "isolated",
/// because that takes Rigging's own record of having done it and a check of the host's firewall.
/// </summary>
public static class SideDoor
{
    /// <summary>
    /// What Rigging and HomePort need to keep working. Isolating one of these could cut off the way to undo it. A socket
    /// proxy counts only when it's Rigging's own: plenty of dashboards bring one.
    /// </summary>
    private static readonly string[] Needed = ["rigging", "rigging-agent", "homeport", "arcane", "arcane-headless"];

    /// <param name="app">The app.</param>
    /// <param name="hostApps">Every app on the same host, to name who shares a network with this one.</param>
    /// <param name="networks">The host's Docker networks, or null when they aren't known.</param>
    /// <param name="edgeContainer">HomePort's container on this host, by name or id, when an admin named it.</param>
    /// <param name="needed">The addresses Rigging is set to use; whatever serves one of them is never closed.</param>
    public static SideDoorPreview Preview(
        AppRow app, IReadOnlyList<AppRow> hostApps, IReadOnlyList<NetworkInfo>? networks, string? edgeContainer = null,
        SideDoorNeeded? needed = null)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(hostApps);

        var ports = app.Containers
            .SelectMany(c => c.Ports.Select(p => new SideDoorPort(Name(c), p.HostPort, p.ContainerPort, p.Protocol, p.IsLoopback)))
            // The same port on 0.0.0.0 and :: is one line.
            .Distinct()
            .OrderBy(p => p.HostPort).ThenBy(p => p.Container, StringComparer.Ordinal)
            .ToList();

        var mine = app.Containers.Select(c => c.Id).ToHashSet(StringComparer.Ordinal);
        var others = hostApps.Where(a => a.Status.AppId != app.Status.AppId).ToList();
        var attached = app.Containers
            .SelectMany(c => c.Networks)
            .Select(n => n.Name)
            .Where(n => n is not ("host" or "none"))
            .Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal)
            .ToList();
        var used = attached
            .Select(network => new SideDoorNetwork(network,
                [.. others
                    // The gate gets a network of its own; anything else in its project loses this one like the rest.
                    .Where(a => a.Containers.Any(c =>
                        !mine.Contains(c.Id) && !IsGate(c, edgeContainer) && c.Networks.Any(n => n.Name == network)))
                    .Select(a => a.Status.Name)
                    .Order(StringComparer.OrdinalIgnoreCase)]))
            .Where(n => n.Apps.Count > 0)
            .ToList();

        // Closing keeps the app's own Compose networks (design 2.1), so whoever joined one of those stays.
        var project = Project(app);
        var projects = hostApps.Select(Project).Append(project).OfType<string>().ToList();
        bool Own(SideDoorNetwork network) => project is not null && project == projects
            .Where(p => network.Name.StartsWith(p + "_", StringComparison.Ordinal))
            .MaxBy(p => p.Length);
        var shared = used.Where(n => !Own(n)).ToList();
        var joined = used.Where(Own).ToList();

        // A network Rigging can't name the kind of may be the LAN itself (macvlan), so nothing is promised about it.
        var unclear = attached.FirstOrDefault(name =>
            networks?.FirstOrDefault(n => n.Name == name)?.Driver is not ("bridge" or "overlay" or "macvlan" or "ipvlan"));

        // A stopped container's ports are the ones it's set to publish, not ones that are open now.
        var open = Published(app.Containers.Where(IsUp));
        var later = Published(app.Containers.Where(c => !IsUp(c)));
        var blocker = Blocker(app, hostApps, networks, edgeContainer, needed);
        var state = blocker is not null ? SideDoorState.CantClose
            : app.Containers.Any(c => !c.Inspected) ? SideDoorState.Unknown
            : open.Count > 0 ? SideDoorState.Open
            : unclear is not null ? SideDoorState.Unknown
            : SideDoorState.NoOpenPorts;

        var text = state switch
        {
            SideDoorState.CantClose => blocker!,
            SideDoorState.Unknown when app.Containers.Any(c => !c.Inspected) =>
                "Docker couldn't inspect a container, so its ports and networks aren't known.",
            SideDoorState.Unknown =>
                $"Rigging doesn't know what kind of network {unclear} is, so it can't tell whether the app sits on your network directly.",
            SideDoorState.Open => $"Anyone on your network can open {Ports(open)} directly, without HomePort's sign-in.",
            _ when later.Count > 0 =>
                $"Nothing is published while it's stopped. Once it starts, anyone on your network can open {Ports(later)} directly, without HomePort's sign-in.",
            _ => "No port is published to your network."
                + (used.Count > 0 ? " Other apps that share a network with it can still reach it." : "")
                + " On a Docker older than version 28, devices on your network may still reach it directly.",
        };

        return new SideDoorPreview(
            state, text, ports, shared, joined, app.Containers.All(c => c.Compose is not null),
            state == SideDoorState.Open ? unclear : null);
    }

    private static bool IsUp(ContainerInfo container) =>
        container.State is ContainerState.Running or ContainerState.Paused or ContainerState.Restarting;

    private static List<int> Published(IEnumerable<ContainerInfo> containers) =>
        [.. containers.SelectMany(c => c.Ports).Where(p => !p.IsLoopback).Select(p => p.HostPort).Distinct().Order()];

    // Docker picks the port of a stopped container that names none, which is reported as 0.
    private static string Ports(List<int> open)
    {
        var named = open.Where(p => p > 0).ToList();
        var fixedPorts = named.Count == 0 ? null : $"{(named.Count == 1 ? "port" : "ports")} {string.Join(", ", named)}";
        return named.Count == open.Count ? fixedPorts!
            : fixedPorts is null ? "a port that Docker picks when it starts"
            : $"{fixedPorts} and a port that Docker picks when it starts";
    }

    private static string? Project(AppRow app) => app.Containers.Select(c => c.Compose?.Project).FirstOrDefault(p => p is not null);

    // Why it can't be closed at all, in words, or null (design 2.3).
    private static string? Blocker(
        AppRow app, IReadOnlyList<AppRow> hostApps, IReadOnlyList<NetworkInfo>? networks, string? edgeContainer,
        SideDoorNeeded? needed)
    {
        if (app.Containers.Any(c => IsGate(c, edgeContainer) || IsNeeded(c)))
        {
            return "Rigging or HomePort need this one to be reachable, so Rigging won't close it.";
        }

        if (needed is not null && needed.Addresses.Any(address => Serves(app, address, needed.HostAddresses)))
        {
            return "An address Rigging is set to use (its own, HomePort's or Arcane's) leads here, so Rigging won't close it.";
        }

        if (app.Containers.Any(c => c.Risk.HostNetwork))
        {
            return "It uses the host's network, so it sits on your network directly and can't be closed off.";
        }

        var lan = (networks ?? []).Where(n => n.Driver is "macvlan" or "ipvlan").Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        if (app.Containers.SelectMany(c => c.Networks).FirstOrDefault(n => lan.Contains(n.Name)) is { } direct)
        {
            return $"It has its own address on your network (network {direct.Name}), so it can't be closed off.";
        }

        if (app.Containers.Any(c => c.Risk.NetworkContainer is not null))
        {
            return "It uses another container's network, so its ports belong to that container.";
        }

        var rider = hostApps
            .Where(a => a.Status.AppId != app.Status.AppId)
            .FirstOrDefault(a => a.Containers.Any(c => app.Containers.Any(mine => VpnContainers.Joins(c, mine))));
        return rider is null ? null
            : $"{rider.Status.Name} uses one of its containers' network, and recreating it would cut {rider.Status.Name} off.";
    }

    private static string Name(ContainerInfo container) => AppGrouping.ContainerName(container);

    // By a route for its name, by a container's name on a network, or by a port published on this host's address.
    private static bool Serves(AppRow app, Uri address, IReadOnlyList<string> hostAddresses)
    {
        var host = EndpointMatcher.NormalizeAddress(address.IdnHost);
        bool Same(string? name) => string.Equals(name, host, StringComparison.OrdinalIgnoreCase);
        var here = address.IsLoopback || Same("host.docker.internal")
            || hostAddresses.Any(a => Same(EndpointMatcher.NormalizeAddress(a)));

        return app.Status.Route.Routes.Any(r => Same(r.Host))
            || app.Containers.Any(c => Same(Name(c)) || Same(c.Compose?.Service)
                || c.Networks.Any(n => n.Aliases.Any(Same))
                || (here && c.Ports.Any(p => p.HostPort == address.Port)));
    }

    // The named container is matched as the route matching does (EndpointMatcher): an id only by 12 characters or more.
    private static bool IsGate(ContainerInfo container, string? edgeContainer) =>
        (edgeContainer is { Length: > 0 } edge && (container.Id == edge || Name(container) == edge.TrimStart('/')
            || (edge.Length >= 12 && container.Id.StartsWith(edge, StringComparison.Ordinal))))
        || LastPart(container) == "homeport";

    private static bool IsNeeded(ContainerInfo container) =>
        Needed.Contains(LastPart(container))
        // The proxy the Add host command makes, by its name and label.
        || Name(container) == SocketProxyRules.Name || container.LabelKeys.Contains(SocketProxyRules.Label);

    private static string? LastPart(ContainerInfo container) =>
        ImageName.TryParse(container.Image.Reference)?.Path.Split('/')[^1];
}

/// <summary>
/// <see cref="NoOpenPorts"/> isn't "isolated": other containers, and on some hosts devices that route to a container's
/// address, may still reach the app.
/// </summary>
public enum SideDoorState { Open, NoOpenPorts, CantClose, Unknown }

/// <summary>What has to stay reachable on this host (design 2.3).</summary>
/// <param name="Addresses">Rigging's own addresses, HomePort's, and the one this host's agent reaches Arcane at.</param>
/// <param name="HostAddresses">The host's own addresses.</param>
public sealed record SideDoorNeeded(IReadOnlyList<Uri> Addresses, IReadOnlyList<string> HostAddresses);

/// <param name="HostPort">0 when Docker picks it at start.</param>
/// <param name="HostOnly">Published on 127.0.0.1, which closing the side door removes too.</param>
public sealed record SideDoorPort(string Container, int HostPort, int ContainerPort, string Protocol, bool HostOnly);

/// <summary>A network this app shares with other apps. The names are untrusted text.</summary>
public sealed record SideDoorNetwork(string Name, IReadOnlyList<string> Apps);

/// <param name="Shared">Networks closing would take the app off, with the apps that would lose it.</param>
/// <param name="Joined">The app's own Compose networks that other apps joined: closing keeps those.</param>
/// <param name="Compose">Every container belongs to a compose project, which closing it completely needs.</param>
/// <param name="UnclearNetwork">A network whose kind isn't known, for an app with open ports.</param>
public sealed record SideDoorPreview(
    SideDoorState State, string Text, IReadOnlyList<SideDoorPort> Ports, IReadOnlyList<SideDoorNetwork> Shared,
    IReadOnlyList<SideDoorNetwork> Joined, bool Compose, string? UnclearNetwork = null);
