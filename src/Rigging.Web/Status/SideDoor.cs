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
    /// <summary>What Rigging and HomePort need to keep working. Isolating one of these could cut off the way to undo it.</summary>
    private static readonly string[] Needed =
        ["rigging", "rigging-agent", "homeport", "arcane", "arcane-headless", "socket-proxy", "docker-socket-proxy"];

    /// <param name="app">The app.</param>
    /// <param name="hostApps">Every app on the same host, to name who shares a network with this one.</param>
    /// <param name="networks">The host's Docker networks, or null when they aren't known.</param>
    /// <param name="edgeContainer">HomePort's container on this host, by name or id, when an admin named it.</param>
    public static SideDoorPreview Preview(
        AppRow app, IReadOnlyList<AppRow> hostApps, IReadOnlyList<NetworkInfo>? networks, string? edgeContainer = null)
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
        var others = hostApps
            .Where(a => a.Status.AppId != app.Status.AppId && !a.Containers.Any(c => IsGate(c, edgeContainer)))
            .ToList();
        var shared = app.Containers
            .SelectMany(c => c.Networks)
            .Select(n => n.Name)
            .Where(n => n is not ("host" or "none"))
            .Distinct(StringComparer.Ordinal)
            .Select(network => new SideDoorNetwork(network,
                [.. others
                    .Where(a => a.Containers.Any(c => !mine.Contains(c.Id) && c.Networks.Any(n => n.Name == network)))
                    .Select(a => a.Status.Name)
                    .Order(StringComparer.OrdinalIgnoreCase)]))
            .Where(n => n.Apps.Count > 0)
            .OrderBy(n => n.Name, StringComparer.Ordinal)
            .ToList();

        var open = ports.Where(p => !p.HostOnly).Select(p => p.HostPort).Distinct().ToList();
        var blocker = Blocker(app, hostApps, networks, edgeContainer);
        var state = blocker is not null ? SideDoorState.CantClose
            : app.Containers.Any(c => !c.Inspected) ? SideDoorState.Unknown
            : open.Count > 0 ? SideDoorState.Open
            : SideDoorState.NoOpenPorts;

        var text = state switch
        {
            SideDoorState.CantClose => blocker!,
            SideDoorState.Unknown => "Docker couldn't inspect a container, so its ports and networks aren't known.",
            SideDoorState.Open =>
                $"Anyone on your network can open {(open.Count == 1 ? "port" : "ports")} {string.Join(", ", open)} directly, without HomePort's sign-in.",
            _ => "No port is published to your network."
                + (shared.Count > 0 ? " Other apps that share a network with it can still reach it." : ""),
        };

        return new SideDoorPreview(state, text, ports, shared, app.Containers.All(c => c.Compose is not null));
    }

    // Why it can't be closed at all, in words, or null (design 2.3).
    private static string? Blocker(
        AppRow app, IReadOnlyList<AppRow> hostApps, IReadOnlyList<NetworkInfo>? networks, string? edgeContainer)
    {
        if (app.Containers.Any(c => IsGate(c, edgeContainer) || IsNeeded(c)))
        {
            return "Rigging or HomePort need this one to be reachable, so Rigging won't close it.";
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

        var names = app.Containers.SelectMany(c => new[] { c.Id, Name(c) }).ToHashSet(StringComparer.Ordinal);
        var joined = hostApps
            .Where(a => a.Status.AppId != app.Status.AppId)
            .FirstOrDefault(a => a.Containers.Any(c => c.Risk.NetworkContainer is { } used && names.Contains(used)));
        return joined is null ? null
            : $"{joined.Status.Name} uses one of its containers' network, and recreating it would cut {joined.Status.Name} off.";
    }

    private static string Name(ContainerInfo container) => AppGrouping.ContainerName(container);

    private static bool IsGate(ContainerInfo container, string? edgeContainer) =>
        (edgeContainer is { Length: > 0 } edge && (Name(container) == edge || container.Id.StartsWith(edge, StringComparison.Ordinal)))
        || LastPart(container) == "homeport";

    private static bool IsNeeded(ContainerInfo container) => Needed.Contains(LastPart(container));

    private static string? LastPart(ContainerInfo container) =>
        ImageName.TryParse(container.Image.Reference)?.Path.Split('/')[^1];
}

/// <summary>
/// <see cref="NoOpenPorts"/> isn't "isolated": other containers, and on some hosts devices that route to a container's
/// address, may still reach the app.
/// </summary>
public enum SideDoorState { Open, NoOpenPorts, CantClose, Unknown }

/// <param name="HostOnly">Published on 127.0.0.1: only the host opens it, and closing the side door removes it too.</param>
public sealed record SideDoorPort(string Container, int HostPort, int ContainerPort, string Protocol, bool HostOnly);

/// <summary>A network this app shares with other apps, which would lose it. The names are untrusted text.</summary>
public sealed record SideDoorNetwork(string Name, IReadOnlyList<string> Apps);

/// <param name="Compose">Every container belongs to a compose project, which closing it completely needs.</param>
public sealed record SideDoorPreview(
    SideDoorState State, string Text, IReadOnlyList<SideDoorPort> Ports, IReadOnlyList<SideDoorNetwork> Shared, bool Compose);
