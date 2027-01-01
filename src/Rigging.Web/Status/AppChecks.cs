using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>
/// Rigging's own HTTP check of one app (contract C25): the published port and path the agent asked, and what came of it.
/// </summary>
public sealed record AppCheck(int Port, string Path, HttpProbeOutcome Outcome, int? StatusCode = null, int? Milliseconds = null);

/// <summary>What a rig saved that the check uses.</summary>
internal sealed record RiggedApp(string? HealthPath, string? Upstream = null);

/// <summary>One app the agent on <see cref="HostId"/> is to check.</summary>
internal sealed record AppCheckTarget(string HostId, string AppId, HttpProbeTarget Target);

/// <summary>
/// Which apps Rigging checks itself, and on which port (contract C25, docs/contract-health.md). HomePort's health is
/// used for every app it lists, so Rigging only checks when HomePort isn't connected, or is and no route of its points
/// at the app (nor may: a route by a name Rigging can't place, on the app's port, counts). When HomePort is connected and its routes can't be read, nothing is checked: two systems never answer for
/// the same app.
/// </summary>
internal static class AppChecks
{
    // The container ports apps usually serve a web page on, in the order they're tried. A database or another service
    // that doesn't speak HTTP is never asked just because it publishes a port.
    private static readonly int[] WebPorts = [80, 443, 8080, 8443, 8000, 3000];

    /// <param name="apps">The statuses worked out from the inventories, before any check.</param>
    /// <param name="rigged">Each app Rigging rigged.</param>
    public static IReadOnlyList<AppCheckTarget> Targets(
        IReadOnlyList<HostInventory> hosts, IReadOnlyList<AppStatus> apps, HomePortSnapshot? homePort,
        IReadOnlyDictionary<(string HostId, string AppId), RiggedApp> rigged, KnownAppIndex index)
    {
        if (homePort is { GateApps: null })
        {
            return [];
        }

        var statuses = apps.DistinctBy(a => (a.HostId, a.AppId)).ToDictionary(a => (a.HostId, a.AppId));
        var unplaced = UnplacedPorts(hosts, homePort?.GateApps ?? [], index);
        var targets = new List<AppCheckTarget>();
        foreach (var host in hosts)
        {
            // Without the host's address no route by address can be matched, so "HomePort doesn't list it" can't be said.
            if (homePort is { GateApps.Count: > 0 } && host.Addresses.Count == 0)
            {
                continue;
            }

            var found = 0;
            foreach (var app in AppGrouping.Group(host.Snapshot))
            {
                if (found == ProbeHttpArgs.MaxTargets
                    || !statuses.TryGetValue((host.HostId, app.Id), out var status)
                    || status.Health.Containers == ContainerHealth.NotRunning
                    || (homePort is not null && status.Address.State != AddressState.None))
                {
                    continue;
                }

                // Any of its ports: HomePort may reach it by another one than would be asked.
                if (app.Containers.SelectMany(c => c.Ports).Any(p => unplaced.Contains(p.HostPort)
                        && string.Equals(p.Protocol, "tcp", StringComparison.OrdinalIgnoreCase))
                    || Port(app, rigged.GetValueOrDefault((host.HostId, app.Id)), index) is not var (container, port, path))
                {
                    continue;
                }

                targets.Add(new AppCheckTarget(host.HostId, app.Id, new HttpProbeTarget(container.Id, port, path)));
                found++;
            }
        }

        return targets;
    }

    // The ports of the routes by a name that no app was matched to: one of them on an app's port may be that app, listed by
    // a name Rigging can't place. Route by route, since one public name can have several, by path.
    private static HashSet<int> UnplacedPorts(IReadOnlyList<HostInventory> hosts, IReadOnlyList<GateApp> routes, KnownAppIndex index)
    {
        var apps = hosts.SelectMany(h => AppGrouping.Group(h.Snapshot).Select(a => new HostedApp(h, a))).ToList();
        var placed = new HashSet<GateApp>(
            EndpointMatcher.Match(apps, routes, index).Values.SelectMany(m => m).Select(m => m.Gate), ReferenceEqualityComparer.Instance);
        return [.. routes.Where(r => !placed.Contains(r))
            .Select(r => EndpointMatcher.ParseUpstream(r.Upstream))
            .OfType<EndpointMatcher.Endpoint>()
            .Where(e => !IPAddress.TryParse(e.Host, out _))
            .Select(e => e.Port)];
    }

    // The port the app was rigged to, with the rigged health path. Else the known app's own web port, else a usual web
    // port, else, for a rigged app, its only published port. The rigged path belongs to the rigged port, so another port is
    // asked for "/"; a rig that saved no port leaves the path on whichever is picked.
    private static (ContainerInfo Container, int Port, string Path)? Port(DiscoveredApp app, RiggedApp? rigged, KnownAppIndex index)
    {
        var published = (
            from container in app.Containers
            where container is { State: ContainerState.Running, Inspected: true }
            from binding in container.Ports
            where string.Equals(binding.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) && binding.HostPort > 0 && OnTheLan(binding.HostIp)
            orderby binding.ContainerPort, binding.HostPort
            select (Container: container, Binding: binding)).ToList();
        var path = HealthPaths.IsValid(rigged?.HealthPath) ? rigged!.HealthPath! : "/";

        // An upstream naming one of its containers (by name or address inside Docker) means that container's own port, and
        // any other means the host's.
        if (rigged?.Upstream is { } upstream && EndpointMatcher.ParseUpstream(upstream) is { } to)
        {
            var named = app.Containers.Where(c => Names(c, to.Host)).ToList();
            var own = published.FirstOrDefault(p => named.Count > 0
                ? named.Contains(p.Container) && p.Binding.ContainerPort == to.Port
                : p.Binding.HostPort == to.Port);
            if (own.Container is not null)
            {
                return (own.Container, own.Binding.HostPort, path);
            }

            path = "/";
        }

        var chosen = published.Where(p => index.Match(p.Container.Image.Reference)?.HttpPort == p.Binding.ContainerPort)
            .Concat(WebPorts.SelectMany(port => published.Where(p => p.Binding.ContainerPort == port)))
            .Concat(rigged is not null && published.Select(p => p.Binding.HostPort).Distinct().Count() == 1 ? published : [])
            .FirstOrDefault();
        return chosen.Container is null ? null : (chosen.Container, chosen.Binding.HostPort, path);
    }

    private static bool Names(ContainerInfo container, string host) =>
        new[] { AppGrouping.ContainerName(container), container.Compose?.Service }
            .Concat(container.Networks.SelectMany(n => n.Aliases.Append(n.IpAddress ?? "")))
            .Any(name => string.Equals(name, host, StringComparison.OrdinalIgnoreCase));

    private static bool OnTheLan(string hostIp) =>
        hostIp is "" or "0.0.0.0" || (IPAddress.TryParse(hostIp, out var ip) && LanAddresses.IsLan(ip));
}
