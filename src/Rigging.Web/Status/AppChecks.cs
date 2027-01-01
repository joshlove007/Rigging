using System.Net;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

/// <summary>
/// Rigging's own HTTP check of one app (contract C25): the published port and path the agent asked, and what came of it.
/// </summary>
public sealed record AppCheck(int Port, string Path, HttpProbeOutcome Outcome, int? StatusCode = null, int? Milliseconds = null);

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
    /// <param name="rigged">The health path of each app Rigging rigged (null when none was set).</param>
    public static IReadOnlyList<AppCheckTarget> Targets(
        IReadOnlyList<HostInventory> hosts, IReadOnlyList<AppStatus> apps, HomePortSnapshot? homePort,
        IReadOnlyDictionary<(string HostId, string AppId), string?> rigged, KnownAppIndex index)
    {
        if (homePort is { GateApps: null })
        {
            return [];
        }

        var statuses = apps.DistinctBy(a => (a.HostId, a.AppId)).ToDictionary(a => (a.HostId, a.AppId));
        // Routes by a name that no app was matched to: one of them on an app's port may be that app, listed by a name
        // Rigging can't place.
        var placed = apps.SelectMany(a => a.Address.Hosts).ToHashSet(StringComparer.Ordinal);
        var unplaced = (homePort?.GateApps ?? [])
            .Where(g => !placed.Contains(g.Host))
            .Select(g => EndpointMatcher.ParseUpstream(g.Upstream))
            .OfType<EndpointMatcher.Endpoint>()
            .Where(e => !IPAddress.TryParse(e.Host, out _))
            .Select(e => e.Port)
            .ToHashSet();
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

                var isRigged = rigged.TryGetValue((host.HostId, app.Id), out var path);
                if (Port(app, isRigged, index) is not var (container, port) || unplaced.Contains(port))
                {
                    continue;
                }

                targets.Add(new AppCheckTarget(host.HostId, app.Id,
                    new HttpProbeTarget(container.Id, port, HealthPaths.IsValid(path) ? path! : "/")));
                found++;
            }
        }

        return targets;
    }

    // The known app's own web port, else a usual web port, else, for a rigged app, its only published port.
    private static (ContainerInfo Container, int Port)? Port(DiscoveredApp app, bool rigged, KnownAppIndex index)
    {
        var published = (
            from container in app.Containers
            where container is { State: ContainerState.Running, Inspected: true }
            from binding in container.Ports
            where string.Equals(binding.Protocol, "tcp", StringComparison.OrdinalIgnoreCase) && binding.HostPort > 0 && OnTheLan(binding.HostIp)
            orderby binding.ContainerPort, binding.HostPort
            select (Container: container, Binding: binding)).ToList();

        var chosen = published.Where(p => index.Match(p.Container.Image.Reference)?.HttpPort == p.Binding.ContainerPort)
            .Concat(WebPorts.SelectMany(port => published.Where(p => p.Binding.ContainerPort == port)))
            .Concat(rigged && published.Select(p => p.Binding.HostPort).Distinct().Count() == 1 ? published : [])
            .FirstOrDefault();
        return chosen.Container is null ? null : (chosen.Container, chosen.Binding.HostPort);
    }

    private static bool OnTheLan(string hostIp) =>
        hostIp is "" or "0.0.0.0" || (IPAddress.TryParse(hostIp, out var ip) && LanAddresses.IsLan(ip));
}
