using System.Net;
using Rigging.Contracts;

namespace Rigging.Web.Vpn;

/// <summary>What a VPN container's tunnel is doing.</summary>
public enum TunnelState
{
    /// <summary>Its health check passes.</summary>
    Up,

    /// <summary>It runs, but has no health check to say more.</summary>
    Running,

    Starting,
    Unhealthy,

    /// <summary>Gluetun says its VPN is stopped, though the container runs.</summary>
    Off,

    /// <summary>The container isn't running.</summary>
    Stopped,
}

/// <summary>A container that uses a VPN container's network.</summary>
/// <param name="LostNetwork">It runs, but the VPN container restarted or stopped since, so it has no network.</param>
/// <param name="Restarts">A restart of the VPN restarts it too.</param>
public sealed record VpnRider(string Id, string Name, ContainerState State, bool LostNetwork, bool Restarts);

/// <summary>One VPN container and who rides it.</summary>
public sealed record VpnContainer(ContainerInfo Container, TunnelState State, IReadOnlyList<VpnRider> Riders);

/// <summary>Whether the VPN goes out from somewhere other than home.</summary>
public enum ExitCheck { NotChecked, Away, Home }

/// <param name="Why">What was compared, or why nothing could be.</param>
public sealed record ExitVerdict(ExitCheck Check, string Why);

/// <summary>Reading a host's inventory and the agent's VPN readings. Nothing here asks or changes anything.</summary>
public static class VpnRules
{
    public static IReadOnlyList<VpnContainer> Read(InventorySnapshot inventory, VpnReport? report)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        return [.. VpnContainers.Find(inventory).Select(vpn => new VpnContainer(
            vpn, State(vpn, Reading(report, vpn.Name)),
            [.. inventory.Containers.Where(c => VpnContainers.Joins(c, vpn)).OrderBy(c => c.Name, StringComparer.Ordinal)
                .Select(c => new VpnRider(c.Id, c.Name, c.State, LostNetwork(c, vpn), VpnContainers.RestartsWithItsVpn(c)))]))];
    }

    public static VpnReading? Reading(VpnReport? report, string container) =>
        report?.Vpns.FirstOrDefault(r => r.Container == container);

    private static TunnelState State(ContainerInfo vpn, VpnReading? reading) => vpn.State != ContainerState.Running ? TunnelState.Stopped
        : vpn.Health == HealthState.Unhealthy ? TunnelState.Unhealthy
        : reading?.Status == "stopped" ? TunnelState.Off
        : vpn.Health == HealthState.Starting ? TunnelState.Starting
        : vpn.Health == HealthState.Healthy ? TunnelState.Up
        : TunnelState.Running;

    // A container joins the network namespace the VPN container has when it starts. When that one restarts it gets a new
    // one, and the rider stays in the old, empty one until it restarts too.
    private static bool LostNetwork(ContainerInfo rider, ContainerInfo vpn) => rider.State == ContainerState.Running
        && (vpn.State is ContainerState.Exited or ContainerState.Dead or ContainerState.Created
            || (vpn.State == ContainerState.Running && rider.Runtime?.StartedAt is { } riding
                && vpn.Runtime?.StartedAt is { } started && started > riding));

    /// <summary>
    /// Running containers that were set to use the network of a container that isn't there any more, which happens when a
    /// VPN container is recreated. A restart can't fix those: they have to be recreated.
    /// </summary>
    public static IReadOnlyList<ContainerInfo> Orphans(InventorySnapshot inventory)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        return [.. inventory.Containers
            .Where(c => c.Risk.NetworkContainer is not null && c.State is ContainerState.Running or ContainerState.Restarting
                && !inventory.Containers.Any(o => VpnContainers.Joins(c, o)))
            .OrderBy(c => c.Name, StringComparer.Ordinal)];
    }

    /// <summary>
    /// Compares where the VPN goes out with this network's own addresses: the one the host's agent reads, and the ones
    /// the admin typed as public.
    /// </summary>
    public static ExitVerdict Exit(VpnReading? reading, VpnReport? report, IReadOnlyList<IPAddress> typed)
    {
        ArgumentNullException.ThrowIfNull(typed);
        if (reading is null)
        {
            return new(ExitCheck.NotChecked, "Rigging reads this only from gluetun's control server.");
        }

        if (reading.Problem is { } problem)
        {
            return new(ExitCheck.NotChecked, problem);
        }

        if (!IPAddress.TryParse(reading.PublicIp, out var exit))
        {
            return new(ExitCheck.NotChecked, "Gluetun doesn't know its public address yet.");
        }

        var home = new List<IPAddress>(typed);
        if (IPAddress.TryParse(report?.HomeAddress, out var read))
        {
            home.Add(read);
        }

        if (home.Contains(exit))
        {
            return new(ExitCheck.Home, $"It goes out from {exit}, which is this network's own address.");
        }

        // Only an address of the same family says anything: an IPv6 exit isn't "not home" because the IPv4 differs.
        var comparable = home.Where(a => a.AddressFamily == exit.AddressFamily).ToList();
        return comparable.Count > 0
            ? new(ExitCheck.Away, $"Not this network's address ({string.Join(", ", comparable.Distinct())}).")
            : new(ExitCheck.NotChecked, report?.HomeProblem
                ?? "There's no address of this network to compare with. Add it under Settings > Address and framing.");
    }
}
