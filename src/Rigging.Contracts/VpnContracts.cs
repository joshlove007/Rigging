namespace Rigging.Contracts;

// VPN containers (vpn.status). Such a container holds private keys in its environment, which nothing here reads: what's
// known comes from the inventory and from gluetun's own control server.

/// <summary>What the agent read from each gluetun's control server, and this network's public address.</summary>
/// <param name="HomeAddress">
/// The public IPv4 address the agent's host goes out from, as two address services agreed on it, or null with
/// <paramref name="HomeProblem"/>. Null too when there's no VPN container to compare.
/// </param>
public sealed record VpnReport(DateTimeOffset At, string? HomeAddress, string? HomeProblem, IReadOnlyList<VpnReading> Vpns);

/// <summary>One gluetun container's control server, as far as it answered.</summary>
/// <param name="Container">The container's name.</param>
/// <param name="Problem">Why there's no reading; null when the control server answered.</param>
/// <param name="PublicIp">The address gluetun says it goes out from, measured when its tunnel last connected.</param>
/// <param name="Status">The VPN's own status (<c>running</c>, <c>stopped</c>…), when that could be read.</param>
/// <param name="Ports">The forwarded ports gluetun holds; empty when it reports none, null when that couldn't be read.</param>
public sealed record VpnReading(
    string Container, string? Problem, string? PublicIp = null, string? Country = null, string? City = null,
    string? Status = null, IReadOnlyList<int>? Ports = null);

/// <summary><c>vpn.restart</c>: a VPN container, then the apps that use its network.</summary>
/// <param name="Container">The VPN container's name. The agent checks it is a VPN and finds its apps itself.</param>
/// <param name="By">Who asked, for the agent's log; the control plane's word, so it decides nothing.</param>
public sealed record VpnRestartArgs(string Container, string? By = null);

/// <summary>Which containers are VPN clients, and which others send their traffic through them.</summary>
public static class VpnContainers
{
    /// <summary>A gluetun image, from any registry. Its control server can be asked about the tunnel.</summary>
    public static bool IsGluetun(string image)
    {
        ArgumentNullException.ThrowIfNull(image);
        var repository = image.Split('@')[0];
        var name = repository[(repository.LastIndexOf('/') + 1)..];
        var tag = name.IndexOf(':', StringComparison.Ordinal);
        return (tag < 0 ? name : name[..tag]).Equals("gluetun", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Whether a restart of its VPN restarts this app too: it runs, or Docker couldn't start it (as happens while the
    /// container whose network it uses is down). One somebody stopped stays stopped.
    /// </summary>
    public static bool RestartsWithItsVpn(ContainerInfo rider)
    {
        ArgumentNullException.ThrowIfNull(rider);
        return rider.State is ContainerState.Running or ContainerState.Restarting
            || (rider.State is ContainerState.Exited or ContainerState.Created && rider.Runtime?.StartFailed == true);
    }

    private static readonly string[] VpnWords = ["vpn", "wireguard", "nordlynx"];

    private static bool SaysVpn(string image)
    {
        var repository = image.Split('@')[0];
        return VpnWords.Any(word => repository.Contains(word, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Whether <paramref name="container"/> uses <paramref name="vpn"/>'s network (<c>network_mode: container:</c>).</summary>
    public static bool Joins(ContainerInfo container, ContainerInfo vpn)
    {
        ArgumentNullException.ThrowIfNull(container);
        ArgumentNullException.ThrowIfNull(vpn);
        return container.Id != vpn.Id && container.Risk.NetworkContainer is { Length: > 0 } joined
            && (joined == vpn.Id || joined == vpn.Name || (joined.Length >= 12 && vpn.Id.StartsWith(joined, StringComparison.Ordinal)));
    }

    /// <summary>
    /// The host's VPN containers: every gluetun, and another VPN client that others use as their network: its image says
    /// VPN or WireGuard and it may change its network (<c>NET_ADMIN</c>). The capability alone isn't enough (a DNS
    /// server has it too), and a wrong guess would report a leak that isn't one.
    /// </summary>
    public static IReadOnlyList<ContainerInfo> Find(InventorySnapshot inventory)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        return [.. inventory.Containers
            .Where(c => c.Inspected && (IsGluetun(c.Image.Reference)
                || (SaysVpn(c.Image.Reference) && c.Risk.CapAdd.Any(cap => cap is "NET_ADMIN" or "CAP_NET_ADMIN")
                    && inventory.Containers.Any(o => Joins(o, c)))))
            .OrderBy(c => c.Name, StringComparer.Ordinal)];
    }
}
