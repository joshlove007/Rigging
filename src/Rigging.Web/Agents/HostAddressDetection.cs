using System.Net;
using System.Net.NetworkInformation;
using Rigging.Contracts;
using Rigging.Web.Hosting;

namespace Rigging.Web.Agents;

/// <summary>
/// Finds a host's LAN address so nobody has to type it: what its agent reports, else the address the agent connects
/// from when that can only be the host's own. What someone typed on the host's page always wins (<c>HostWirings</c>).
/// </summary>
internal static class HostAddressDetection
{
    // Docker Desktop's own network: every connection through its published ports looks like it comes from here.
    private static readonly IPNetwork DockerDesktop = IPNetwork.Parse("192.168.65.0/24");

    /// <summary>This machine's (or container's) gateways: a connection from one was rewritten on the way.</summary>
    public static IReadOnlyList<IPAddress> OwnGateways()
    {
        try
        {
            return
            [
                .. NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up)
                    .SelectMany(n => n.GetIPProperties().GatewayAddresses).Select(g => g.Address),
            ];
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
        {
            return [];
        }
    }

    /// <summary>The agent's source address, or null when it might be a proxy's or Docker's rather than the host's.</summary>
    public static string? FromConnection(HttpContext context, IReadOnlyList<IPAddress> gateways)
    {
        var address = context.Connection.RemoteIpAddress;
        if (address is { IsIPv4MappedToIPv6: true })
        {
            address = address.MapToIPv4();
        }

        if (address is null || !ClientAddress.IsVerified(context) || !LanAddresses.IsLan(address)
            || DockerDesktop.Contains(address) || gateways.Contains(address))
        {
            return null;
        }

        // An agent sends no X-Forwarded-For itself. One that doesn't name this address was added by a proxy Rigging
        // wasn't told about, and the address is that proxy's.
        var forwarded = context.Request.Headers["X-Forwarded-For"].ToString();
        return forwarded.Length == 0 || forwarded.Split(',', StringSplitOptions.TrimEntries).Contains(address.ToString())
            ? address.ToString()
            : null;
    }

    /// <summary>
    /// What to keep as a host's detected addresses. The agent's are checked again (it's another machine's word), and
    /// an address inside one of the host's own Docker networks is a container's side of it, not the host's.
    /// </summary>
    public static IReadOnlyList<string> Pick(IReadOnlyList<string>? reported, string? connection, IReadOnlyList<NetworkInfo>? networks)
    {
        var inside = (networks ?? [])
            .Where(n => n.Driver is not ("macvlan" or "ipvlan"))
            .SelectMany(n => n.Subnets)
            .Select(s => IPNetwork.TryParse(s, out var network) ? network : (IPNetwork?)null)
            .OfType<IPNetwork>().ToList();
        bool Outside(string a) => !inside.Any(n => n.Contains(IPAddress.Parse(a)));
        var own = LanAddresses.Of(reported ?? []).Where(Outside).ToList();
        return own.Count > 0 ? own : [.. LanAddresses.Of([connection]).Where(Outside)];
    }
}
