using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>A network interface, as much of it as finding the host's address needs.</summary>
internal sealed record HostInterface(string Name, bool HasGateway, IReadOnlyList<IPAddress> Addresses);

/// <summary>
/// The host's own LAN addresses, when the agent can know them. Running on the host itself, or in a container on the
/// host's network, it reads the interfaces that have a gateway. A container on a Docker network only sees that network,
/// so then it's what the pairing command read on the host (<see cref="HintVariable"/>), if anything.
/// </summary>
internal sealed class HostAddressReader(Func<string, string?> environment, Func<IReadOnlyList<HostInterface>> interfaces)
{
    /// <summary>The host's address as the pairing command found it there.</summary>
    public const string HintVariable = "RIGGING_HOST_ADDRESS";

    public static HostAddressReader Live { get; } = new(Environment.GetEnvironmentVariable, Interfaces);

    public IReadOnlyList<string> Read()
    {
        var all = interfaces();
        // Only the host's own network has Docker's bridge in it.
        var seesHost = environment("DOTNET_RUNNING_IN_CONTAINER") != "true" || all.Any(i => i.Name == "docker0");
        var found = seesHost
            ? LanAddresses.Of(all.Where(i => i.HasGateway && !IsDocker(i.Name)).SelectMany(i => i.Addresses).Select(a => a.ToString()))
            : [];
        return found.Count > 0
            ? found
            : LanAddresses.Of((environment(HintVariable) ?? "").Split([' ', ','], StringSplitOptions.RemoveEmptyEntries));
    }

    private static bool IsDocker(string name) => name.StartsWith("docker", StringComparison.Ordinal)
        || name.StartsWith("br-", StringComparison.Ordinal) || name.StartsWith("veth", StringComparison.Ordinal);

    private static IReadOnlyList<HostInterface> Interfaces()
    {
        try
        {
            return
            [
                .. NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                    .Select(n =>
                    {
                        var properties = n.GetIPProperties();
                        return new HostInterface(
                            n.Name,
                            properties.GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork && !g.Address.Equals(IPAddress.Any)),
                            [.. properties.UnicastAddresses.Select(u => u.Address)]);
                    }),
            ];
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
        {
            return [];
        }
    }
}
