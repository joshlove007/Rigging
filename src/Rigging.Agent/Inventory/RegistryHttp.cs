using System.Net;
using System.Net.Sockets;

namespace Rigging.Agent.Inventory;

/// <summary>
/// The connections <see cref="RegistryChecker"/> makes (address checks adapted from Rigging's <c>AvatarHttp</c>). A
/// registry is the user's own choice in an image name, so it may be on the LAN or this host. Anything else the registry
/// points at, such as a token realm on another host, is refused when the address actually dialled is local or private,
/// so a registry can't send the agent into the LAN (DNS rebinding included: the check is at connect time).
/// </summary>
internal static class RegistryHttp
{
    private static readonly HttpRequestOptionsKey<bool> AllowLocalKey = new("Rigging.Registry.AllowLocal");

    private static readonly IPNetwork[] Local =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("224.0.0.0/3"),
        IPNetwork.Parse("::/127"),
        IPNetwork.Parse("fc00::/7"),
        IPNetwork.Parse("fe80::/10"),
        IPNetwork.Parse("fec0::/10"),
        IPNetwork.Parse("ff00::/8"),
    ];

    /// <summary>No proxy (it would hide the address dialled), no cookies, no redirects.</summary>
    public static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        ConnectCallback = ConnectAsync,
        UseCookies = false,
        UseProxy = false,
    };

    /// <summary>Marks <paramref name="request"/> as one to the registry itself, which may be local.</summary>
    public static HttpRequestMessage AllowLocal(this HttpRequestMessage request, bool allow)
    {
        request.Options.Set(AllowLocalKey, allow);
        return request;
    }

    public static bool AllowsLocal(HttpRequestMessage request) =>
        request.Options.TryGetValue(AllowLocalKey, out var allow) && allow;

    /// <summary>Whether <paramref name="address"/> is loopback, private, link-local, ULA, CGNAT, multicast or similar.</summary>
    public static bool IsLocal(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return IPAddress.IsLoopback(address) || Local.Any(network => network.Contains(address));
    }

    /// <summary>Resolves the host and connects only to an allowed address.</summary>
    internal static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var host = context.DnsEndPoint.Host;
        var addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await System.Net.Dns.GetHostAddressesAsync(host, ct);
        var usable = AllowsLocal(context.InitialRequestMessage) ? addresses : addresses.Where(a => !IsLocal(a)).ToArray();
        if (usable.Length == 0)
        {
            throw new LocalAddressException(host);
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(usable, context.DnsEndPoint.Port, ct);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Whether <paramref name="exception"/> (as the handler wraps it) is a refused local address.</summary>
    public static bool IsRefused(Exception exception) =>
        exception is LocalAddressException || exception.InnerException is LocalAddressException;

    internal sealed class LocalAddressException(string host)
        : HttpRequestException($"{host} resolves to a local or private address, which only the registry itself may use.");
}
