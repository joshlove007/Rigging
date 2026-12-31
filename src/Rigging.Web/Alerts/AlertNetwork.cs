using System.Net;
using System.Net.Sockets;
using Rigging.Web.Auth.Profiles;

namespace Rigging.Web.Alerts;

/// <summary>
/// How alerts reach webhooks and ntfy servers (HomePort's <c>SecurityAlertNetwork</c>): no loopback, link-local,
/// multicast or cloud metadata addresses, checked on the address actually dialled so DNS can't sneak past, and private
/// LAN addresses only for a channel whose "allow LAN" is on. No cookies, proxy or redirects; certificates checked.
/// Tests register their own handler.
/// </summary>
internal sealed record AlertNetwork(Func<bool, HttpMessageHandler> CreateHandler)
{
    /// <summary>The named clients (<see cref="IHttpClientFactory"/>) without and with LAN addresses.</summary>
    public const string Client = "alerts";
    public const string LanClient = "alerts-lan";

    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    public static AlertNetwork Default { get; } = new(allowLan => new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.Zero,
        ConnectCallback = (context, ct) => ConnectAsync(context, allowLan, ct),
    });

    /// <summary>Whether an alert may be sent to <paramref name="address"/> (the same rules as profile pictures).</summary>
    public static bool IsAllowed(IPAddress address, bool allowLan) => AvatarHttp.IsAllowedAddress(address, allowLan);

    /// <summary>What's wrong with <paramref name="url"/> as a place to send alerts, or null: https only, no user name or password, no fragment.</summary>
    public static string? Problem(string? url, string what, bool allowLan)
    {
        if (!Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            return $"The {what} must be an https:// address.";
        }

        if (uri.UserInfo.Length > 0 || uri.Fragment.Length > 0)
        {
            return $"The {what} can't hold a user name, password or #fragment.";
        }

        if (uri.IsLoopback || uri.Host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return $"Rigging doesn't send alerts to this computer ({what}).";
        }

        if (IPAddress.TryParse(uri.Host.Trim('[', ']'), out var literal) && !IsAllowed(literal, allowLan))
        {
            return IsAllowed(literal, allowLan: true)
                ? $"The {what} is on your local network: turn on \"Allow LAN addresses\" to send alerts there."
                : $"Rigging doesn't send alerts to loopback, link-local, multicast or cloud metadata addresses ({what}).";
        }

        return null;
    }

    /// <summary>
    /// ntfy's publish address for <paramref name="server"/>: its path with one trailing slash (ntfy takes JSON posts at
    /// its root), the query left exactly as it is.
    /// </summary>
    public static Uri PublishUri(string server)
    {
        var builder = new UriBuilder(server.Trim());
        builder.Path = builder.Path.TrimEnd('/') + "/";
        return builder.Uri;
    }

    /// <summary>Only the host, for the page and the audit log: a webhook's path can carry a token.</summary>
    public static string HostOf(string? url) =>
        Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var uri) ? uri.Host : "an invalid address";

    /// <summary>The connection refused the address (see <see cref="ConnectAsync"/>).</summary>
    public static bool IsBlockedAddress(Exception exception) => exception.InnerException is BlockedAddressException
        || exception is BlockedAddressException;

    // Resolves the host and connects only to allowed addresses.
    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, bool allowLan, CancellationToken ct)
    {
        var host = context.DnsEndPoint.Host;
        var addresses = IPAddress.TryParse(host.Trim('[', ']'), out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, ct);
        var usable = addresses.Where(address => IsAllowed(address, allowLan)).ToArray();
        if (usable.Length == 0)
        {
            throw new BlockedAddressException();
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

    private sealed class BlockedAddressException : IOException
    {
        public BlockedAddressException()
            : base("Alerts aren't sent to that address.")
        {
        }
    }
}
