using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace Rigging.Web.Auth.Profiles;

/// <summary>
/// Downloads profile pictures: the signed-in Entra user's photo from Microsoft Graph, or the image another identity
/// provider names in its <c>picture</c> claim. Only HTTPS, at most <see cref="AvatarFiles.MaxBytes"/>, a short timeout,
/// and only JPEG, PNG, GIF or WebP. A claim URL is someone else's input, so the connection itself refuses loopback,
/// link-local and other special addresses, and private ones unless the picture is on the identity provider's own host
/// (<see cref="ConnectAsync"/> checks the address actually dialled, so DNS can't be used to sneak past it). Because that
/// check happens only when a connection opens, no connection is ever reused (<see cref="CreateHandler"/>): one opened for a
/// provider's private host must not serve another provider's request. Redirects are only followed on the same host.
/// </summary>
internal sealed partial class AvatarHttp(HttpClient http, ILogger<AvatarHttp> logger)
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public const string GraphPhotoUrl = "https://graph.microsoft.com/v1.0/me/photos/240x240/$value";

    private const int MaxRedirects = 3;

    private static readonly HttpRequestOptionsKey<bool> AllowPrivateKey = new("Rigging.Avatars.AllowPrivate");

    private static readonly IPNetwork[] AlwaysBlocked =
    [
        IPNetwork.Parse("0.0.0.0/8"),
        IPNetwork.Parse("127.0.0.0/8"),
        IPNetwork.Parse("169.254.0.0/16"),
        IPNetwork.Parse("192.0.0.0/24"),
        IPNetwork.Parse("224.0.0.0/3"),
        IPNetwork.Parse("::/127"),
        IPNetwork.Parse("fe80::/10"),
        IPNetwork.Parse("ff00::/8"),
    ];

    private static readonly IPNetwork[] Private =
    [
        IPNetwork.Parse("10.0.0.0/8"),
        IPNetwork.Parse("100.64.0.0/10"),
        IPNetwork.Parse("172.16.0.0/12"),
        IPNetwork.Parse("192.168.0.0/16"),
        IPNetwork.Parse("198.18.0.0/15"),
        IPNetwork.Parse("fc00::/7"),
        IPNetwork.Parse("fec0::/10"),
    ];

    /// <summary>The signed-in user's Graph photo (needs <c>User.Read</c>), or null when they have none or Graph can't be read.</summary>
    public async Task<byte[]?> GetGraphPhotoAsync(string accessToken, CancellationToken cancellationToken)
    {
        using var request = NewRequest(new Uri(GraphPhotoUrl), allowPrivate: false);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        try
        {
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            return await ReadImageAsync(response, "Microsoft Graph", cancellationToken);
        }
        // IOException (HttpIOException included): the connection broke while the picture was being read.
        catch (Exception exception) when (exception is HttpRequestException or IOException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
        {
            LogUnreachable(logger, "Microsoft Graph", exception.GetType().Name);
            return null;
        }
    }

    /// <summary>
    /// The image at a <c>picture</c> claim URL, or null when it isn't an https URL, can't be read, is too big or isn't an
    /// image. Private addresses are allowed only when the URL's host is <paramref name="providerHost"/>.
    /// </summary>
    public async Task<byte[]?> DownloadPictureAsync(string url, string? providerHost, CancellationToken cancellationToken)
    {
        if (!IsAcceptableUrl(url, out var uri))
        {
            return null;
        }

        var host = uri.IdnHost;
        var allowPrivate = !string.IsNullOrEmpty(providerHost) && string.Equals(host, providerHost, StringComparison.OrdinalIgnoreCase);
        try
        {
            for (var hop = 0; hop <= MaxRedirects; hop++)
            {
                using var request = NewRequest(uri, allowPrivate);
                using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
                {
                    var next = location.IsAbsoluteUri ? location : new Uri(uri, location);
                    if (!IsAcceptableUrl(next.AbsoluteUri, out uri) || !string.Equals(uri.IdnHost, host, StringComparison.OrdinalIgnoreCase))
                    {
                        LogRefused(logger, host, "a redirect to another host");
                        return null;
                    }

                    continue;
                }

                return await ReadImageAsync(response, host, cancellationToken);
            }
        }
        // IOException (HttpIOException included): the connection broke while the picture was being read.
        catch (Exception exception) when (exception is HttpRequestException or IOException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
        {
            // The URL itself may carry a signature or token, so only its host is logged.
            LogUnreachable(logger, host, exception.GetType().Name);
            return null;
        }

        LogRefused(logger, host, "too many redirects");
        return null;
    }

    /// <summary>
    /// The handler behind this client: connections go through <see cref="ConnectAsync"/> and are never pooled, so every
    /// request opens (and checks) its own under its own address policy. No proxy (it would hide the real address), no
    /// cookies, no automatic redirects.
    /// </summary>
    public static SocketsHttpHandler CreateHandler() => new()
    {
        AllowAutoRedirect = false,
        ConnectCallback = ConnectAsync,
        PooledConnectionLifetime = TimeSpan.Zero,
        UseCookies = false,
        UseProxy = false,
    };

    internal static HttpRequestMessage NewRequest(Uri uri, bool allowPrivate)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, uri);
        request.Options.Set(AllowPrivateKey, allowPrivate);
        return request;
    }

    /// <summary>An absolute https URL without user name or password.</summary>
    internal static bool IsAcceptableUrl(string? url, out Uri uri)
    {
        if (Uri.TryCreate(url?.Trim(), UriKind.Absolute, out var parsed) && parsed.Scheme == Uri.UriSchemeHttps && string.IsNullOrEmpty(parsed.UserInfo))
        {
            uri = parsed;
            return true;
        }

        uri = null!;
        return false;
    }

    /// <summary>Whether HomePort may connect to <paramref name="address"/> for a picture.</summary>
    internal static bool IsAllowedAddress(IPAddress address, bool allowPrivate)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (IPAddress.IsLoopback(address) || AlwaysBlocked.Any(network => network.Contains(address)))
        {
            return false;
        }

        return allowPrivate || !Private.Any(network => network.Contains(address));
    }

    /// <summary>
    /// The <see cref="SocketsHttpHandler.ConnectCallback"/>: resolves the host and connects only to allowed addresses.
    /// </summary>
    internal static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var allowPrivate = context.InitialRequestMessage.Options.TryGetValue(AllowPrivateKey, out var allowed) && allowed;
        var host = context.DnsEndPoint.Host;
        var addresses = IPAddress.TryParse(host, out var literal) ? [literal] : await Dns.GetHostAddressesAsync(host, cancellationToken);
        var usable = addresses.Where(address => IsAllowedAddress(address, allowPrivate)).ToArray();
        if (usable.Length == 0)
        {
            throw new HttpRequestException($"Pictures aren't downloaded from {host}: it resolves to a local or private address.");
        }

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(usable, context.DnsEndPoint.Port, cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private async Task<byte[]?> ReadImageAsync(HttpResponseMessage response, string source, CancellationToken cancellationToken)
    {
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return null;
        }

        if (!response.IsSuccessStatusCode)
        {
            LogRefused(logger, source, $"status {(int)response.StatusCode}");
            return null;
        }

        if (response.Content.Headers.ContentLength > AvatarFiles.MaxBytes)
        {
            LogRefused(logger, source, "a picture over 5 MiB");
            return null;
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + read > AvatarFiles.MaxBytes)
            {
                LogRefused(logger, source, "a picture over 5 MiB");
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        var bytes = buffer.ToArray();
        if (AvatarFiles.Sniff(bytes) is null)
        {
            LogRefused(logger, source, "something that isn't a complete JPEG, PNG, GIF or WebP image");
            return null;
        }

        return bytes;
    }

    [LoggerMessage(EventId = 700, Level = LogLevel.Warning, Message = "Profile picture from {Source} couldn't be read ({Error})")]
    private static partial void LogUnreachable(ILogger logger, string source, string error);

    [LoggerMessage(EventId = 701, Level = LogLevel.Warning, Message = "Profile picture from {Source} not used: {Reason}")]
    private static partial void LogRefused(ILogger logger, string source, string reason);
}
