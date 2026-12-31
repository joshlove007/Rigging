using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Primitives;

namespace Rigging.Web.Hosting;

/// <summary>
/// The client address and scheme, found once per request (docs/design-signin.md §7). <c>X-Forwarded-For</c> and
/// <c>X-Forwarded-Proto</c> count only from the proxies in <c>Rigging:TrustedProxies</c>: addresses or CIDR ranges, as a
/// comma-separated list or an array (env <c>Rigging__TrustedProxies</c> or <c>Rigging__TrustedProxies__0</c>). By default
/// none are trusted, not even loopback, and the headers are ignored. This replaces ASP.NET's forwarded-headers middleware
/// (it isn't layered on it): one pass over the original headers sets <c>Connection.RemoteIpAddress</c> and the scheme,
/// so the sign-in, sessions, API tokens, the audit and the agent endpoints all see the same client, and records whether
/// that address was verified (<see cref="ClientAddress.IsVerified"/>). <see cref="UseTrustedProxies"/> may be called
/// more than once (the web UI and the agent endpoints both do); only the first call does anything.
/// </summary>
internal static partial class TrustedProxies
{
    public const string Setting = "Rigging:TrustedProxies";
    internal const string AppliedKey = "Rigging.TrustedProxiesApplied";

    /// <summary>More trusted proxies than this in one chain is never believed.</summary>
    public const int MaxHops = 10;

    /// <summary>ASP.NET's own switch for forwarded headers (env <c>ASPNETCORE_FORWARDEDHEADERS_ENABLED</c>).</summary>
    public const string BuiltInSwitch = "FORWARDEDHEADERS_ENABLED";

    /// <summary>Adds the resolver once; call it before anything that uses the client address or scheme.</summary>
    /// <exception cref="InvalidOperationException">An entry isn't an address or CIDR range, or ASP.NET's own switch is on.</exception>
    public static WebApplication UseTrustedProxies(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        RefuseBuiltInSwitch(app.Configuration);
        if (!((IApplicationBuilder)app).Properties.TryAdd(AppliedKey, true))
        {
            return app;
        }

        // Networks checks the server's own entries, so a mistake there still stops the start.
        _ = Networks(app.Configuration);
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        if (hosting.Proxies.Count == 0 && app.Configuration[PublicUrl.Setting]?.Trim().StartsWith("https:", StringComparison.OrdinalIgnoreCase) == true)
        {
            LogNoTrustedProxies(app.Logger);
        }

        // Read per request: the list also takes the proxies saved on Settings › Address and framing, and a change there
        // applies to the next request.
        app.Use((context, next) =>
        {
            Resolve(context, hosting.Proxies);
            return next(context);
        });
        return app;
    }

    /// <summary>
    /// ASP.NET's switch adds its own forwarded-headers middleware ahead of Rigging's, and that one believes the headers
    /// from any sender. Rigging won't start with it on.
    /// </summary>
    /// <exception cref="InvalidOperationException">The switch is on.</exception>
    internal static void RefuseBuiltInSwitch(IConfiguration config)
    {
        if (string.Equals(config[BuiltInSwitch], "true", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "ASPNETCORE_FORWARDEDHEADERS_ENABLED is true, which makes ASP.NET believe X-Forwarded-* headers from anyone. " +
                $"Remove it and use {Setting} instead, with your proxy's address or range.");
        }
    }

    /// <summary>The configured entries, from a comma-separated value or an array.</summary>
    public static string[] Entries(IConfiguration config)
    {
        var section = config.GetSection(Setting);
        return
        [
            .. section.GetChildren().Select(child => child.Value).Append(section.Value)
                .SelectMany(value => (value ?? string.Empty).Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)),
        ];
    }

    /// <summary>
    /// One entry, an address (a /32 or /128) or a CIDR range, as a network. Returns what's wrong (to follow the entry),
    /// or null with <paramref name="network"/> set.
    /// </summary>
    internal static string? TryParseEntry(string entry, out IPNetwork network)
    {
        network = default;
        if (entry.Contains('/', StringComparison.Ordinal) && IPNetwork.TryParse(entry, out var range))
        {
            // Peers are compared as plain IPv4, so an IPv4-mapped range must be written as IPv4 too.
            if (range.BaseAddress.IsIPv4MappedToIPv6)
            {
                return "is an IPv4-mapped IPv6 range. Write it as IPv4, like 192.168.1.10/32.";
            }

            network = range;
            return null;
        }

        if (IPAddress.TryParse(entry, out var address))
        {
            address = Plain(address);
            network = new IPNetwork(address, address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128);
            return null;
        }

        return "isn't an IP address or CIDR range like 172.16.0.0/12.";
    }

    /// <summary>The trusted proxies as networks (a bare address is a /32 or /128); empty when none is trusted.</summary>
    /// <exception cref="InvalidOperationException">An entry isn't an address or CIDR range.</exception>
    internal static IReadOnlyList<IPNetwork> Networks(IConfiguration config)
    {
        var networks = new List<IPNetwork>();
        foreach (var entry in Entries(config))
        {
            networks.Add(TryParseEntry(entry, out var network) is { } problem
                ? throw new InvalidOperationException($"'{entry}' in {Setting} {problem}")
                : network);
        }

        return networks;
    }

    /// <summary>
    /// The single pass. The TCP peer is the client unless it's a trusted proxy; then <c>X-Forwarded-For</c> is read right
    /// to left, each entry believable only while the hop to its right is a trusted proxy, and the first entry that isn't
    /// one is the client (verified). Entries further left are never read. The scheme comes from the
    /// <c>X-Forwarded-Proto</c> entry of that same hop. A missing header, an unparsable entry on the walk, more than
    /// <see cref="MaxHops"/> proxies, or a chain naming only proxies leaves the peer's address in place, unverified. Only
    /// the entries walked count: a client padding the header on the left can't make its own request unverified.
    /// </summary>
    internal static void Resolve(HttpContext context, IReadOnlyList<IPNetwork> proxies)
    {
        var peer = context.Connection.RemoteIpAddress is { } remote ? Plain(remote) : null;
        if (peer is null || proxies.Count == 0 || !IsProxy(peer, proxies))
        {
            ClientAddress.Set(context, peer, verified: peer is not null);
            return;
        }

        var forwardedFor = Split(context.Request.Headers["X-Forwarded-For"]);
        // The peer is one trusted proxy; at most MaxHops - 1 more are walked before the client.
        for (var i = forwardedFor.Count - 1; i >= 0 && forwardedFor.Count - 1 - i < MaxHops; i--)
        {
            if (Parse(forwardedFor[i]) is not { } entry)
            {
                break;
            }

            if (IsProxy(entry, proxies))
            {
                continue;
            }

            context.Connection.RemoteIpAddress = entry;
            var proto = Split(context.Request.Headers["X-Forwarded-Proto"]);
            var hop = forwardedFor.Count - 1 - i;
            if (proto.Count > hop && proto[proto.Count - 1 - hop] is var scheme &&
                (string.Equals(scheme, "https", StringComparison.OrdinalIgnoreCase) || string.Equals(scheme, "http", StringComparison.OrdinalIgnoreCase)))
            {
                context.Request.Scheme = scheme.ToLowerInvariant();
            }

            ClientAddress.Set(context, entry, verified: true);
            return;
        }

        ClientAddress.Set(context, peer, verified: false);
    }

    private static bool IsProxy(IPAddress address, IReadOnlyList<IPNetwork> proxies) => proxies.Any(p => p.Contains(address));

    private static List<string> Split(StringValues values) =>
    [
        .. values.SelectMany(value => (value ?? string.Empty).Split(',', StringSplitOptions.TrimEntries)),
    ];

    // The whole entry must be one of: a dotted-quad IPv4 address, optionally with :port; a bare IPv6 address; or a
    // bracketed IPv6 address, optionally with :port. Anything else (trailing junk, a bad port, a zone id, IPv4 shorthand
    // such as "10") is unparsable, which leaves the request unverified.
    private static IPAddress? Parse(string entry)
    {
        if (entry.Length is 0 or > 64 || entry.Contains('%', StringComparison.Ordinal))
        {
            return null;
        }

        string host;
        if (entry.StartsWith('['))
        {
            var close = entry.IndexOf(']', StringComparison.Ordinal);
            if (close < 0 || !IsPortSuffix(entry.AsSpan(close + 1)))
            {
                return null;
            }

            host = entry[1..close];
            return IPAddress.TryParse(host, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6 ? Plain(v6) : null;
        }

        var colons = entry.Count(c => c == ':');
        if (colons > 1)
        {
            return IPAddress.TryParse(entry, out var bare) && bare.AddressFamily == AddressFamily.InterNetworkV6 ? Plain(bare) : null;
        }

        var colon = entry.IndexOf(':', StringComparison.Ordinal);
        host = colon < 0 ? entry : entry[..colon];
        if (colon >= 0 && !IsPortSuffix(entry.AsSpan(colon)))
        {
            return null;
        }

        return IPAddress.TryParse(host, out var v4) && v4.AddressFamily == AddressFamily.InterNetwork &&
               string.Equals(v4.ToString(), host, StringComparison.Ordinal)
            ? v4
            : null;
    }

    // Nothing, or ':' and a port from 1 to 65535 in plain digits.
    private static bool IsPortSuffix(ReadOnlySpan<char> rest) =>
        rest.IsEmpty ||
        (rest.Length is >= 2 and <= 6 && rest[0] == ':' && rest[1..].IndexOfAnyExceptInRange('0', '9') < 0 &&
         int.Parse(rest[1..], System.Globalization.CultureInfo.InvariantCulture) is >= 1 and <= 65535);

    private static IPAddress Plain(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    [LoggerMessage(Level = LogLevel.Warning, Message =
        "Rigging:PublicUrl is https but Rigging:TrustedProxies is empty. If a proxy in front of Rigging ends TLS, requests look like plain HTTP: the session cookie isn't a Secure __Host- cookie and addresses are the proxy's. Set Rigging:TrustedProxies to the proxy's address or range.")]
    private static partial void LogNoTrustedProxies(ILogger logger);
}
