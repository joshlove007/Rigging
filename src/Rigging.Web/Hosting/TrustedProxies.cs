using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

namespace Rigging.Web.Hosting;

/// <summary>
/// <c>X-Forwarded-For</c> and <c>X-Forwarded-Proto</c> are honoured only from the proxies in <c>Rigging:TrustedProxies</c>:
/// addresses or CIDR ranges, as a comma-separated list or an array (env <c>Rigging__TrustedProxies</c> or
/// <c>Rigging__TrustedProxies__0</c>). By default none are trusted, not even loopback, and the middleware isn't added at
/// all. This is the one place that reads the setting; <see cref="UseTrustedProxies"/> may be called more than once
/// (the web UI and the agent endpoints both do) and only the first call does anything.
/// </summary>
internal static partial class TrustedProxies
{
    public const string Setting = "Rigging:TrustedProxies";
    internal const string AppliedKey = "Rigging.TrustedProxiesApplied";

    /// <summary>ASP.NET's own switch for forwarded headers (env <c>ASPNETCORE_FORWARDEDHEADERS_ENABLED</c>).</summary>
    public const string BuiltInSwitch = "FORWARDEDHEADERS_ENABLED";

    /// <summary>Adds the middleware once; call it before anything that uses the client address or scheme.</summary>
    /// <exception cref="InvalidOperationException">An entry isn't an address or CIDR range, or ASP.NET's own switch is on.</exception>
    public static WebApplication UseTrustedProxies(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        RefuseBuiltInSwitch(app.Configuration);
        if (!((IApplicationBuilder)app).Properties.TryAdd(AppliedKey, true))
        {
            return app;
        }

        if (Options(app.Configuration) is { } options)
        {
            app.UseForwardedHeaders(options);
        }
        else if (app.Configuration[PublicUrl.Setting]?.Trim().StartsWith("https:", StringComparison.OrdinalIgnoreCase) == true)
        {
            LogNoTrustedProxies(app.Logger);
        }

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

    /// <summary>The middleware options, or null when no proxy is trusted (the middleware would then trust every sender).</summary>
    /// <exception cref="InvalidOperationException">An entry isn't an address or CIDR range.</exception>
    internal static ForwardedHeadersOptions? Options(IConfiguration config)
    {
        var entries = Entries(config);
        if (entries.Length == 0)
        {
            return null;
        }

        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            ForwardLimit = null,
        };
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
        foreach (var entry in entries)
        {
            if (entry.Contains('/', StringComparison.Ordinal) && System.Net.IPNetwork.TryParse(entry, out var network))
            {
                options.KnownIPNetworks.Add(network);
            }
            else if (IPAddress.TryParse(entry, out var address))
            {
                options.KnownProxies.Add(address);
            }
            else
            {
                throw new InvalidOperationException($"'{entry}' in {Setting} isn't an IP address or CIDR range like 172.16.0.0/12.");
            }
        }

        return options;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message =
        "Rigging:PublicUrl is https but Rigging:TrustedProxies is empty. If a proxy in front of Rigging ends TLS, requests look like plain HTTP: the session cookie isn't a Secure __Host- cookie and addresses are the proxy's. Set Rigging:TrustedProxies to the proxy's address or range.")]
    private static partial void LogNoTrustedProxies(ILogger logger);
}
