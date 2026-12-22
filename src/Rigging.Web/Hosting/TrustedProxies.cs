using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

namespace Rigging.Web.Hosting;

/// <summary>
/// <c>X-Forwarded-For</c> and <c>X-Forwarded-Proto</c> are honoured only from the proxies in <c>Rigging:TrustedProxies</c>
/// (addresses or CIDR ranges, separated by spaces or commas). By default none are trusted, not even loopback. This is
/// the one place that reads the setting; call <see cref="UseTrustedProxies"/> once, early in the pipeline.
/// </summary>
internal static partial class TrustedProxies
{
    public const string Setting = "Rigging:TrustedProxies";

    private const string AppliedKey = "Rigging.TrustedProxiesApplied";

    /// <summary>Adds the middleware once (later calls do nothing), before anything that uses the client address.</summary>
    public static WebApplication UseTrustedProxies(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (!((IApplicationBuilder)app).Properties.TryAdd(AppliedKey, true))
        {
            return app;
        }

        // The middleware trusts every sender when it has no known proxies, so with none it isn't added at all.
        if (Entries(app.Configuration).Length > 0)
        {
            var options = new ForwardedHeadersOptions();
            Configure(options, app.Configuration);
            app.UseForwardedHeaders(options);
        }
        else if (app.Configuration[PublicUrl.Setting]?.Trim().StartsWith("https:", StringComparison.OrdinalIgnoreCase) == true)
        {
            LogNoTrustedProxies(app.Logger);
        }

        return app;
    }

    /// <summary>The entries, from one string (spaces, commas or semicolons) or an array (Rigging__TrustedProxies__0, ...).</summary>
    public static string[] Entries(IConfiguration config)
    {
        var section = config.GetSection(Setting);
        return [.. section.GetChildren().Select(c => c.Value).Append(section.Value)
            .SelectMany(v => (v ?? string.Empty).Split([' ', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))];
    }

    public static void Configure(ForwardedHeadersOptions options, IConfiguration config)
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        options.ForwardLimit = null;
        options.KnownIPNetworks.Clear();
        options.KnownProxies.Clear();
        foreach (var entry in Entries(config))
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
    }

    [LoggerMessage(Level = LogLevel.Warning, Message =
        "Rigging:PublicUrl is https but Rigging:TrustedProxies is empty. If a proxy in front of Rigging ends TLS, requests look like plain HTTP: the session cookie isn't a Secure __Host- cookie and addresses are the proxy's. Set Rigging:TrustedProxies to the proxy's address or range.")]
    private static partial void LogNoTrustedProxies(ILogger logger);
}
