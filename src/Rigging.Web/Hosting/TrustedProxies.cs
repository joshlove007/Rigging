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

    public static WebApplication UseTrustedProxies(this WebApplication app)
    {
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

    public static string[] Entries(IConfiguration config) =>
        (config[Setting] ?? string.Empty).Split([' ', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    public static void Configure(ForwardedHeadersOptions options, IConfiguration config)
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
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
