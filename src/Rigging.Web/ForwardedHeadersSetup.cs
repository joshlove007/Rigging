using System.Net;
using Microsoft.AspNetCore.HttpOverrides;

namespace Rigging.Web;

/// <summary>
/// Reads the client address from <c>X-Forwarded-For</c> (and the scheme from <c>X-Forwarded-Proto</c>) only when the
/// request comes from a proxy listed in <c>Rigging:TrustedProxies</c>: addresses or CIDR ranges, comma-separated or as
/// an array (env <c>Rigging__TrustedProxies</c>). The default trusts no one, so the headers are ignored.
/// </summary>
public static class ForwardedHeadersSetup
{
    public const string ConfigKey = "Rigging:TrustedProxies";
    private const string AppliedKey = "Rigging.TrustedProxiesApplied";

    /// <summary>Adds the middleware once (later calls do nothing). Call it before anything that uses the client address.</summary>
    /// <exception cref="InvalidOperationException">An entry isn't an address or CIDR range.</exception>
    public static void UseTrustedProxies(this WebApplication app)
    {
        ArgumentNullException.ThrowIfNull(app);
        if (!((IApplicationBuilder)app).Properties.TryAdd(AppliedKey, true))
        {
            return;
        }

        var options = Options(app.Configuration);
        if (options is not null)
        {
            app.UseForwardedHeaders(options);
        }
    }

    /// <summary>The middleware options, or null when no proxy is trusted.</summary>
    internal static ForwardedHeadersOptions? Options(IConfiguration config)
    {
        var section = config.GetSection(ConfigKey);
        var entries = section.GetChildren().Select(c => c.Value).Append(section.Value)
            .SelectMany(v => (v ?? "").Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .ToList();
        if (entries.Count == 0)
        {
            // The middleware trusts every sender when it has no known proxies, so with none it isn't added at all.
            return null;
        }

        var options = new ForwardedHeadersOptions
        {
            ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto,
            ForwardLimit = null,
        };
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();
        for (var i = 0; i < entries.Count; i++)
        {
            if (entries[i].Contains('/', StringComparison.Ordinal) && System.Net.IPNetwork.TryParse(entries[i], out var network))
            {
                options.KnownIPNetworks.Add(network);
            }
            else if (IPAddress.TryParse(entries[i], out var address))
            {
                options.KnownProxies.Add(address);
            }
            else
            {
                throw new InvalidOperationException(
                    $"Entry {i + 1} of {ConfigKey} isn't an IP address or CIDR range (like 172.18.0.0/16).");
            }
        }

        return options;
    }
}
