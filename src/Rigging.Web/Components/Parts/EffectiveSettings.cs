using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.EnvironmentVariables;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.Configuration.CommandLine;

namespace Rigging.Web.Components.Parts;

/// <summary>One of Rigging's own settings as it's in effect. None of these hold secrets.</summary>
public sealed record EffectiveSetting(string Name, string Variable, string Value, string Source, string What)
{
    /// <summary>The page that changes it, when there is one.</summary>
    public (string Href, string Name)? Page { get; init; }
}

/// <summary>A value saved in Rigging that's in effect instead of, or on top of, the server's.</summary>
public sealed record SavedSetting(string Value, string Source = "Saved in Rigging");

/// <summary>What Rigging's settings are right now and where each came from, for the System page.</summary>
public static class EffectiveSettings
{
    private static readonly (string Key, string Name, string Default, string What)[] Known =
    [
        ("Rigging:PublicUrl", "Public address", "not set", "The address people and agents use. Pairing commands and sign-in callbacks come from it."),
        ("Rigging:TrustedProxies", "Trusted proxies", "none", "Reverse proxies whose forwarded client address is believed."),
        ("Rigging:FrameAncestors", "May be framed by", "nobody", "Sites that may show Rigging inside them, such as your HomePort."),
        ("Rigging:SignIn:LocalNetworks", "Local admin allowed from", "private networks only", "Where the local account works."),
        ("Rigging:SignIn:ClientAddressFrom", "Client address from", "connection, or proxy when proxies are set", "How Rigging learns who's calling."),
        ("Rigging:SignIn:OutageGraceMinutes", "Sign-in outage grace (minutes)", "60", "Extra time an external admin keeps when the provider is down."),
        ("Rigging:DataPath", "Data folder", "/data in the image", "The database, encryption keys and the agent channel key."),
        ("Rigging:Agents:InventoryInterval", "Container refresh", "every minute", "How often each agent is asked what's running."),
        ("Rigging:Agents:CallTimeout", "Agent call timeout", "30 seconds", "How long to wait for an agent."),
        ("Rigging:Agents:ReconnectingFor", "Offline after", "1 hour", "How long a host that isn't connected shows as reconnecting."),
        ("Rigging:Agents:PublicUrl", "Address for agents", "the public address", "Used in the pairing command when agents reach Rigging differently."),
        ("Rigging:Agents:AgentImage", "Agent image", "joshlove007/rigging-agent", "The image in the pairing command."),
    ];

    private static readonly (string Href, string Name) AddressPage = ("/settings/address", "Address and framing");
    private static readonly (string Href, string Name) HostsPage = ("/hosts", "Hosts");

    private static readonly Dictionary<string, (string Href, string Name)> Pages = new(StringComparer.Ordinal)
    {
        ["Rigging:PublicUrl"] = AddressPage,
        ["Rigging:TrustedProxies"] = AddressPage,
        ["Rigging:FrameAncestors"] = AddressPage,
        ["Rigging:Agents:PublicUrl"] = AddressPage,
        ["Rigging:Agents:InventoryInterval"] = HostsPage,
        ["Rigging:Agents:CallTimeout"] = HostsPage,
        ["Rigging:Agents:ReconnectingFor"] = HostsPage,
    };

    /// <param name="configuration">Where each setting comes from.</param>
    /// <param name="addresses">The addresses the server is really listening on, when it can say.</param>
    /// <param name="saved">What Rigging's own pages saved, by setting key.</param>
    public static IReadOnlyList<EffectiveSetting> Read(
        IConfiguration configuration, IEnumerable<string>? addresses = null, IReadOnlyDictionary<string, SavedSetting>? saved = null)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return [.. Known.Select(k =>
        {
            var section = configuration.GetSection(k.Key);
            // The list settings (proxies, local networks) take both forms and add them up, so both are shown.
            var values = section.GetChildren().Select(c => c.Value).Append(section.Value).Where(v => !string.IsNullOrWhiteSpace(v)).ToList();
            var value = string.Join(", ", values);
            var here = saved?.GetValueOrDefault(k.Key);
            return new EffectiveSetting(k.Name, k.Key.Replace(":", "__", StringComparison.Ordinal),
                here?.Value ?? (values.Count == 0 ? k.Default : value),
                here?.Source ?? (values.Count == 0 ? "Default" : SourceOf(configuration, k.Key)), k.What)
            {
                Page = Pages.TryGetValue(k.Key, out var page) ? page : null,
            };
        }), Listening(configuration, addresses)];
    }

    // ASPNETCORE_URLS (or --urls) replaces ASPNETCORE_HTTP_PORTS, so the one in use is named; the value is what the
    // server actually bound.
    private static EffectiveSetting Listening(IConfiguration configuration, IEnumerable<string>? addresses)
    {
        string[] keys = ["urls", "ASPNETCORE_URLS", "ASPNETCORE_HTTP_PORTS"];
        var key = keys.FirstOrDefault(k => !string.IsNullOrWhiteSpace(configuration[k]));
        var bound = string.Join(", ", addresses ?? []);
        return new EffectiveSetting("Listens on", key is null or "ASPNETCORE_HTTP_PORTS" ? "ASPNETCORE_HTTP_PORTS" : "ASPNETCORE_URLS",
            bound.Length > 0 ? bound : key is null ? "port 8080 in the image" : configuration[key]!,
            key is null ? "Default" : SourceOf(configuration, key), "Where the server accepts connections, inside the container.");
    }

    // The last provider that has the key wins, as in the configuration itself.
    private static string SourceOf(IConfiguration configuration, string key)
    {
        if (configuration is not IConfigurationRoot root)
        {
            return "Configuration";
        }

        foreach (var provider in root.Providers.Reverse())
        {
            if (provider.TryGet(key, out _) || provider.GetChildKeys([], key).Any())
            {
                return provider switch
                {
                    EnvironmentVariablesConfigurationProvider => "Environment variable",
                    CommandLineConfigurationProvider => "Command line",
                    JsonConfigurationProvider json => json.Source.Path ?? "Settings file",
                    ChainedConfigurationProvider => "Environment variable",
                    _ => "Configuration",
                };
            }
        }

        return "Configuration";
    }
}
