using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.EnvironmentVariables;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.Configuration.CommandLine;

namespace Rigging.Web.Components.Parts;

/// <summary>One of Rigging's own settings as it's in effect. None of these hold secrets.</summary>
public sealed record EffectiveSetting(string Name, string Variable, string Value, string Source, string What);

/// <summary>What Rigging's settings are right now and where each came from, for the System page.</summary>
public static class EffectiveSettings
{
    private static readonly (string Key, string Name, string Default, string What)[] Known =
    [
        ("Rigging:PublicUrl", "Public address", "not set", "The address people and agents use. Pairing commands and sign-in callbacks come from it. One saved on Settings > Address and framing replaces it."),
        ("Rigging:TrustedProxies", "Trusted proxies", "none", "Reverse proxies whose forwarded client address is believed. Settings > Address and framing adds to these."),
        ("Rigging:FrameAncestors", "May be framed by", "nobody", "Sites that may show Rigging inside them, such as your HomePort. Settings > Address and framing adds to these."),
        ("Rigging:SignIn:LocalNetworks", "Local admin allowed from", "private networks only", "Where the break-glass account works."),
        ("Rigging:SignIn:ClientAddressFrom", "Client address from", "connection, or proxy when proxies are set", "How Rigging learns who's calling."),
        ("Rigging:SignIn:OutageGraceMinutes", "Sign-in outage grace (minutes)", "60", "Extra time an external admin keeps when the provider is down."),
        ("Rigging:DataPath", "Data folder", "/data in the image", "The database, encryption keys and the agent channel key."),
        ("Rigging:Agents:InventoryInterval", "Container refresh", "every minute", "How often each agent is asked what's running."),
        ("Rigging:Agents:CallTimeout", "Agent call timeout", "30 seconds", "How long to wait for an agent."),
        ("Rigging:Agents:PublicUrl", "Address for agents", "the public address", "Used in the pairing command when agents reach Rigging differently."),
        ("Rigging:Agents:AgentImage", "Agent image", "joshlove007/rigging-agent", "The image in the pairing command."),
        ("ASPNETCORE_HTTP_PORTS", "Listens on port", "8080 in the image", "The port inside the container."),
    ];

    public static IReadOnlyList<EffectiveSetting> Read(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return [.. Known.Select(k =>
        {
            var section = configuration.GetSection(k.Key);
            // The list settings (proxies, local networks) take both forms and add them up, so both are shown.
            var values = section.GetChildren().Select(c => c.Value).Append(section.Value).Where(v => !string.IsNullOrWhiteSpace(v)).ToList();
            var value = string.Join(", ", values);
            return new EffectiveSetting(k.Name, k.Key.Replace(":", "__", StringComparison.Ordinal),
                values.Count == 0 ? k.Default : value,
                values.Count == 0 ? "Default" : SourceOf(configuration, k.Key), k.What);
        })];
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
                    EnvironmentVariablesConfigurationProvider => "Environment (compose file)",
                    CommandLineConfigurationProvider => "Command line",
                    JsonConfigurationProvider json => json.Source.Path ?? "Settings file",
                    ChainedConfigurationProvider => "Environment (compose file)",
                    _ => "Configuration",
                };
            }
        }

        return "Configuration";
    }
}
