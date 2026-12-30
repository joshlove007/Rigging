using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Dns;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Settings;

/// <summary>A connection's settings for using it. <see cref="Secret"/> reads a secret field, or null.</summary>
internal sealed record ConnectionValues(
    string Id, string Provider, string Name, IReadOnlyDictionary<string, string> Values, Func<string, string?> Secret)
{
    public string? Value(string key) => Values.GetValueOrDefault(key);

    public override string ToString() => $"ConnectionValues {{ {Provider} {Id} }}";
}

/// <summary>
/// The connections this agent keeps. The first Azure DNS and Arcane connections are the settings of
/// <see cref="AgentSettings"/> (with the environment as fallback); others are owner-only files in <c>settings/</c>. A
/// secret saved for a connection with an address only goes to that address.
/// </summary>
internal sealed partial class ConnectionStore(string stateDirectory, AgentSettings defaults)
{
    private const string Prefix = "conn-";

    private readonly string _folder = Path.Combine(stateDirectory, AgentSettings.Folder);
    private readonly Lock _lock = new();

    private sealed record Saved(string Provider, string Name, Dictionary<string, string> Values, string? SecretOrigin = null);

    /// <summary>Connections of a kind, the first one first.</summary>
    public IReadOnlyList<ConnectionValues> List(ConnectionKind kind) =>
        [.. Ids().Select(Get).OfType<ConnectionValues>().Where(c => ProviderCatalog.Find(c.Provider)?.Kind == kind)];

    /// <summary>A saved secret field, or null; only for the address it was saved for.</summary>
    public string? Secret(string id, string field) => Get(id)?.Secret(field);

    public ConnectionValues? Get(string id)
    {
        lock (_lock)
        {
            if (Read(id) is not { } saved)
            {
                return null;
            }

            var usable = saved.SecretOrigin is null || saved.SecretOrigin == Origin(saved.Values.GetValueOrDefault("url"));
            return new(id, saved.Provider, saved.Name, saved.Values,
                field => usable ? ReadSecret(SecretPath(id, field)) : null);
        }
    }

    /// <summary>The first DNS connections that are set up, one zone each, in order.</summary>
    public IReadOnlyList<DnsSettings> Zones()
    {
        var zones = new List<DnsSettings>();
        if (defaults.Dns().Settings is { } first)
        {
            zones.Add(first);
        }

        foreach (var c in List(ConnectionKind.Dns).Where(c => c.Provider == ProviderCatalog.AzureDns))
        {
            zones.AddRange(AzureZones(c));
        }

        return [.. zones.DistinctBy(z => z.Zone)];
    }

    /// <summary>The Arcane the host's actions use: the first that's set up.</summary>
    public ArcaneSettings Arcane()
    {
        var (first, view) = defaults.Arcane();
        if (view.Configured)
        {
            return first;
        }

        foreach (var c in List(ConnectionKind.Containers).Where(c => c.Provider == ProviderCatalog.Arcane))
        {
            var other = ArcaneFrom(c);
            if (other.Problem() is null)
            {
                return other;
            }
        }

        return first;
    }

    public static ArcaneSettings ArcaneFrom(ConnectionValues c) =>
        new(c.Value("url"), null, c.Value("environment") ?? "0", c.Secret("apiKey"));

    /// <summary>One <see cref="DnsSettings"/> per zone line; lines that aren't usable are left out.</summary>
    public static IEnumerable<DnsSettings> AzureZones(ConnectionValues c)
    {
        var secret = c.Secret("clientSecret");
        if (secret is null)
        {
            yield break;
        }

        foreach (var line in ZoneLines(c.Value("zones")))
        {
            var (settings, _) = DnsSettings.Read(name => name["RIGGING_DNS_".Length..] switch
            {
                "TENANT_ID" => c.Value("tenantId"),
                "CLIENT_ID" => c.Value("clientId"),
                "SUBSCRIPTION_ID" => line.Subscription,
                "RESOURCE_GROUP" => line.ResourceGroup,
                "ZONE" => line.Zone,
                "TTL" => c.Value("ttl"),
                _ => null,
            }, secret);
            if (settings is not null)
            {
                yield return settings;
            }
        }
    }

    public static IEnumerable<(string Subscription, string ResourceGroup, string Zone)> ZoneLines(string? zones) =>
        (zones ?? "").Split(['\n', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(l => l.Split('/'))
            .Where(p => p.Length == 3)
            .Select(p => (p[0], p[1], p[2].TrimEnd('.').ToLowerInvariant()));

    /// <summary>What the UI shows for every connection, secrets masked.</summary>
    public IReadOnlyList<AgentConnection> Views()
    {
        var views = new List<AgentConnection>();
        var dns = defaults.Dns().View;
        if (IsSet(dns.TenantId, dns.ClientId, dns.Zone, dns.ClientSecret))
        {
            var line = IsSet(dns.SubscriptionId, dns.ResourceGroup, dns.Zone)
                ? new SettingValue($"{dns.SubscriptionId.Value}/{dns.ResourceGroup.Value}/{dns.Zone.Value}", dns.Zone.Source)
                : new(null, SettingSource.Unset);
            views.Add(new(ProviderCatalog.AzureDns, ProviderCatalog.AzureDns, "Azure DNS", dns.Configured, dns.Problem,
                new Dictionary<string, SettingValue>
                {
                    ["tenantId"] = dns.TenantId,
                    ["zones"] = line,
                    ["clientId"] = dns.ClientId,
                    ["ttl"] = dns.Ttl,
                    ["clientSecret"] = dns.ClientSecret,
                    ["certificateFile"] = dns.CertificateFile,
                }));
        }

        var arcane = defaults.Arcane().View;
        if (IsSet(arcane.Url, arcane.ApiKey))
        {
            views.Add(new(ProviderCatalog.Arcane, ProviderCatalog.Arcane, "Arcane", arcane.Configured, arcane.Problem,
                new Dictionary<string, SettingValue>
                {
                    ["url"] = arcane.Url,
                    ["environment"] = arcane.Environment,
                    ["webUrl"] = arcane.WebUrl ?? new(null, SettingSource.Unset),
                    ["apiKey"] = arcane.ApiKey,
                }));
        }

        lock (_lock)
        {
            foreach (var id in Ids())
            {
                if (Read(id) is not { } saved || ProviderCatalog.Find(saved.Provider) is not { } type)
                {
                    continue;
                }

                var values = saved.Values.ToDictionary(v => v.Key, v => new SettingValue(v.Value, SettingSource.Ui));
                foreach (var field in type.Fields.Where(f => f.Secret && File.Exists(SecretPath(id, f.Key))))
                {
                    values[field.Key] = new(SettingValue.Masked, SettingSource.Ui);
                }

                var connection = Get(id)!;
                var problem = Missing(type, connection);
                views.Add(new(id, saved.Provider, saved.Name, problem is null, problem, values));
            }
        }

        return views;
    }

    /// <summary>What's missing for a connection to be usable, or null.</summary>
    public static string? Missing(ProviderType type, ConnectionValues c)
    {
        foreach (var field in type.Fields.Where(f => f.Required))
        {
            if ((field.Secret ? c.Secret(field.Key) : c.Value(field.Key)) is null)
            {
                return $"Enter the {field.Label}.";
            }
        }

        return type.Id == ProviderCatalog.AzureDns && !AzureZones(c).Any()
            ? "Check the tenant and client IDs and the DNS zones (subscription ID/resource group/zone)."
            : null;
    }

    /// <summary>
    /// The connection that saving <paramref name="values"/> and <paramref name="secrets"/> would make, for testing it.
    /// Saved secrets only go to the address they were saved for.
    /// </summary>
    public ConnectionValues Draft(string? id, string provider, string name, IReadOnlyDictionary<string, string> values,
        IReadOnlyDictionary<string, string> secrets)
    {
        var clean = Clean(provider, values);
        var saved = id is null ? null : Read(id);
        var sameAddress = saved is not null && saved.Provider == provider
            && (saved.SecretOrigin is null || saved.SecretOrigin == Origin(clean.GetValueOrDefault("url")));
        return new(id ?? "", provider, name, clean,
            field => secrets.GetValueOrDefault(field) ?? (sameAddress ? ReadSecret(SecretPath(id!, field)) : null));
    }

    /// <summary>Adds or updates a connection other than the first Azure DNS or Arcane one.</summary>
    /// <exception cref="AgentRefusal">A value isn't usable.</exception>
    public string Save(string? id, string provider, string name, IReadOnlyDictionary<string, string> values,
        IReadOnlyDictionary<string, string> secrets, IReadOnlyList<string> clear)
    {
        if (ProviderCatalog.Find(provider) is not { OnAgent: true } type)
        {
            throw new AgentRefusal("This agent doesn't keep that kind of connection.");
        }

        var clean = Clean(provider, values);
        var label = name.Trim();
        if (label.Length is 0 or > 60)
        {
            throw new AgentRefusal("Name the connection (up to 60 characters).");
        }

        if (clean.GetValueOrDefault("url") is { } url && ArcaneSettings.UrlProblem(url) is not null)
        {
            throw new AgentRefusal("The address must be an http or https address without a user name or query.");
        }

        foreach (var secret in secrets.Values)
        {
            if (secret.Length is 0 or > 1024 || !secret.All(c => c is > ' ' and <= '~'))
            {
                throw new AgentRefusal("A secret or API key is up to 1024 printable characters without spaces.");
            }
        }

        lock (_lock)
        {
            id ??= $"{provider}-{Convert.ToHexStringLower(System.Security.Cryptography.RandomNumberGenerator.GetBytes(3))}";
            var saved = Read(id);
            if (!IdShape().IsMatch(id) || (saved is not null && saved.Provider != provider))
            {
                throw new AgentRefusal("There's no such connection.");
            }

            if (secrets.Keys.Any(k => !type.Fields.Any(f => f.Secret && f.Key == k)))
            {
                throw new AgentRefusal("That connection has no such secret.");
            }

            var origin = Origin(clean.GetValueOrDefault("url"));
            if (secrets.Count > 0 && type.Fields.Any(f => f.Key == "url") && origin is null)
            {
                throw new AgentRefusal("Enter the address with its secret.");
            }

            var bound = secrets.Count > 0 ? origin : saved?.SecretOrigin;
            // Binding to a new address must not take along a secret that was entered for the old one.
            var moved = saved?.SecretOrigin is { } previous && bound != previous;
            Write(ConnectionPath(id), JsonSerializer.Serialize(new Saved(provider, label, clean, bound), RiggingJson.Options));
            foreach (var field in type.Fields.Where(f => f.Secret))
            {
                if (secrets.TryGetValue(field.Key, out var secret))
                {
                    Write(SecretPath(id, field.Key), secret);
                }
                else if (moved || clear.Contains(field.Key))
                {
                    File.Delete(SecretPath(id, field.Key));
                }
            }

            return id;
        }
    }

    public bool Delete(string id)
    {
        lock (_lock)
        {
            if (!IdShape().IsMatch(id) || Read(id) is not { } saved)
            {
                return false;
            }

            foreach (var field in ProviderCatalog.Find(saved.Provider)?.Fields.Where(f => f.Secret) ?? [])
            {
                File.Delete(SecretPath(id, field.Key));
            }

            File.Delete(ConnectionPath(id));
            return true;
        }
    }

    // Only the provider's own non-secret fields are kept.
    private static Dictionary<string, string> Clean(string provider, IReadOnlyDictionary<string, string> values)
    {
        var fields = ProviderCatalog.Find(provider)?.Fields.Where(f => !f.Secret).Select(f => f.Key).ToHashSet() ?? [];
        var clean = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (key, value) in values)
        {
            if (fields.Contains(key) && value.Trim() is { Length: > 0 and <= 4000 } text)
            {
                clean[key] = key == "url" || key == "webUrl" ? text.TrimEnd('/') : text;
            }
        }

        return clean;
    }

    private static bool IsSet(params SettingValue[] values) => values.Any(v => v.Source is SettingSource.Ui or SettingSource.Environment);

    private IEnumerable<string> Ids() =>
        Directory.Exists(_folder)
            ? [.. Directory.EnumerateFiles(_folder, Prefix + "*.json").Select(f => Path.GetFileNameWithoutExtension(f)[Prefix.Length..])
                .Where(id => IdShape().IsMatch(id)).Order(StringComparer.Ordinal)]
            : [];

    private Saved? Read(string id)
    {
        try
        {
            var path = ConnectionPath(id);
            return IdShape().IsMatch(id) && File.Exists(path)
                ? JsonSerializer.Deserialize<Saved>(File.ReadAllText(path), RiggingJson.Options)
                : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private static string? ReadSecret(string path)
    {
        try
        {
            return File.Exists(path) && File.ReadAllText(path).Trim() is { Length: > 0 } secret ? secret : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private void Write(string path, string content)
    {
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(_folder);
        }
        else
        {
            Directory.CreateDirectory(_folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        KeyFiles.WriteOwnerOnly(path, content);
    }

    private string ConnectionPath(string id) => Path.Combine(_folder, $"{Prefix}{id}.json");

    private string SecretPath(string id, string field) => Path.Combine(_folder, $"{Prefix}{id}.{field}.secret");

    private static string? Origin(string? url) =>
        url is not null && Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) : null;

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,59}\z")]
    private static partial Regex IdShape();
}
