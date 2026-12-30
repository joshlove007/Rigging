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
    /// <summary>The longest setting a connection keeps.</summary>
    public const int MaxValueLength = 4000;

    private const string Prefix = "conn-";
    private const string BadNames = "Enter your DuckDNS names, one per line, without .duckdns.org.";

    private readonly string _folder = Path.Combine(stateDirectory, AgentSettings.Folder);
    private readonly Lock _lock = new();

    /// <param name="SecretOrigin">The address the secrets were entered for.</param>
    /// <param name="Order">Which was added first: the earlier one is used where only one can be.</param>
    private sealed record Saved(
        string Provider, string Name, Dictionary<string, string> Values, Dictionary<string, string>? Secrets = null,
        string? SecretOrigin = null, long Order = 0);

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

            // Taken now, with their address: a save meanwhile must not pair new secrets with this address.
            var secrets = SecretsFor(saved, saved.Values.GetValueOrDefault("url"));
            return new(id, saved.Provider, saved.Name, saved.Values, secrets.GetValueOrDefault);
        }
    }

    private static Dictionary<string, string> SecretsFor(Saved saved, string? url) =>
        saved.Secrets is { } secrets && (saved.SecretOrigin is null || saved.SecretOrigin == Origin(url))
            ? new(secrets, StringComparer.Ordinal)
            : [];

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

    /// <summary>The DuckDNS names Rigging manages, each as a zone of its own, with its token.</summary>
    public IReadOnlyList<(string Zone, string Name, string Token)> DuckZones() =>
        [.. List(ConnectionKind.Dns)
            .Where(c => c.Provider == ProviderCatalog.DuckDns && c.Secret("token") is not null)
            .SelectMany(c => (DuckDns.Names(c.Value("names")) ?? [])
                .Select(n => (n + DuckDns.Suffix, n, c.Secret("token")!)))
            .DistinctBy(z => z.n)];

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
        new(c.Value("url"), null, c.Value("environment") ?? "0", c.Secret("apiKey")) { WebUrl = c.Value("webUrl") ?? c.Value("url") };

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
        Lines(zones)
            .Select(l => l.Split('/'))
            .Where(p => p.Length == 3)
            .Select(p => (p[0], p[1], p[2].TrimEnd('.').ToLowerInvariant()));

    /// <summary>The first zone line that isn't usable, or null.</summary>
    public static string? BadZoneLine(string? zones) =>
        Lines(zones).FirstOrDefault(line => line.Split('/') is not [var subscription, var group, var zone]
            || !DnsSettings.IsValid("SUBSCRIPTION_ID", subscription) || !DnsSettings.IsValid("RESOURCE_GROUP", group)
            || !DnsSettings.IsValid("ZONE", zone.TrimEnd('.').ToLowerInvariant()));

    private static string[] Lines(string? zones) =>
        (zones ?? "").Split(['\n', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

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
                foreach (var field in type.Fields.Where(f => f.Secret && saved.Secrets?.ContainsKey(f.Key) == true))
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

        if (type.Id == ProviderCatalog.DuckDns)
        {
            return DuckDns.Names(c.Value("names")) is { Count: > 0 } ? null : BadNames;
        }

        if (type.Id != ProviderCatalog.AzureDns)
        {
            return null;
        }

        return BadZoneLine(c.Value("zones")) is { } bad ? $"Check the DNS zone line \"{bad}\" (subscription ID/resource group/zone)."
            : !AzureZones(c).Any() ? "Check the tenant and client IDs and the DNS zones (subscription ID/resource group/zone)."
            : null;
    }

    /// <summary>
    /// The connection that saving these would make, for testing it. Saved secrets only go to the address they were saved
    /// for.
    /// </summary>
    public ConnectionValues Draft(string? id, string provider, string name, IReadOnlyDictionary<string, string> values,
        IReadOnlyDictionary<string, string> secrets, IReadOnlyList<string> clear)
    {
        Saved? saved;
        lock (_lock)
        {
            saved = id is null ? null : Read(id);
        }

        if (saved?.Provider != provider)
        {
            saved = null;
        }

        var clean = values.Count == 0 && saved is not null ? saved.Values : Clean(provider, values);
        var effective = saved is null ? [] : SecretsFor(saved, clean.GetValueOrDefault("url"));
        foreach (var field in clear)
        {
            effective.Remove(field);
        }

        foreach (var (field, secret) in secrets)
        {
            effective[field] = secret;
        }

        return new(id ?? "", provider, name, clean, effective.GetValueOrDefault);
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

        if (values.Values.Any(v => v.Length > MaxValueLength))
        {
            throw new AgentRefusal($"A setting is longer than {MaxValueLength} characters.");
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

        foreach (var (field, secret) in secrets)
        {
            if (type.Fields.Any(f => f.Key == field && f.Password))
            {
                if (secret.Length is 0 or > 1024 || secret.Any(char.IsControl))
                {
                    throw new AgentRefusal("A password is up to 1024 characters on one line.");
                }
            }
            else if (secret.Length is 0 or > 1024 || !secret.All(c => c is > ' ' and <= '~'))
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

            if (provider == ProviderCatalog.DuckDns && DuckDns.Names(clean.GetValueOrDefault("names")) is null)
            {
                throw new AgentRefusal(BadNames);
            }

            if (BadZoneLine(clean.GetValueOrDefault("zones")) is { } bad)
            {
                throw new AgentRefusal($"Check the DNS zone line \"{bad}\" (subscription ID/resource group/zone).");
            }

            var bound = secrets.Count > 0 ? origin : saved?.SecretOrigin;
            // Binding to a new address must not take along a secret that was entered for the old one.
            var moved = saved?.SecretOrigin is { } previous && bound != previous;
            var kept = moved ? [] : new Dictionary<string, string>(saved?.Secrets ?? [], StringComparer.Ordinal);
            foreach (var field in clear)
            {
                kept.Remove(field);
            }

            foreach (var (field, secret) in secrets)
            {
                kept[field] = secret;
            }

            // One file, replaced at once: the secrets and the address they're for can't get out of step.
            var order = saved?.Order ?? (Ids().Max(other => Read(other)?.Order) ?? 0) + 1;
            Write(ConnectionPath(id), JsonSerializer.Serialize(
                new Saved(provider, label, clean, kept, bound, order), RiggingJson.Options));
            return id;
        }
    }

    public bool Delete(string id)
    {
        lock (_lock)
        {
            if (!IdShape().IsMatch(id) || Read(id) is null)
            {
                return false;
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
            if (fields.Contains(key) && value.Trim() is { Length: > 0 and <= MaxValueLength } text)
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
                .Where(id => IdShape().IsMatch(id))
                .OrderBy(id => Read(id)?.Order ?? long.MaxValue).ThenBy(id => id, StringComparer.Ordinal)]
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

    private static string? Origin(string? url) =>
        url is not null && Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) : null;

    [GeneratedRegex(@"^[a-z0-9][a-z0-9-]{0,59}\z")]
    private static partial Regex IdShape();
}
