using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Dns;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Settings;

/// <summary>
/// The agent's Azure DNS and Arcane settings: values saved from the UI (owner-only files in <c>settings/</c> under the
/// state folder) over the <c>RIGGING_DNS_*</c> and <c>RIGGING_ARCANE_*</c> environment variables. Secrets are only ever
/// written; views say whether one is set and where it came from.
/// </summary>
internal sealed partial class AgentSettings(string stateDirectory, Func<string, string?> environment)
{
    public const string Folder = "settings";

    private const string DnsSecretName = "dns-client-secret";
    private const string ArcaneKeyName = "arcane-api-key";

    private readonly string _folder = Path.Combine(stateDirectory, Folder);
    private readonly Lock _lock = new();

    private sealed record SavedDns(
        string? TenantId = null, string? SubscriptionId = null, string? ResourceGroup = null, string? Zone = null,
        string? ClientId = null, int? Ttl = null);

    /// <param name="KeyOrigin">The Arcane address the saved key was entered for; it's never sent anywhere else.</param>
    private sealed record SavedArcane(string? Url = null, string? Environment = null, string? KeyOrigin = null, string? WebUrl = null);

    private string DnsFile => Path.Combine(_folder, "dns.json");

    private string ArcaneFile => Path.Combine(_folder, "arcane.json");

    private string DnsSecret => Path.Combine(_folder, DnsSecretName);

    private string ArcaneKey => Path.Combine(_folder, ArcaneKeyName);

    /// <summary>
    /// The DNS settings in effect, or with <paramref name="trial"/> and <paramref name="trialSecret"/> what would be in
    /// effect once saved.
    /// </summary>
    public (DnsSettings? Settings, DnsSettingsView View) Dns(
        DnsSettingsInput? trial = null, string? trialSecret = null, bool withoutSaved = false)
    {
        lock (_lock)
        {
            var saved = trial is null ? Read<SavedDns>(DnsFile) ?? new SavedDns() : FromInput(trial);
            var fields = new Dictionary<string, string?>(StringComparer.Ordinal)
            {
                ["TENANT_ID"] = saved.TenantId,
                ["SUBSCRIPTION_ID"] = saved.SubscriptionId,
                ["RESOURCE_GROUP"] = saved.ResourceGroup,
                ["ZONE"] = saved.Zone,
                ["CLIENT_ID"] = saved.ClientId,
                ["TTL"] = saved.Ttl?.ToString(CultureInfo.InvariantCulture),
            };
            var savedSecret = trialSecret is null && !withoutSaved && File.Exists(DnsSecret);

            string? Variable(string name)
            {
                var field = name["RIGGING_DNS_".Length..];
                if (savedSecret && field is "CLIENT_SECRET_FILE" or "CERTIFICATE_FILE")
                {
                    return field == "CLIENT_SECRET_FILE" ? DnsSecret : null;
                }

                return Clean(fields.GetValueOrDefault(field)) ?? Env(name);
            }

            var (settings, problem) = DnsSettings.Read(Variable, trialSecret);

            SettingValue Field(string field, string? fallback = null) =>
                Value(fields.GetValueOrDefault(field), "RIGGING_DNS_" + field, fallback);

            var secret = trialSecret is not null || savedSecret ? new SettingValue(SettingValue.Masked, SettingSource.Ui)
                : Env("RIGGING_DNS_CLIENT_SECRET_FILE") is not null ? new(SettingValue.Masked, SettingSource.Environment)
                : new(null, SettingSource.Unset);
            var certificate = trialSecret is null && !savedSecret && Env("RIGGING_DNS_CERTIFICATE_FILE") is { } path
                ? new SettingValue(path, SettingSource.Environment)
                : new(null, SettingSource.Unset);

            return (settings, new DnsSettingsView(settings is not null, problem, Field("TENANT_ID"), Field("SUBSCRIPTION_ID"),
                Field("RESOURCE_GROUP"), Field("ZONE"), Field("CLIENT_ID"), Field("TTL", "3600"), secret, certificate));
        }
    }

    /// <summary>
    /// The Arcane settings in effect, or with <paramref name="trial"/> and <paramref name="trialKey"/> what would be in
    /// effect once saved.
    /// </summary>
    public (ArcaneSettings Settings, ArcaneSettingsView View) Arcane(
        ArcaneSettingsInput? trial = null, string? trialKey = null, bool withoutSaved = false)
    {
        lock (_lock)
        {
            var saved = Read<SavedArcane>(ArcaneFile) ?? new SavedArcane();
            var ui = trial is null ? saved : saved with { Url = Clean(trial.Url)?.TrimEnd('/'), Environment = Clean(trial.Environment) };
            var envUrl = Env("RIGGING_ARCANE_URL");
            var url = Clean(ui.Url) ?? envUrl;
            var environmentId = Clean(ui.Environment) ?? Env("RIGGING_ARCANE_ENVIRONMENT") ?? "0";
            var envKeyFile = Env("RIGGING_ARCANE_API_KEY_FILE");

            // A key only ever goes to the address it was given for: changing the address needs the key entered again.
            string? keyFile = null;
            var keySource = SettingSource.Unset;
            string? keyProblem = null;
            if (trialKey is not null)
            {
                keySource = SettingSource.Ui;
            }
            else if (!withoutSaved && File.Exists(ArcaneKey) && Origin(url) is { } origin && origin == saved.KeyOrigin)
            {
                (keyFile, keySource) = (ArcaneKey, SettingSource.Ui);
            }
            else if (envKeyFile is not null && envUrl is not null && Origin(envUrl) == Origin(url))
            {
                (keyFile, keySource) = (envKeyFile, SettingSource.Environment);
            }
            else if (File.Exists(ArcaneKey) || (envKeyFile is not null && url is not null))
            {
                keyProblem = "Enter the Arcane API key again: the saved one is for another address.";
            }

            // Read now, with its address: a save meanwhile must not pair a new key with this address.
            var settings = new ArcaneSettings(url, keyFile, environmentId, trialKey)
            {
                WebUrl = Value(trial?.WebUrl ?? saved.WebUrl, "RIGGING_ARCANE_WEB_URL").Value ?? url,
            };
            settings = settings with { ApiKey = settings.ReadApiKey() };
            var problem = keyProblem ?? settings.Problem();
            var view = new ArcaneSettingsView(problem is null, problem, Value(ui.Url, "RIGGING_ARCANE_URL"),
                Value(ui.Environment, "RIGGING_ARCANE_ENVIRONMENT", "0"),
                new SettingValue(keySource == SettingSource.Unset ? null : SettingValue.Masked, keySource),
                Value(trial?.WebUrl ?? saved.WebUrl, "RIGGING_ARCANE_WEB_URL"));
            return (keyProblem is null ? settings : settings with { Url = null, ApiKeyFile = null }, view);
        }
    }

    /// <summary>Saves what was typed for DNS; a null secret keeps the saved one.</summary>
    /// <exception cref="AgentRefusal">A value isn't usable.</exception>
    public void SaveDns(DnsSettingsInput input, string? secret, bool clearSecret)
    {
        var saved = FromInput(input);
        foreach (var (field, value) in new[]
        {
            ("TENANT_ID", saved.TenantId), ("SUBSCRIPTION_ID", saved.SubscriptionId),
            ("RESOURCE_GROUP", saved.ResourceGroup), ("ZONE", saved.Zone), ("CLIENT_ID", saved.ClientId),
            ("TTL", saved.Ttl?.ToString(CultureInfo.InvariantCulture)),
        })
        {
            if (value is not null && !DnsSettings.IsValid(field, value))
            {
                throw new AgentRefusal($"Check the {DnsSettings.Label(field)}.");
            }
        }

        CheckSecret(secret);
        lock (_lock)
        {
            Write(DnsFile, JsonSerializer.Serialize(saved, RiggingJson.Options));
            SaveSecret(DnsSecret, secret, clearSecret);
        }
    }

    /// <summary>Saves what was typed for Arcane; a null key keeps the saved one.</summary>
    /// <exception cref="AgentRefusal">A value isn't usable.</exception>
    public void SaveArcane(ArcaneSettingsInput input, string? key, bool clearKey)
    {
        var url = Clean(input.Url)?.TrimEnd('/');
        var environmentId = Clean(input.Environment);
        if (url is not null && ArcaneSettings.UrlProblem(url) is { } problem)
        {
            throw new AgentRefusal(problem);
        }

        if (environmentId is not null && !EnvironmentId().IsMatch(environmentId))
        {
            throw new AgentRefusal("The Arcane environment is its id, such as 0.");
        }

        var web = Clean(input.WebUrl)?.TrimEnd('/');
        if (web is not null && ArcaneSettings.UrlProblem(web) is not null)
        {
            throw new AgentRefusal("Arcane's web address must be an http or https address without a user name or query.");
        }

        CheckSecret(key);
        lock (_lock)
        {
            var effective = url ?? Env("RIGGING_ARCANE_URL");
            if (key is not null && Origin(effective) is null)
            {
                throw new AgentRefusal("Enter Arcane's address with its API key.");
            }

            var saved = Read<SavedArcane>(ArcaneFile) ?? new SavedArcane();
            var origin = key is not null ? Origin(effective) : clearKey ? null : saved.KeyOrigin;
            Write(ArcaneFile, JsonSerializer.Serialize(
                new SavedArcane(url, environmentId, origin, input.WebUrl is null ? saved.WebUrl : web), RiggingJson.Options));
            SaveSecret(ArcaneKey, key, clearKey);
        }
    }

    private SettingValue Value(string? ui, string variable, string? fallback = null) =>
        Clean(ui) is { } value ? new(value, SettingSource.Ui)
        : Env(variable) is { } env ? new(env, SettingSource.Environment)
        : fallback is null ? new(null, SettingSource.Unset) : new(fallback, SettingSource.Default);

    private static SavedDns FromInput(DnsSettingsInput input) => new(
        Clean(input.TenantId), Clean(input.SubscriptionId), Clean(input.ResourceGroup),
        Clean(input.Zone)?.TrimEnd('.').ToLowerInvariant(), Clean(input.ClientId), input.Ttl);

    private static void CheckSecret(string? secret)
    {
        if (secret is not null && (secret.Length is 0 or > 1024 || !secret.All(c => c is > ' ' and <= '~')))
        {
            throw new AgentRefusal("A secret or API key is up to 1024 printable characters without spaces.");
        }
    }

    private void SaveSecret(string path, string? secret, bool clear)
    {
        if (secret is not null)
        {
            Write(path, secret);
        }
        else if (clear)
        {
            File.Delete(path);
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

    private static T? Read<T>(string path) where T : class
    {
        try
        {
            return File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), RiggingJson.Options) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    private string? Env(string name) => Clean(environment(name));

    private static string? Clean(string? value) => value?.Trim() is { Length: > 0 } text ? text : null;

    private static string? Origin(string? url) =>
        url is not null && Uri.TryCreate(url, UriKind.Absolute, out var uri) ? uri.GetLeftPart(UriPartial.Authority) : null;

    [GeneratedRegex(@"^[A-Za-z0-9-]{1,64}\z")]
    private static partial Regex EnvironmentId();
}
