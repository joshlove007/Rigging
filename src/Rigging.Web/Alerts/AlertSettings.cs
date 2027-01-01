using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Alerts;

/// <summary>
/// Which events alert the admins and through which channels (HomePort's <c>SecurityAlertSettings</c>). Everything that
/// could let someone post to or read the admins' channels is kept apart, encrypted with Data Protection like HomePort's
/// token (<see cref="AlertSecrets"/>): the webhook's address (Discord and Slack put a token in it) and signing secret,
/// the ntfy topic (on ntfy.sh, knowing it is reading it) and token. These settings only keep the webhook's host and the
/// ntfy server, to show where alerts go.
/// </summary>
internal sealed record AlertSettings
{
    /// <summary>Events that can be switched off. Tier 0 (<see cref="Alert.IsTier0"/>) is always sent.</summary>
    public bool ExpiryWarning { get; init; } = true;

    public bool ContainerProblem { get; init; } = true;

    public bool Drift { get; init; } = true;

    public EmailChannel Email { get; init; } = new();

    public WebhookChannel Webhook { get; init; } = new();

    public NtfyChannel Ntfy { get; init; } = new();

    public bool AnyChannel => Email.Enabled || Webhook.Enabled || Ntfy.Enabled;

    public bool IsOn(AlertEvent kind) => Alert.IsTier0(kind) || kind switch
    {
        AlertEvent.ExpiryWarning => ExpiryWarning,
        AlertEvent.ContainerProblem => ContainerProblem,
        AlertEvent.Drift => Drift,
        _ => true,
    };

    public sealed record EmailChannel
    {
        public bool Enabled { get; init; }

        /// <summary>Admins who get the email; only active admins with a usable address receive it.</summary>
        public IReadOnlyList<int> AdminIds { get; init; } = [];
    }

    public sealed record WebhookChannel
    {
        public bool Enabled { get; init; }

        /// <summary>Where the stored address points, for the page and the audit log. The address itself is a secret.</summary>
        public string Host { get; init; } = string.Empty;

        /// <summary>Private (LAN) addresses are refused unless this is on; loopback, link-local and metadata never work.</summary>
        public bool AllowLan { get; init; }
    }

    public sealed record NtfyChannel
    {
        public bool Enabled { get; init; }

        public string Server { get; init; } = "https://ntfy.sh";

        public bool AllowLan { get; init; }
    }
}

/// <summary>
/// The channel secrets, decrypted. A class rather than a record so no generated <c>ToString</c> ever prints them.
/// </summary>
internal sealed class AlertSecrets(string? webhookUrl, string? webhookSecret, string? ntfyTopic, string? ntfyToken)
{
    public string? WebhookUrl { get; } = webhookUrl;

    public string? WebhookSecret { get; } = webhookSecret;

    public string? NtfyTopic { get; } = ntfyTopic;

    public string? NtfyToken { get; } = ntfyToken;
}

/// <summary>The settings and secrets read together, so a delivery and its retries use the ones it started with.</summary>
internal sealed class AlertConfig(AlertSettings settings, AlertSecrets secrets)
{
    public AlertSettings Settings { get; } = settings;

    public AlertSecrets Secrets { get; } = secrets;
}

/// <summary>What an admin typed into the page's secret fields: null keeps what's stored, empty clears it.</summary>
internal sealed class AlertSecretsInput
{
    public string? WebhookUrl { get; init; }

    public string? WebhookSecret { get; init; }

    public string? NtfyTopic { get; init; }

    public string? NtfyToken { get; init; }
}

/// <summary>Reads and saves the alert settings in Rigging's database.</summary>
internal sealed class AlertSettingsStore(IServiceScopeFactory scopes, IDataProtectionProvider protection)
{
    public const string Key = "alerts";
    public const string WebhookUrlKey = "alerts.webhook-url";
    public const string WebhookSecretKey = "alerts.webhook-secret";
    public const string NtfyTopicKey = "alerts.ntfy-topic";
    public const string NtfyTokenKey = "alerts.ntfy-token";
    public const string SavedAction = "alerts.settings";
    private const string Purpose = "Rigging.Alerts.Secrets";

    private static readonly string[] SecretKeys = [WebhookUrlKey, WebhookSecretKey, NtfyTopicKey, NtfyTokenKey];

    private IDataProtector Protector => protection.CreateProtector(Purpose);

    public async Task<AlertConfig> ReadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return await ReadAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct);
    }

    /// <summary>As <see cref="ReadAsync(CancellationToken)"/>, on the caller's context and inside its transaction.</summary>
    public async Task<AlertConfig> ReadAsync(RiggingDb db, CancellationToken ct)
    {
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key == Key || SecretKeys.Contains(s.Key))
            .ToDictionaryAsync(s => s.Key, s => s.Key == Key ? s.Value : s.ProtectedValue, ct);
        var settings = rows.GetValueOrDefault(Key) is { } json ? Parse(json) : new AlertSettings();
        return new(settings, new AlertSecrets(
            Unprotect(rows.GetValueOrDefault(WebhookUrlKey)), Unprotect(rows.GetValueOrDefault(WebhookSecretKey)),
            Unprotect(rows.GetValueOrDefault(NtfyTopicKey)), Unprotect(rows.GetValueOrDefault(NtfyTokenKey))));
    }

    /// <summary>Which secrets are stored, for the page (never their values).</summary>
    public async Task<IReadOnlySet<string>> StoredSecretsAsync(CancellationToken ct)
    {
        var config = await ReadAsync(ct);
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (config.Secrets.WebhookUrl is { Length: > 0 }) set.Add(WebhookUrlKey);
        if (config.Secrets.WebhookSecret is { Length: > 0 }) set.Add(WebhookSecretKey);
        if (config.Secrets.NtfyTopic is { Length: > 0 }) set.Add(NtfyTopicKey);
        if (config.Secrets.NtfyToken is { Length: > 0 }) set.Add(NtfyTokenKey);
        return set;
    }

    /// <summary>
    /// Checks and saves. Returns why nothing was saved, or null. The audit entry names the channels and hosts only.
    /// </summary>
    /// <param name="inTransaction">
    /// Runs inside the save's transaction with the settings before and after, so what it adds (the warning to the old
    /// channels) is stored with the change or not at all.
    /// </param>
    public async Task<string?> SaveAsync(
        AlertSettings draft, AlertSecretsInput input, string actor, string? address, CancellationToken ct,
        Func<RiggingDb, AlertConfig, AlertConfig, Task>? inTransaction = null)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(draft);
        ArgumentNullException.ThrowIfNull(input);
        var current = await ReadAsync(ct);
        var webhookUrl = input.WebhookUrl is null ? current.Secrets.WebhookUrl : input.WebhookUrl.Trim();
        var topic = input.NtfyTopic is null ? current.Secrets.NtfyTopic : input.NtfyTopic.Trim();
        var secret = input.WebhookSecret is null ? current.Secrets.WebhookSecret : input.WebhookSecret;
        if (draft.Webhook.Enabled)
        {
            if (AlertNetwork.Problem(webhookUrl, "webhook address", draft.Webhook.AllowLan) is { } problem)
            {
                return problem;
            }

            if (string.IsNullOrEmpty(secret) || secret.Length < 16)
            {
                return "Give the webhook a signing secret of at least 16 characters, so the receiver can check alerts are from Rigging.";
            }
        }

        if (draft.Ntfy.Enabled)
        {
            if (AlertNetwork.Problem(draft.Ntfy.Server, "ntfy server", draft.Ntfy.AllowLan) is { } problem)
            {
                return problem;
            }

            if (!IsTopic(topic))
            {
                return "Choose an ntfy topic: 1 to 64 letters, digits, dashes or underscores. On ntfy.sh, a long random one, since anyone who knows it can read it.";
            }
        }

        // The ntfy token goes to the server in every request, so a new server never gets the old one unless it's typed again.
        if (input.NtfyToken is null && current.Secrets.NtfyToken is { Length: > 0 }
            && !string.Equals(draft.Ntfy.Server.Trim(), current.Settings.Ntfy.Server, StringComparison.OrdinalIgnoreCase))
        {
            input = new AlertSecretsInput { WebhookUrl = input.WebhookUrl, WebhookSecret = input.WebhookSecret, NtfyTopic = input.NtfyTopic, NtfyToken = string.Empty };
        }

        var saved = draft with
        {
            Webhook = draft.Webhook with { Host = string.IsNullOrEmpty(webhookUrl) ? string.Empty : AlertNetwork.HostOf(webhookUrl) },
            Ntfy = draft.Ntfy with { Server = draft.Ntfy.Server.Trim() },
            Email = draft.Email with { AdminIds = [.. draft.Email.AdminIds.Distinct().Order()] },
        };
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await PutAsync(db, Key, JsonSerializer.Serialize(saved), ct);
        await PutSecretAsync(db, WebhookUrlKey, input.WebhookUrl, ct);
        await PutSecretAsync(db, WebhookSecretKey, input.WebhookSecret, ct);
        await PutSecretAsync(db, NtfyTopicKey, input.NtfyTopic, ct);
        await PutSecretAsync(db, NtfyTokenKey, input.NtfyToken, ct);
        Audit.AuditLog.Add(db, actor, SavedAction, Describe(saved), address);
        if (inTransaction is not null)
        {
            static string? Kept(string? value) => string.IsNullOrEmpty(value) ? null : value;
            var after = new AlertConfig(saved, new AlertSecrets(
                Kept(webhookUrl), Kept(secret), Kept(topic),
                input.NtfyToken is null ? current.Secrets.NtfyToken : Kept(input.NtfyToken.Trim())));
            await inTransaction(db, current, after);
        }

        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return null;
    }

    /// <summary>An ntfy topic: 1 to 64 of ntfy's own allowed characters.</summary>
    public static bool IsTopic(string? topic) =>
        topic is { Length: >= 1 and <= 64 } && topic.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>Where alerts go, in words for the audit log: channel names and hosts, no secret.</summary>
    public static string Describe(AlertSettings settings)
    {
        var channels = new List<string>();
        if (settings.Email.Enabled) channels.Add($"email to {settings.Email.AdminIds.Count} admin{(settings.Email.AdminIds.Count == 1 ? "" : "s")}");
        if (settings.Webhook.Enabled) channels.Add($"webhook at {settings.Webhook.Host}");
        if (settings.Ntfy.Enabled) channels.Add($"ntfy at {AlertNetwork.HostOf(settings.Ntfy.Server)}");
        return (channels.Count == 0 ? "no channel" : string.Join(", ", channels))
            + $"; expiry {(settings.ExpiryWarning ? "on" : "off")}; containers {(settings.ContainerProblem ? "on" : "off")}; drift {(settings.Drift ? "on" : "off")}";
    }

    internal static AlertSettings Parse(string json)
    {
        try
        {
            return JsonSerializer.Deserialize<AlertSettings>(json) ?? new AlertSettings();
        }
        catch (JsonException)
        {
            return new AlertSettings();
        }
    }

    private async Task PutSecretAsync(RiggingDb db, string key, string? value, CancellationToken ct)
    {
        if (value is null)
        {
            return;
        }

        var trimmed = key == WebhookSecretKey ? value : value.Trim();
        await PutAsync(db, key, trimmed.Length == 0 ? null : Protector.Protect(trimmed), ct, secret: true);
    }

    private static async Task PutAsync(RiggingDb db, string key, string? value, CancellationToken ct, bool secret = false)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct);
        if (row is null)
        {
            row = new Setting { Key = key };
            db.Settings.Add(row);
        }

        if (secret)
        {
            row.ProtectedValue = value;
        }
        else
        {
            row.Value = value;
        }

        row.UpdatedAt = DateTimeOffset.UtcNow;
    }

    private string? Unprotect(string? stored)
    {
        if (string.IsNullOrEmpty(stored))
        {
            return null;
        }

        try
        {
            return Protector.Unprotect(stored);
        }
        catch (CryptographicException)
        {
            // The keys changed: as good as not set, and the page asks for it again.
            return null;
        }
    }
}
