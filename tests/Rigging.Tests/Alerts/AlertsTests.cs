using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Alerts;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Alerts;

public sealed class AlertsTests
{
    private const string WebhookUrl = "https://hooks.example.com/services/T000/B000/secret-path-token";
    private const string WebhookSecret = "a-signing-secret-of-enough-length";
    private const string Topic = "rigging-alerts-example-topic";

    // ---- Payloads and addresses (no app needed) ----

    [Fact]
    public void The_webhook_signature_is_hmac_sha256_of_the_exact_body()
    {
        var body = Encoding.UTF8.GetBytes("{\"a\":1}");

        var signature = AlertPayload.Sign(body, "secret");

        Assert.Equal("sha256=" + Convert.ToHexStringLower(System.Security.Cryptography.HMACSHA256.HashData("secret"u8, body)), signature);
        Assert.StartsWith("sha256=", signature, StringComparison.Ordinal);
    }

    [Fact]
    public void The_webhook_and_ntfy_bodies_carry_only_the_alerts_own_fields()
    {
        var alert = new Alert(AlertEvent.HostPairing, "Host paired", "Host paired by admin example.", DateTimeOffset.UnixEpoch, "k");

        using var webhook = JsonDocument.Parse(AlertPayload.Webhook(alert));
        using var ntfy = JsonDocument.Parse(AlertPayload.Ntfy(alert, Topic));

        Assert.Equal(["id", "event", "title", "text", "time", "tier0", "test", "source"], webhook.RootElement.EnumerateObject().Select(p => p.Name));
        Assert.Equal("host-pairing", webhook.RootElement.GetProperty("event").GetString());
        Assert.True(webhook.RootElement.GetProperty("tier0").GetBoolean());
        Assert.Equal(Topic, ntfy.RootElement.GetProperty("topic").GetString());
        Assert.Equal(5, ntfy.RootElement.GetProperty("priority").GetInt32());
    }

    [Theory]
    [InlineData("http://hooks.example.com/x", false, "https://")]
    [InlineData("https://user:pass@hooks.example.com/x", false, "user name")]
    [InlineData("https://localhost/x", false, "this computer")]
    [InlineData("https://127.0.0.1/x", false, "this computer")]
    [InlineData("https://169.254.169.254/latest", true, "metadata")]
    [InlineData("https://192.168.1.10/hook", false, "Allow LAN")]
    [InlineData("https://[fe80::1]/hook", true, "link-local")]
    public void Unsafe_alert_addresses_are_refused(string url, bool allowLan, string says) =>
        Assert.Contains(says, AlertNetwork.Problem(url, "webhook address", allowLan), StringComparison.Ordinal);

    [Theory]
    [InlineData("https://hooks.example.com/x", false)]
    [InlineData("https://192.168.1.10/hook", true)]
    public void Safe_alert_addresses_are_allowed(string url, bool allowLan) =>
        Assert.Null(AlertNetwork.Problem(url, "webhook address", allowLan));

    [Theory]
    [InlineData("https://ntfy.sh", "https://ntfy.sh/")]
    [InlineData("https://ntfy.example.com/base/", "https://ntfy.example.com/base/")]
    [InlineData("https://ntfy.example.com/base?x=1", "https://ntfy.example.com/base/?x=1")]
    public void Ntfy_is_posted_to_the_servers_root(string server, string publish) =>
        Assert.Equal(publish, AlertNetwork.PublishUri(server).AbsoluteUri);

    // ---- What alerts ----

    [Theory]
    [InlineData("admin.created", "admin-change")]
    [InlineData("admin.disabled", "admin-change")]
    [InlineData("settings.signin.ldap", "signin-change")]
    [InlineData("settings.signin.provider", "signin-change")]
    [InlineData("host.paired", "host-pairing")]
    [InlineData("connections.save", "credential")]
    [InlineData("store.recovery.show", "credential")]
    [InlineData("recovery.exported", "credential")]
    [InlineData("alerts.settings", "alerts-changed")]
    [InlineData("settings.hosting.public-url", "access-change")]
    [InlineData("settings.hosting.agent-url", "access-change")]
    [InlineData("settings.hosting.frame-ancestor.added", "access-change")]
    [InlineData("settings.hosting.trusted-proxy.added", "access-change")]
    [InlineData("settings.hosting.full-app.on", "access-change")]
    [InlineData("dock.paired", "access-change")]
    [InlineData("expiry.warning", "expiry-warning")]
    public void Audit_entries_that_change_trust_alert(string action, string kind)
    {
        var alert = AlertWatcher.Classify(new AuditEntry { Id = 7, Actor = "admin example", Action = action, Details = "typed: hunter2", At = DateTimeOffset.UnixEpoch });

        Assert.Equal(kind, Alert.Key(alert!.Event));
        Assert.Equal(kind != "expiry-warning", alert.Tier0);
        if (kind != "expiry-warning")
        {
            // The detail can hold anything someone typed, so it never goes into an alert.
            Assert.DoesNotContain("hunter2", alert.Text, StringComparison.Ordinal);
            Assert.Contains("admin example", alert.Text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("admin.signin")]
    [InlineData(AlertSender.FailedAction)]
    [InlineData("proxy.rule.saved")]
    public void Everyday_entries_and_alert_failures_do_not_alert(string action) =>
        Assert.Null(AlertWatcher.Classify(new AuditEntry { Id = 1, Actor = "system", Action = action, At = DateTimeOffset.UnixEpoch }));

    // ---- Settings ----

    [Fact]
    public async Task Channel_secrets_are_stored_encrypted_and_never_audited()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out _);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();

        Assert.Null(await SaveWebhookAndNtfyAsync(app));

        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var everything = string.Join('\n', (await db.Settings.AsNoTracking().ToListAsync(Ct)).Select(s => s.Value + "|" + s.ProtectedValue))
            + string.Join('\n', (await db.Audit.AsNoTracking().ToListAsync(Ct)).Select(a => a.Details));
        foreach (var secret in new[] { "secret-path-token", WebhookSecret, Topic, "tk_example" })
        {
            Assert.DoesNotContain(secret, everything, StringComparison.Ordinal);
        }

        var config = await store.ReadAsync(Ct);
        Assert.Equal((WebhookUrl, WebhookSecret, Topic, "tk_example"),
            (config.Secrets.WebhookUrl, config.Secrets.WebhookSecret, config.Secrets.NtfyTopic, config.Secrets.NtfyToken));
        Assert.Equal("hooks.example.com", config.Settings.Webhook.Host);
        Assert.Contains("webhook at hooks.example.com", (await db.Audit.AsNoTracking().SingleAsync(a => a.Action == AlertSettingsStore.SavedAction, Ct)).Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Empty_secret_fields_keep_what_is_stored()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out _);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        await SaveWebhookAndNtfyAsync(app);
        var current = (await store.ReadAsync(Ct)).Settings;

        Assert.Null(await store.SaveAsync(current with { ExpiryWarning = false }, new AlertSecretsInput(), "admin example", null, Ct));

        var config = await store.ReadAsync(Ct);
        Assert.False(config.Settings.ExpiryWarning);
        Assert.Equal((WebhookUrl, Topic), (config.Secrets.WebhookUrl, config.Secrets.NtfyTopic));
    }

    [Fact]
    public async Task A_new_ntfy_server_never_gets_the_old_token()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out _);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        await SaveWebhookAndNtfyAsync(app);
        var current = (await store.ReadAsync(Ct)).Settings;

        await store.SaveAsync(current with { Ntfy = current.Ntfy with { Server = "https://ntfy.other.example.com" } }, new AlertSecretsInput(), "admin example", null, Ct);

        var config = await store.ReadAsync(Ct);
        Assert.Null(config.Secrets.NtfyToken);
        Assert.Equal(Topic, config.Secrets.NtfyTopic);
    }

    [Theory]
    [InlineData("https://hooks.example.com/x", "short", "rigging-topic", "16 characters")]
    [InlineData("http://hooks.example.com/x", WebhookSecret, "rigging-topic", "https://")]
    [InlineData("https://hooks.example.com/x", WebhookSecret, "bad topic!", "ntfy topic")]
    public async Task Unusable_channels_are_refused_with_a_reason(string url, string secret, string topic, string says)
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out _);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        var draft = new AlertSettings { Webhook = new() { Enabled = true }, Ntfy = new() { Enabled = true } };

        var refused = await store.SaveAsync(draft, new AlertSecretsInput { WebhookUrl = url, WebhookSecret = secret, NtfyTopic = topic }, "admin example", null, Ct);

        Assert.Contains(says, refused, StringComparison.Ordinal);
        Assert.False((await store.ReadAsync(Ct)).Settings.AnyChannel);
    }

    // ---- Delivery ----

    [Fact]
    public async Task An_alert_goes_to_the_webhook_signed_and_to_ntfy_with_its_token()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app);
        var sender = app.Services.GetRequiredService<AlertSender>();
        var alert = new Alert(AlertEvent.HostPairing, "Host paired", "Host paired by admin example.", DateTimeOffset.UtcNow, "k1");

        await sender.QueueTier0Async(alert, Ct);
        await WaitUntilAsync(() => sender.Recent().Count(d => d.AlertId == alert.Id) == 2);

        var webhook = hooks.Requests.Single(r => r.Uri.Host == "hooks.example.com");
        Assert.Equal(WebhookUrl, webhook.Uri.AbsoluteUri);
        Assert.Equal(AlertPayload.Sign(webhook.Body, WebhookSecret), webhook.Headers[AlertPayload.SignatureHeader]);
        Assert.Equal("host-pairing", webhook.Headers[AlertPayload.EventHeader]);
        var ntfy = hooks.Requests.Single(r => r.Uri.Host == "ntfy.example.com");
        Assert.Equal("https://ntfy.example.com/", ntfy.Uri.AbsoluteUri);
        Assert.Equal("Bearer tk_example", ntfy.Headers["Authorization"]);
        Assert.All(sender.Recent(), d => Assert.True(d.Delivered));
    }

    [Fact]
    public async Task A_server_error_is_retried_and_a_lasting_failure_is_audited_without_the_address()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var sender = app.Services.GetRequiredService<AlertSender>();
        hooks.Status.Enqueue(HttpStatusCode.BadGateway);
        var retried = new Alert(AlertEvent.Credential, "Connection saved", "x", DateTimeOffset.UtcNow, "k2");

        await sender.QueueTier0Async(retried, Ct);
        await WaitUntilAsync(() => sender.Recent().Any(d => d.AlertId == retried.Id));

        Assert.Equal(2, hooks.Requests.Count);
        Assert.True(sender.Recent().Single(d => d.AlertId == retried.Id).Delivered);

        hooks.Always = HttpStatusCode.ServiceUnavailable;
        var failed = new Alert(AlertEvent.Credential, "Connection saved", "x", DateTimeOffset.UtcNow, "k3");
        await sender.QueueTier0Async(failed, Ct);
        await WaitUntilAsync(() => sender.Recent().Any(d => d.AlertId == failed.Id));

        // The first try and both retries.
        Assert.Equal(5, hooks.Requests.Count);
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var audit = await db.Audit.AsNoTracking().SingleAsync(a => a.Action == AlertSender.FailedAction, Ct);
        Assert.Equal("webhook, credential: HTTP 503", audit.Details);
    }

    [Fact]
    public async Task Tier_0_is_never_throttled_or_switched_off_but_the_rest_are()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var sender = app.Services.GetRequiredService<AlertSender>();
        var now = DateTimeOffset.UtcNow;

        Assert.True(sender.TryQueue(new Alert(AlertEvent.ExpiryWarning, "Expiring", "x", now, "same")));
        Assert.False(sender.TryQueue(new Alert(AlertEvent.ExpiryWarning, "Expiring", "x", now.AddMinutes(1), "same")));
        await sender.QueueTier0Async(new Alert(AlertEvent.HostPairing, "Paired", "x", now, "same"), Ct);
        await sender.QueueTier0Async(new Alert(AlertEvent.HostPairing, "Paired", "x", now, "same"), Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 3);

        var current = (await store.ReadAsync(Ct)).Settings;
        await store.SaveAsync(current with { ExpiryWarning = false }, new AlertSecretsInput(), "admin example", null, Ct);
        var off = new Alert(AlertEvent.ExpiryWarning, "Expiring", "x", now, "other");
        var on = new Alert(AlertEvent.AdminChange, "Admin", "x", now, "other");
        sender.TryQueue(off);
        await sender.QueueTier0Async(on, Ct);
        await WaitUntilAsync(() => sender.Recent().Any(d => d.AlertId == on.Id));
        await Task.Delay(200, Ct);

        Assert.DoesNotContain(sender.Recent(), d => d.AlertId == off.Id);
        Assert.Equal(1, sender.HeldBack);
    }

    [Fact]
    public async Task Audited_changes_reach_the_channels_and_history_does_not()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = app.Services.GetRequiredService<AlertWatcher>();
        // The running watcher's first scan, then the next is a while off.
        await WaitUntilAsync(() => Checkpoint(app) is not null);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            AuditLog.Add(db, "admin example", "admin.created", "admin old");
            await db.Settings.Where(s => s.Key == AlertWatcher.CheckpointKey).ExecuteDeleteAsync(Ct);
            await db.SaveChangesAsync(Ct);
        }

        await watcher.RestartAsync(Ct);

        // A first scan starts at the end of the log, so history doesn't alert.
        Assert.Equal(0, await watcher.ScanAsync(Ct));
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            AuditLog.Add(db, "admin example", "host.paired", "agent nas");
            AuditLog.Add(db, "admin example", "proxy.rule.saved", "x");
            await db.SaveChangesAsync(Ct);
        }

        var queued = await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 2);

        // The alert settings change and the pairing.
        Assert.Equal(2, queued);
        var events = hooks.Requests.Select(r => r.Headers[AlertPayload.EventHeader]).Order();
        Assert.Equal(["alerts-changed", "host-pairing"], events);
        Assert.Equal(0, await watcher.ScanAsync(Ct));
    }

    [Fact]
    public async Task After_a_restart_what_was_audited_but_not_alerted_yet_goes_out_once()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 1);

        // Audited, then Rigging stops before the watcher reads it.
        await AuditAsync(app, "host.paired");
        await watcher.RestartAsync(Ct);
        await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 2);
        await WaitUntilAsync(() => State(app).Done.Count == 0 && State(app).After == LastAuditId(app));

        // Everything delivered is past the checkpoint now, so another restart sends nothing again.
        await watcher.RestartAsync(Ct);
        Assert.Equal(0, await watcher.ScanAsync(Ct));
        await Task.Delay(200, Ct);
        Assert.Equal(["alerts-changed", "host-pairing"], hooks.Requests.Select(r => r.Headers[AlertPayload.EventHeader]));
    }

    [Fact]
    public async Task An_alert_delivered_before_a_restart_is_never_sent_again()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var first = await AuditAsync(app, "host.paired");
        var second = await AuditAsync(app, "host.removed");

        // Stopped with the first delivered and the second still queued.
        await SetStateAsync(app, new AlertWatcher.CheckpointState(first - 1, [first]));
        await watcher.RestartAsync(Ct);
        await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 1);
        await Task.Delay(200, Ct);

        Assert.Equal("host-pairing", Assert.Single(hooks.Requests).Headers[AlertPayload.EventHeader]);
        Assert.Contains($"entry {second}", Encoding.UTF8.GetString(hooks.Requests[0].Body), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Alerts_older_than_a_day_after_a_restart_become_one_missed_alert()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var start = LastAuditId(app);
        for (var i = 0; i < 3; i++)
        {
            await AuditAsync(app, "connections.save", DateTimeOffset.UtcNow.AddDays(-2));
        }

        await AuditAsync(app, "host.paired");
        await AuditAsync(app, "host.removed");
        await SetStateAsync(app, new AlertWatcher.CheckpointState(start, []));
        await watcher.RestartAsync(Ct);
        await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 3);
        await Task.Delay(200, Ct);

        var events = hooks.Requests.Select(r => r.Headers[AlertPayload.EventHeader]).Order().ToList();
        Assert.Equal(["host-pairing", "host-pairing", "missed"], events);
        var missed = hooks.Requests.Single(r => r.Headers[AlertPayload.EventHeader] == "missed");
        Assert.Contains("Rigging missed 3 alerts while it was stopped", Encoding.UTF8.GetString(missed.Body), StringComparison.Ordinal);
    }

    [Fact]
    public async Task At_most_200_alerts_are_caught_up_one_by_one_and_the_rest_are_counted()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var start = LastAuditId(app);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            for (var i = 0; i < AlertWatcher.CatchUpRows + 3; i++)
            {
                AuditLog.Add(db, "admin example", "host.paired", null);
            }

            await db.SaveChangesAsync(Ct);
        }

        await SetStateAsync(app, new AlertWatcher.CheckpointState(start, []));
        await watcher.RestartAsync(Ct);
        // The tier-0 queue holds 100, so it takes a few scans; none is dropped.
        while (hooks.Requests.Count < AlertWatcher.CatchUpRows + 1)
        {
            await watcher.ScanAsync(Ct);
            await Task.Delay(50, Ct);
        }

        await Task.Delay(200, Ct);
        Assert.Equal(AlertWatcher.CatchUpRows, hooks.Requests.Count(r => r.Headers[AlertPayload.EventHeader] == "host-pairing"));
        var missed = hooks.Requests.Single(r => r.Headers[AlertPayload.EventHeader] == "missed");
        Assert.Contains("Rigging missed 3 alerts", Encoding.UTF8.GetString(missed.Body), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Disabling_the_only_recipient_still_emails_them_the_alert()
    {
        await using var factory = new RiggingFactory();
        // Only the one host, so only one watcher and sender read the database.
        await using var app = WithFakeHooks(factory, out _);
        var (admin, _) = await CreateAdminAsync(app, "solo");
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        var watcher = await ReadyWatcherAsync(app);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            await db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(u => u.SetProperty(a => a.Email, "solo@example.com"), Ct);
        }

        Assert.Null(await store.SaveAsync(new AlertSettings { Email = new() { Enabled = true, AdminIds = [admin.Id] } }, new AlertSecretsInput(), "admin example", null, Ct));
        await watcher.ScanAsync(Ct);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            await db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(u => u.SetProperty(a => a.Disabled, true), Ct);
            AuditLog.Add(db, "admin other", "admin.disabled", "admin solo");
            await db.SaveChangesAsync(Ct);
        }

        await watcher.ScanAsync(Ct);
        var sender = app.Services.GetRequiredService<AlertSender>();
        await WaitUntilAsync(() => sender.Recent().Any(d => d.Title == "Admin account disabled"));

        // The test host has no mail server, so the email can't go, but it was addressed to the disabled admin rather
        // than to nobody.
        var email = sender.Recent().Single(d => d.Title == "Admin account disabled");
        Assert.Equal(AlertChannel.Email, email.Channel);
        Assert.StartsWith("No mail server", email.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Queued_tier_0_alerts_keep_the_channels_they_were_queued_with()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var sender = app.Services.GetRequiredService<AlertSender>();
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        hooks.Gate = new TaskCompletionSource();

        // More than run at once, so some are still waiting in the queue.
        for (var i = 0; i < AlertSender.Parallel + 3; i++)
        {
            await sender.QueueTier0Async(new Alert(AlertEvent.HostPairing, "Host paired", "x", DateTimeOffset.UtcNow, "k"), Ct);
        }

        await WaitUntilAsync(() => hooks.Waiting == AlertSender.Parallel);
        Assert.Null(await app.Services.GetRequiredService<AlertsAdmin>().SaveAsync(new AlertSettings(), new AlertSecretsInput(), "admin example", null, Ct));
        Assert.False((await store.ReadAsync(Ct)).Settings.AnyChannel);
        hooks.Gate.SetResult();

        // All of them, and the warning that alerts went elsewhere, through the webhook that was on when they were queued.
        await WaitUntilAsync(() => hooks.Requests.Count == AlertSender.Parallel + 4);
        await WaitUntilAsync(async () => await app.Services.GetRequiredService<AlertOutbox>().CountAsync(Ct) == 0);
        Assert.Single(hooks.Requests, r => Encoding.UTF8.GetString(r.Body).Contains("now go elsewhere", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_stored_tier_0_alert_goes_out_after_a_restart_with_its_own_channels()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        var outbox = app.Services.GetRequiredService<AlertOutbox>();
        var sender = app.Services.GetRequiredService<AlertSender>();
        var config = await store.ReadAsync(Ct);
        var alert = new Alert(AlertEvent.Credential, "Connection saved", "x", DateTimeOffset.UtcNow, "k");

        // Stored before a stop, and the channels switched off since: what the next start finds.
        await using (var scope = app.Services.CreateAsyncScope())
        {
            await outbox.AddAsync(await AlertSender.SnapshotAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), alert, config, Ct), Ct);
        }

        await store.SaveAsync(new AlertSettings(), new AlertSecretsInput(), "admin example", null, Ct);
        await sender.SweepAsync(Ct);
        await WaitUntilAsync(() => sender.Recent().Any(d => d.AlertId == alert.Id));

        var sent = hooks.Requests.Single(r => Encoding.UTF8.GetString(r.Body).Contains(alert.Id.ToString(), StringComparison.Ordinal));
        Assert.Equal(WebhookUrl, sent.Uri.AbsoluteUri);
        await WaitUntilAsync(async () => await outbox.CountAsync(Ct) == 0);
    }

    [Fact]
    public async Task The_old_channel_warning_is_stored_with_the_change_and_survives_a_full_queue()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var sender = app.Services.GetRequiredService<AlertSender>();
        var outbox = app.Services.GetRequiredService<AlertOutbox>();
        hooks.Gate = new TaskCompletionSource();
        for (var i = 0; i < AlertSender.Capacity + AlertSender.Parallel + 5; i++)
        {
            await sender.QueueTier0Async(new Alert(AlertEvent.HostPairing, "Host paired", "x", DateTimeOffset.UtcNow, "k"), Ct);
        }

        var before = await outbox.CountAsync(Ct);
        var current = (await app.Services.GetRequiredService<AlertSettingsStore>().ReadAsync(Ct)).Settings;
        Assert.Null(await app.Services.GetRequiredService<AlertsAdmin>().SaveAsync(current,
            new AlertSecretsInput { WebhookUrl = "https://other.example.com/hook" }, "admin example", null, Ct));

        Assert.Equal(before + 1, await outbox.CountAsync(Ct));
        hooks.Gate.SetResult();
        await WaitUntilAsync(() => hooks.Requests.Any(r => r.Uri.Host == "hooks.example.com"
            && Encoding.UTF8.GetString(r.Body).Contains("now go elsewhere", StringComparison.Ordinal)), seconds: 60);
    }

    [Fact]
    public async Task Switched_off_expiry_warnings_are_not_counted_as_missed()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        await store.SaveAsync((await store.ReadAsync(Ct)).Settings with { ExpiryWarning = false }, new AlertSecretsInput(), "admin example", null, Ct);
        var start = LastAuditId(app);
        await AuditAsync(app, "expiry.warning", DateTimeOffset.UtcNow.AddDays(-2));
        await AuditAsync(app, "expiry.warning", DateTimeOffset.UtcNow.AddDays(-2));
        await AuditAsync(app, "connections.save", DateTimeOffset.UtcNow.AddDays(-2));
        await SetStateAsync(app, new AlertWatcher.CheckpointState(start, []));
        await watcher.RestartAsync(Ct);
        await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Any(r => r.Headers[AlertPayload.EventHeader] == "missed"));

        var missed = hooks.Requests.Single(r => r.Headers[AlertPayload.EventHeader] == "missed");
        Assert.Contains("Rigging missed 1 alert while it was stopped", Encoding.UTF8.GetString(missed.Body), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_corrupt_checkpoint_raises_a_tier_0_reset_alert()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.Where(s => s.Key == AlertWatcher.CheckpointKey)
                .ExecuteUpdateAsync(u => u.SetProperty(s => s.Value, "not json"), Ct);
        }

        await watcher.RestartAsync(Ct);
        Assert.Equal(1, await watcher.ScanAsync(Ct));
        await WaitUntilAsync(() => hooks.Requests.Count == 1);

        Assert.Contains("Alert checkpoint reset", Encoding.UTF8.GetString(hooks.Requests[0].Body), StringComparison.Ordinal);
        Assert.Equal(LastAuditId(app), State(app).After);
    }

    [Fact]
    public async Task An_audit_entrys_tier_0_alert_is_stored_and_sent_once_even_if_the_watcher_reads_it_again()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        var watcher = await ReadyWatcherAsync(app);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        await watcher.ScanAsync(Ct);
        await WaitUntilAsync(() => hooks.Requests.Count == 1);
        var sender = app.Services.GetRequiredService<AlertSender>();
        var id = await AuditAsync(app, "host.paired");
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var entry = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking().SingleAsync(a => a.Id == id, Ct);
            var alert = AlertWatcher.Classify(entry)! with { AuditId = id };

            // Stored twice before the checkpoint moved (a crash in between): the key keeps it to one row.
            await sender.QueueTier0Async(alert, Ct);
            await sender.QueueTier0Async(alert with { Id = Guid.NewGuid() }, Ct);
        }

        await WaitUntilAsync(() => hooks.Requests.Count == 2);
        await WaitUntilAsync(async () => await app.Services.GetRequiredService<AlertOutbox>().CountAsync(Ct) == 0);

        // Sent, and then the restarted watcher reads the entry again: it finds the sent marker and doesn't send it twice.
        await watcher.ScanAsync(Ct);
        await Task.Delay(300, Ct);
        Assert.Equal(2, hooks.Requests.Count);

        // Once the checkpoint covers the entry, its marker goes.
        await WaitUntilAsync(() => State(app).After >= id);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            Assert.False(await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.AnyAsync(s => s.Key == AlertOutbox.Prefix + "audit-" + id, Ct));
        }
    }

    [Fact]
    public async Task A_stored_alert_whose_secret_was_rotated_is_tried_once_more_with_the_new_one()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        var sender = app.Services.GetRequiredService<AlertSender>();
        const string rotated = "a-new-signing-secret-after-a-leak";
        // The receiver only takes the new signature, as it would after the secret was rotated.
        hooks.Accept = r => r.Headers[AlertPayload.SignatureHeader] == AlertPayload.Sign(r.Body, rotated);
        var alert = new Alert(AlertEvent.Credential, "Connection saved", "x", DateTimeOffset.UtcNow, "k");
        await using (var scope = app.Services.CreateAsyncScope())
        {
            await app.Services.GetRequiredService<AlertOutbox>().AddAsync(
                await AlertSender.SnapshotAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), alert, await store.ReadAsync(Ct), Ct), Ct);
        }

        await store.SaveAsync((await store.ReadAsync(Ct)).Settings, new AlertSecretsInput { WebhookSecret = rotated }, "admin example", null, Ct);
        await sender.SweepAsync(Ct);
        await WaitUntilAsync(() => sender.Recent().Any(d => d.AlertId == alert.Id));

        Assert.Equal(2, hooks.Requests.Count(r => r.Body.Length > 0 && Encoding.UTF8.GetString(r.Body).Contains(alert.Id.ToString(), StringComparison.Ordinal)));
        Assert.True(sender.Recent().Single(d => d.AlertId == alert.Id).Delivered);
    }

    [Fact]
    public async Task Rows_stored_before_the_audit_key_are_sent_once_and_never_again()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        var sender = app.Services.GetRequiredService<AlertSender>();
        var protector = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(AlertOutbox.Purpose);
        var pending = new Alert(AlertEvent.Credential, "Connection saved", "x", DateTimeOffset.UtcNow, "k") { AuditId = 900001 };
        var twin = pending with { Id = Guid.NewGuid() };
        var alreadySent = new Alert(AlertEvent.Credential, "Connection saved", "y", DateTimeOffset.UtcNow, "k2") { AuditId = 900002 };
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var config = await store.ReadAsync(Ct);
            // The old form: alerts.outbox.<guid>, even though the alert has an audit id.
            foreach (var alert in new[] { pending, twin, alreadySent })
            {
                db.Settings.Add(new Setting
                {
                    Key = AlertOutbox.Prefix + alert.Id.ToString("N"),
                    ProtectedValue = protector.Protect(System.Text.Json.JsonSerializer.Serialize(await AlertSender.SnapshotAsync(db, alert, config, Ct))),
                    UpdatedAt = alert.Time,
                });
            }

            // This one was sent under the new key already: its old copy must never go out.
            db.Settings.Add(new Setting { Key = AlertOutbox.Key(alreadySent), Value = AlertOutbox.Sent, UpdatedAt = alreadySent.Time });
            await db.SaveChangesAsync(Ct);
        }

        int Sent(Alert alert) => hooks.Requests.Count(r => Encoding.UTF8.GetString(r.Body).Contains(alert.Id.ToString(), StringComparison.Ordinal));

        await sender.SweepAsync(Ct);
        await WaitUntilAsync(() => Sent(pending) + Sent(twin) == 1);
        await WaitUntilAsync(async () => await app.Services.GetRequiredService<AlertOutbox>().CountAsync(Ct) == 0);
        for (var i = 0; i < 3; i++)
        {
            await sender.SweepAsync(Ct);
        }

        await Task.Delay(300, Ct);
        Assert.Equal(1, Sent(pending) + Sent(twin));
        Assert.Equal(0, Sent(alreadySent));
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var keys = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.AsNoTracking()
                .Where(s => s.Key.StartsWith(AlertOutbox.Prefix)).Select(s => s.Key).ToListAsync(Ct);
            Assert.DoesNotContain(AlertOutbox.Prefix + pending.Id.ToString("N"), keys);
            Assert.DoesNotContain(AlertOutbox.Prefix + twin.Id.ToString("N"), keys);
            Assert.DoesNotContain(AlertOutbox.Prefix + alreadySent.Id.ToString("N"), keys);
        }
    }

    [Fact]
    public void A_new_secret_is_only_used_for_the_same_destination()
    {
        var settings = new AlertSettings { Webhook = new() { Enabled = true }, Ntfy = new() { Enabled = true, Server = "https://ntfy.example.com" } };
        var then = new AlertConfig(settings, new AlertSecrets(WebhookUrl, "old-secret-0123456789", Topic, "tk_old"));

        Assert.Equal("new-secret-0123456789", AlertSender.Rotated(AlertChannel.Webhook, then,
            new AlertConfig(settings, new AlertSecrets(WebhookUrl, "new-secret-0123456789", Topic, "tk_old")))!.Secrets.WebhookSecret);
        Assert.Null(AlertSender.Rotated(AlertChannel.Webhook, then,
            new AlertConfig(settings, new AlertSecrets("https://other.example.com/hook", "new-secret-0123456789", Topic, "tk_old"))));
        Assert.Null(AlertSender.Rotated(AlertChannel.Webhook, then, then));
        Assert.Equal("tk_new", AlertSender.Rotated(AlertChannel.Ntfy, then,
            new AlertConfig(settings, new AlertSecrets(WebhookUrl, "old-secret-0123456789", Topic, "tk_new")))!.Secrets.NtfyToken);
        Assert.Null(AlertSender.Rotated(AlertChannel.Ntfy, then,
            new AlertConfig(settings with { Ntfy = settings.Ntfy with { Server = "https://ntfy.other.example.com" } }, new AlertSecrets(WebhookUrl, "x", Topic, "tk_new"))));

        // Switched off since, or unreadable: no new secret goes anywhere.
        var off = settings with { Webhook = settings.Webhook with { Enabled = false }, Ntfy = settings.Ntfy with { Enabled = false } };
        Assert.Null(AlertSender.Rotated(AlertChannel.Webhook, then, new AlertConfig(off, new AlertSecrets(WebhookUrl, "new-secret-0123456789", Topic, "tk_old"))));
        Assert.Null(AlertSender.Rotated(AlertChannel.Ntfy, then, new AlertConfig(off, new AlertSecrets(WebhookUrl, "old-secret-0123456789", Topic, "tk_new"))));
        Assert.Null(AlertSender.Rotated(AlertChannel.Webhook, then, null));
    }

    [Fact]
    public async Task Moving_alerts_elsewhere_tells_the_old_channel()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var admin = app.Services.GetRequiredService<AlertsAdmin>();
        var store = app.Services.GetRequiredService<AlertSettingsStore>();
        var current = (await store.ReadAsync(Ct)).Settings;

        Assert.Null(await admin.SaveAsync(current, new AlertSecretsInput { WebhookUrl = "https://other.example.com/hook" }, "admin example", null, Ct));
        await WaitUntilAsync(() => hooks.Requests.Any(r => r.Uri.Host == "hooks.example.com"));

        var old = hooks.Requests.Single(r => r.Uri.Host == "hooks.example.com");
        Assert.Contains("now go elsewhere", Encoding.UTF8.GetString(old.Body), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_test_button_sends_once_and_says_how_it_went()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithFakeHooks(factory, out var hooks);
        await SaveWebhookAndNtfyAsync(app, ntfy: false);
        var sender = app.Services.GetRequiredService<AlertSender>();

        var results = await sender.TestAsync(AlertChannel.Webhook, Ct);
        var email = await sender.TestAsync(AlertChannel.Email, Ct);

        Assert.Equal("HTTP 200", Assert.Single(results).Detail);
        Assert.Contains("\"test\":true", Encoding.UTF8.GetString(Assert.Single(hooks.Requests).Body), StringComparison.Ordinal);
        Assert.False(Assert.Single(email).Delivered);
    }

    [Fact]
    public async Task The_alerts_page_shows_the_channels_and_never_a_stored_secret()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "alerts");
        await SaveWebhookAndNtfyAsync(factory);
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var request = new HttpRequestMessage(HttpMethod.Get, "/settings/alerts");
        request.Headers.Add("Cookie", $"__Host-rigging={token}");
        request.Headers.Add("Sec-Fetch-Dest", "document");
        using var page = await client.SendAsync(request, Ct);
        var body = await page.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("Stored encrypted (to hooks.example.com)", body, StringComparison.Ordinal);
        Assert.Contains("admin changes", body, StringComparison.Ordinal);
        foreach (var secret in new[] { "secret-path-token", WebhookSecret, Topic, "tk_example" })
        {
            Assert.DoesNotContain(secret, body, StringComparison.Ordinal);
        }
    }

    // ---- Helpers ----

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Task<string?> SaveWebhookAndNtfyAsync(WebApplicationFactory<Program> app, bool ntfy = true) =>
        app.Services.GetRequiredService<AlertSettingsStore>().SaveAsync(
            new AlertSettings
            {
                Webhook = new() { Enabled = true },
                Ntfy = new() { Enabled = ntfy, Server = "https://ntfy.example.com" },
            },
            new AlertSecretsInput { WebhookUrl = WebhookUrl, WebhookSecret = WebhookSecret, NtfyTopic = Topic, NtfyToken = "tk_example" },
            "admin example", null, Ct);

    private static WebApplicationFactory<Program> WithFakeHooks(RiggingFactory factory, out FakeHooks hooks)
    {
        var fake = hooks = new FakeHooks();
        var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.AddSingleton(new AlertNetwork(_ => new FakeHandler(fake)));
            s.AddSingleton(new AlertRetry([TimeSpan.Zero, TimeSpan.Zero]));
        }));
        _ = app.Services;
        return app;
    }

    private static async Task<AlertWatcher> ReadyWatcherAsync(WebApplicationFactory<Program> app)
    {
        // The running watcher's first scan sets the checkpoint; its next is a while off.
        await WaitUntilAsync(() => Checkpoint(app) is not null);
        return app.Services.GetRequiredService<AlertWatcher>();
    }

    private static async Task<long> AuditAsync(WebApplicationFactory<Program> app, string action, DateTimeOffset? at = null)
    {
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var entry = new AuditEntry { At = at ?? DateTimeOffset.UtcNow, Actor = "admin example", Action = action };
        db.Audit.Add(entry);
        await db.SaveChangesAsync(Ct);
        return entry.Id;
    }

    private static long LastAuditId(WebApplicationFactory<Program> app)
    {
        using var scope = app.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.Max(a => a.Id);
    }

    private static AlertWatcher.CheckpointState State(WebApplicationFactory<Program> app) =>
        JsonSerializer.Deserialize<AlertWatcher.CheckpointState>(Checkpoint(app)!)!;

    private static async Task SetStateAsync(WebApplicationFactory<Program> app, AlertWatcher.CheckpointState state)
    {
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await db.Settings.Where(s => s.Key == AlertWatcher.CheckpointKey)
            .ExecuteUpdateAsync(u => u.SetProperty(s => s.Value, JsonSerializer.Serialize(state)), Ct);
    }

    private static string? Checkpoint(WebApplicationFactory<Program> app)
    {
        using var scope = app.Services.CreateScope();
        return scope.ServiceProvider.GetRequiredService<RiggingDb>().Settings.AsNoTracking()
            .FirstOrDefault(s => s.Key == AlertWatcher.CheckpointKey)?.Value;
    }

    private static Task WaitUntilAsync(Func<bool> condition, int seconds = 20) => WaitUntilAsync(() => Task.FromResult(condition()), seconds);

    private static async Task WaitUntilAsync(Func<Task<bool>> condition, int seconds = 20)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        limit.CancelAfter(TimeSpan.FromSeconds(seconds));
        while (!await condition())
        {
            await Task.Delay(20, limit.Token);
        }
    }

    internal sealed record Sent(Uri Uri, byte[] Body, Dictionary<string, string> Headers);

    internal sealed class FakeHooks
    {
        public ConcurrentQueue<HttpStatusCode> Status { get; } = new();

        public HttpStatusCode Always { get; set; } = HttpStatusCode.OK;

        /// <summary>When set, requests it refuses get 401.</summary>
        public Func<Sent, bool>? Accept { get; set; }

        /// <summary>When set, requests wait for it (counted in <see cref="Waiting"/>).</summary>
        public TaskCompletionSource? Gate { get; set; }

        private int _waiting;

        public int Waiting => Volatile.Read(ref _waiting);

        public async Task PassAsync(CancellationToken ct)
        {
            if (Gate is { } gate)
            {
                Interlocked.Increment(ref _waiting);
                await gate.Task.WaitAsync(ct);
                Interlocked.Decrement(ref _waiting);
            }
        }

        private readonly ConcurrentQueue<Sent> _requests = new();

        public IReadOnlyList<Sent> Requests => [.. _requests];

        public void Add(Sent sent) => _requests.Enqueue(sent);
    }

    private sealed class FakeHandler(FakeHooks hooks) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await hooks.PassAsync(cancellationToken);
            var body = request.Content is null ? [] : await request.Content.ReadAsByteArrayAsync(cancellationToken);
            var headers = request.Headers.ToDictionary(h => h.Key, h => string.Join(",", h.Value), StringComparer.OrdinalIgnoreCase);
            var sent = new Sent(request.RequestUri!, body, headers);
            hooks.Add(sent);
            if (hooks.Accept is { } accept && !accept(sent))
            {
                return new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }

            return new HttpResponseMessage(hooks.Status.TryDequeue(out var status) ? status : hooks.Always);
        }
    }
}
