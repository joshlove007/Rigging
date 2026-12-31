using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent;
using Rigging.Agent.Alerts;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Alerts;

public sealed partial class AgentAlertsTests : IDisposable
{
    private const string HostId = "host-1";
    private const string Topic = "rigging-agent-alerts-7f3k2q";
    private const string NewTopic = "rigging-agent-alerts-9x8w7v";

    private readonly string _state = Path.Combine(AppContext.BaseDirectory, $"agent-alerts-{Guid.NewGuid():N}");
    private readonly ManualTime _time = new();
    private readonly FakeTransport _transport = new();
    private readonly string _publicKey;
    private readonly string _keyPath;

    public AgentAlertsTests()
    {
        Directory.CreateDirectory(_state);
        using var key = X25519DiffieHellman.GenerateKey();
        _publicKey = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        _keyPath = Path.Combine(_state, "sealing.key");
        File.WriteAllText(_keyPath, key.ExportPkcs8PrivateKeyPem());
    }

    public void Dispose()
    {
        // A background send may still be writing the store as a test ends: leaving a temp folder beats a failed test.
        try
        {
            if (Directory.Exists(_state))
            {
                Directory.Delete(_state, recursive: true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private SecretStore Store() => new(_state, _time);

    private AgentAlerts Alerts(SecretStore? store = null) =>
        new(store ?? Store(), _transport, HostId, _keyPath, _time, TextWriter.Null) { RetryDelays = [] };

    private AgentAlertSaveArgs Ntfy(string topic, string server = "https://ntfy.example.com") => new(
        AgentAlertChannels.Ntfy,
        new Dictionary<string, string> { ["server"] = server, ["label"] = "nas" },
        new Dictionary<string, string> { ["topic"] = SealedSecrets.Seal(_publicKey, topic, AgentAlertSaveArgs.SecretContext(HostId, AgentAlertChannels.Ntfy, "topic")) });

    private async Task<string> TestCodeAsync(AgentAlerts alerts)
    {
        var reply = await alerts.TestAsync(TestContext.Current.CancellationToken);
        Assert.True(reply.Ok, reply.Message);
        return CodeIn().Match(_transport.Sent[^1].Alert.Text).Groups[1].Value;
    }

    private async Task<AgentAlerts> WorkingAsync()
    {
        var alerts = Alerts();
        Assert.True(alerts.Save(Ntfy(Topic)).Ok);
        Assert.True(alerts.Confirm(await TestCodeAsync(alerts)).Ok);
        await alerts.Sending;
        return alerts;
    }

    [Fact]
    public async Task A_first_target_works_only_once_its_test_code_is_typed_back()
    {
        using var alerts = Alerts();
        var saved = alerts.Save(Ntfy(Topic));
        Assert.True(saved.Ok, saved.Message);
        Assert.False(alerts.IsWorking);
        Assert.NotNull(saved.View!.Pending);

        var code = await TestCodeAsync(alerts);
        Assert.Equal(Topic, _transport.Sent[^1].Target.Topic);
        Assert.False(alerts.IsWorking);

        var confirmed = alerts.Confirm(code.ToLowerInvariant().Insert(4, "-"));
        Assert.True(confirmed.Ok, confirmed.Message);
        Assert.True(alerts.IsWorking);
        Assert.Null(confirmed.View!.Pending);
        Assert.Equal("ntfy on ntfy.example.com", confirmed.View.Active!.Destination);
        Assert.Equal("nas", confirmed.View.Active.Label);
    }

    [Fact]
    public async Task Wrong_codes_run_out_and_an_old_code_expires()
    {
        using var alerts = Alerts();
        alerts.Save(Ntfy(Topic));
        var code = await TestCodeAsync(alerts);
        for (var i = 0; i < AgentAlerts.MaxWrongCodes; i++)
        {
            Assert.False(alerts.Confirm("WRONG123").Ok);
        }

        Assert.False(alerts.Confirm(code).Ok);
        Assert.False(alerts.IsWorking);

        code = await TestCodeAsync(alerts);
        _time.Advance(AgentAlerts.CodeLifetime + TimeSpan.FromSeconds(1));
        Assert.False(alerts.Confirm(code).Ok);
        Assert.False(alerts.IsWorking);
    }

    [Fact]
    public async Task A_warning_still_marked_as_sending_is_sent_again_on_start_and_the_wait_starts_over()
    {
        var first = await WorkingAsync();
        Assert.True(first.Save(Ntfy(NewTopic)).Ok);
        await first.Sending;
        first.Dispose();

        // As the store reads after a stop between saving the change and recording how its warning went.
        var store = Store();
        var pending = store.Get(AgentAlerts.PendingName)!;
        store.ChangeReserved(new Dictionary<string, SecretPut?>
        {
            [AgentAlerts.PendingName] = new(pending.Kind,
                pending.Value.Replace($"\"{AgentAlertWarnings.Delivered}\"", $"\"{AgentAlertWarnings.Sending}\"", StringComparison.Ordinal), pending.UsedBy),
        });

        _transport.Sent.Clear();
        _time.Advance(AgentAlerts.CoolDown);
        using var restarted = Alerts();
        restarted.Resume();
        await restarted.Sending;

        var warning = Assert.Single(_transport.Sent);
        Assert.Equal(Topic, warning.Target.Topic);
        Assert.Contains("being moved", warning.Alert.Title, StringComparison.Ordinal);
        var view = restarted.View();
        Assert.Equal(AgentAlertWarnings.Delivered, view.Pending!.Warning);
        Assert.Equal(_time.GetUtcNow() + AgentAlerts.CoolDown, view.Pending.EffectiveAt);
    }

    [Fact]
    public async Task Moving_a_working_target_warns_it_and_waits_fifteen_minutes_on_the_agents_clock()
    {
        using var alerts = await WorkingAsync();
        _transport.Sent.Clear();

        Assert.True(alerts.Save(Ntfy(NewTopic)).Ok);
        await alerts.Sending;
        var warning = Assert.Single(_transport.Sent);
        Assert.Equal(Topic, warning.Target.Topic);
        Assert.Contains("being moved", warning.Alert.Title, StringComparison.Ordinal);

        Assert.True(alerts.Confirm(await TestCodeAsync(alerts)).Ok);
        _time.Advance(AgentAlerts.CoolDown - TimeSpan.FromSeconds(1));
        alerts.Tick();
        Assert.Contains("ntfy.example.com", alerts.View().Active!.Destination, StringComparison.Ordinal);
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);

        _transport.Sent.Clear();
        _time.Advance(TimeSpan.FromSeconds(1));
        alerts.Tick();
        await alerts.Sending;
        Assert.Contains(NewTopic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
        Assert.Contains(_transport.Sent, s => s.Target.Topic == Topic && s.Alert.Title == "alerts moved");
        Assert.Contains(_transport.Sent, s => s.Target.Topic == NewTopic);
    }

    [Fact]
    public async Task An_untested_new_target_never_takes_over()
    {
        using var alerts = await WorkingAsync();
        alerts.Save(Ntfy(NewTopic));
        _time.Advance(TimeSpan.FromHours(2));
        alerts.Tick();
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Saving_again_starts_the_cool_down_again()
    {
        using var alerts = await WorkingAsync();
        alerts.Save(Ntfy(NewTopic));
        _time.Advance(TimeSpan.FromMinutes(14));
        alerts.Save(Ntfy(NewTopic));
        alerts.Confirm(await TestCodeAsync(alerts));
        _time.Advance(TimeSpan.FromMinutes(2));
        alerts.Tick();
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Removing_waits_and_warns_and_cancelling_works_at_once()
    {
        using var alerts = await WorkingAsync();
        _transport.Sent.Clear();
        Assert.True(alerts.Remove().Ok);
        await alerts.Sending;
        Assert.Contains(_transport.Sent, s => s.Alert.Title == "alerts are being turned off");
        Assert.True(alerts.IsWorking);

        Assert.True(alerts.Cancel().Ok);
        _time.Advance(TimeSpan.FromHours(1));
        Assert.True(alerts.IsWorking);

        alerts.Remove();
        await alerts.Sending;
        _time.Advance(AgentAlerts.CoolDown);
        Assert.False(alerts.IsWorking);
        await alerts.Sending;
        Assert.Contains(_transport.Sent, s => s.Alert.Title == "alerts turned off");
    }

    [Fact]
    public async Task Alerts_go_to_the_working_target_with_retries()
    {
        using var alerts = await WorkingAsync();
        var store = Store();
        using var retrying = new AgentAlerts(store, _transport, HostId, _keyPath, _time, TextWriter.Null) { RetryDelays = [TimeSpan.Zero] };
        _transport.Sent.Clear();
        _transport.Fail = 1;
        retrying.Send(new AgentAlert("stopped immich", "Rigging stopped immich on nas, plan 9c1e77ab, by admin."));
        await retrying.Sending;
        Assert.Equal(2, _transport.Sent.Count);
        Assert.True(retrying.View().Recent[0].Delivered);
    }

    [Fact]
    public void Nothing_else_can_write_the_agents_reserved_entries()
    {
        var store = Store();
        Assert.Throws<AgentRefusal>(() => store.Put("rigging/registry-hmac", new(SecretKinds.Other, "chosen", [])));
        Assert.Throws<AgentRefusal>(() => store.Replace("rigging/", new Dictionary<string, SecretPut> { ["alerts/target"] = new(SecretKinds.Other, "x", []) }));

        store.ChangeReserved(new Dictionary<string, SecretPut?> { [AgentAlerts.ActiveName] = new(SecretKinds.Other, "{}", []) });
        store.Put("connections/a/apiKey", new(SecretKinds.ApiKey, "v", []));
        store.Replace("", new Dictionary<string, SecretPut>());
        Assert.NotNull(store.Get(AgentAlerts.ActiveName));
        Assert.Null(store.Get("connections/a/apiKey"));
        Assert.Throws<ArgumentException>(() => store.ChangeReserved(new Dictionary<string, SecretPut?> { ["connections/a/apiKey"] = null }));
    }

    [Theory]
    [InlineData("http://ntfy.example.com")]
    [InlineData("https://127.0.0.1")]
    [InlineData("https://localhost")]
    [InlineData("https://169.254.169.254")]
    [InlineData("https://192.168.1.10")]
    [InlineData("https://user:pass@ntfy.example.com")]
    public void Unsafe_ntfy_servers_are_refused(string server)
    {
        using var alerts = Alerts();
        Assert.False(alerts.Save(Ntfy(Topic, server)).Ok);
    }

    [Fact]
    public void A_LAN_ntfy_server_needs_allow_LAN()
    {
        var secrets = new Dictionary<string, string> { ["topic"] = Topic };
        Assert.Null(AlertTarget.Parse(AgentAlertChannels.Ntfy, new Dictionary<string, string> { ["server"] = "https://192.168.1.10" }, secrets, "nas").Target);
        Assert.NotNull(AlertTarget.Parse(AgentAlertChannels.Ntfy,
            new Dictionary<string, string> { ["server"] = "https://192.168.1.10", ["allowLan"] = "true" }, secrets, "nas").Target);
    }

    [Fact]
    public void Email_and_Pushover_targets_are_checked()
    {
        var mail = new Dictionary<string, string>
        {
            ["host"] = "mail.example.com", ["security"] = "none", ["username"] = "agent",
            ["from"] = "rigging@example.com", ["to"] = "admin@example.com",
        };
        Assert.Null(AlertTarget.Parse(AgentAlertChannels.Email, mail, new Dictionary<string, string> { ["password"] = "pw" }, "nas").Target);
        mail["security"] = "starttls";
        var target = AlertTarget.Parse(AgentAlertChannels.Email, mail, new Dictionary<string, string> { ["password"] = "pw" }, "nas").Target!;
        Assert.Equal(587, target.Port);
        Assert.DoesNotContain("pw", target.ToString(), StringComparison.Ordinal);
        Assert.Equal("email through mail.example.com to a***@example.com", target.Destination());

        Assert.Null(AlertTarget.Parse(AgentAlertChannels.Pushover, new Dictionary<string, string>(),
            new Dictionary<string, string> { ["userKey"] = "short", ["appToken"] = new('a', 30) }, "nas").Target);
        Assert.NotNull(AlertTarget.Parse(AgentAlertChannels.Pushover, new Dictionary<string, string>(),
            new Dictionary<string, string> { ["userKey"] = new('u', 30), ["appToken"] = new('a', 30) }, "nas").Target);
    }

    [Fact]
    public void A_secret_sent_in_the_clear_or_sealed_for_something_else_is_refused()
    {
        using var alerts = Alerts();
        Assert.False(alerts.Save(new(AgentAlertChannels.Ntfy, new Dictionary<string, string> { ["topic"] = Topic })).Ok);
        Assert.False(alerts.Save(new(AgentAlertChannels.Ntfy, new Dictionary<string, string>(),
            new Dictionary<string, string> { ["topic"] = SealedSecrets.Seal(_publicKey, Topic, "other-host|alerts|ntfy|topic") })).Ok);
        Assert.Null(Store().Get(AgentAlerts.PendingName));
    }

    [Fact]
    public async Task Ntfy_and_Pushover_are_posted_as_their_APIs_expect()
    {
        var handler = new RecordingHandler();
        using var transport = new AlertTransport(_time, _ => handler);
        var ntfy = new AlertTarget(AgentAlertChannels.Ntfy, "nas", Server: "https://ntfy.example.com/base", Topic: Topic, Token: "tk_1");
        Assert.True((await transport.SendAsync(ntfy, new AgentAlert("stopped", "text"), TestContext.Current.CancellationToken)).Delivered);
        Assert.Equal("https://ntfy.example.com/base/", handler.Uri!.AbsoluteUri);
        Assert.Equal("Bearer tk_1", handler.Authorization);
        using (var body = JsonDocument.Parse(handler.Body!))
        {
            Assert.Equal(Topic, body.RootElement.GetProperty("topic").GetString());
            Assert.Equal("Rigging agent on nas: stopped", body.RootElement.GetProperty("title").GetString());
            Assert.Equal(5, body.RootElement.GetProperty("priority").GetInt32());
        }

        var pushover = new AlertTarget(AgentAlertChannels.Pushover, "nas", UserKey: new('u', 30), AppToken: new('a', 30));
        Assert.True((await transport.SendAsync(pushover, new AgentAlert("stopped", "text"), TestContext.Current.CancellationToken)).Delivered);
        Assert.Equal(AlertTarget.PushoverUrl, handler.Uri!.AbsoluteUri);
        Assert.Contains("user=" + new string('u', 30), handler.Body, StringComparison.Ordinal);
        Assert.Contains("token=" + new string('a', 30), handler.Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_move_waits_for_the_old_targets_warning_and_says_how_it_went()
    {
        using var alerts = await WorkingAsync();
        var gate = new TaskCompletionSource();
        _transport.Gate = gate.Task;
        alerts.Save(Ntfy(NewTopic));
        Assert.True(alerts.Confirm(await TestCodeAsync(alerts)).Ok);
        _time.Advance(AgentAlerts.CoolDown + TimeSpan.FromMinutes(1));
        alerts.Tick();
        Assert.Equal(AgentAlertWarnings.Sending, alerts.View().Pending!.Warning);
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);

        gate.SetResult();
        await alerts.Sending;
        alerts.Tick();
        // Delivered only now, so the 15 minutes count from now.
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
        _time.Advance(AgentAlerts.CoolDown);
        alerts.Tick();
        Assert.Contains(NewTopic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_warning_that_fails_three_times_is_shown_as_failed()
    {
        using var alerts = await WorkingAsync();
        _transport.Sent.Clear();
        _transport.Fail = 10;
        alerts.Remove();
        await alerts.Sending;
        Assert.Equal(AgentAlertWarnings.Failed, alerts.View().Pending!.Warning);
        Assert.Equal(AgentAlerts.WarningTries, _transport.Sent.Count);
    }

    [Fact]
    public async Task A_move_whose_warning_fails_waits_until_a_retry_gets_through()
    {
        using var alerts = await WorkingAsync();
        _transport.Fail = AgentAlerts.WarningTries;
        Assert.True(alerts.Save(Ntfy(NewTopic)).Ok);
        await alerts.Sending;
        Assert.True(alerts.Confirm(await TestCodeAsync(alerts)).Ok);
        _time.Advance(AgentAlerts.CoolDown * 2);
        alerts.Tick();
        Assert.Equal(AgentAlertWarnings.Failed, alerts.View().Pending!.Warning);
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);

        _transport.Sent.Clear();
        alerts.WarnAgain();
        await alerts.Sending;
        Assert.Equal(Topic, Assert.Single(_transport.Sent).Target.Topic);
        alerts.Tick();
        Assert.Contains(Topic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
        _time.Advance(AgentAlerts.CoolDown);
        alerts.Tick();
        Assert.Contains(NewTopic, Store().Get(AgentAlerts.ActiveName)!.Value, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_dead_target_is_removed_only_after_a_day()
    {
        using var alerts = await WorkingAsync();
        _transport.Fail = 1000;
        Assert.True(alerts.Remove().Ok);
        await alerts.Sending;
        _time.Advance(AgentAlerts.UnwarnedWait - TimeSpan.FromSeconds(1));
        alerts.Tick();
        Assert.True(alerts.IsWorking);
        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.False(alerts.IsWorking);
    }

    [Fact]
    public async Task A_code_sent_to_one_target_doesnt_confirm_another()
    {
        using var alerts = Alerts();
        alerts.Save(Ntfy(Topic));
        var code = await TestCodeAsync(alerts);
        alerts.Save(Ntfy(NewTopic));
        Assert.False(alerts.Confirm(code).Ok);
        Assert.False(alerts.IsWorking);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("192.168.1.10")]
    public async Task A_mail_server_name_resolving_to_a_blocked_address_is_never_dialled(string address)
    {
        var asked = new List<string>();
        using var transport = new AlertTransport(_time, resolve: (host, _) =>
        {
            asked.Add(host);
            return Task.FromResult(new[] { IPAddress.Parse(address) });
        });
        var target = new AlertTarget(AgentAlertChannels.Email, "nas", Host: "mail.example.com", Port: 465, Security: "tls",
            From: "rigging@example.com", To: "admin@example.com");
        var result = await transport.SendAsync(target, new AgentAlert("t", "x"), TestContext.Current.CancellationToken);
        Assert.False(result.Delivered);
        Assert.False(result.Retry);
        Assert.Contains("not allowed", result.Detail, StringComparison.Ordinal);
        Assert.Equal(["mail.example.com"], asked);
    }

    [Fact]
    public void The_alert_ops_are_named_changes_except_get()
    {
        Assert.Contains(AgentOps.AlertsGet, AgentOps.ReadOnly);
        foreach (var op in new[] { AgentOps.AlertsSave, AgentOps.AlertsTest, AgentOps.AlertsConfirm, AgentOps.AlertsRemove, AgentOps.AlertsCancel })
        {
            Assert.Contains(op, AgentOps.Changes);
        }
    }

    [GeneratedRegex("code in Rigging: ([A-Z0-9]{8})")]
    private static partial Regex CodeIn();

    private sealed class FakeTransport : IAlertTransport
    {
        public List<(AlertTarget Target, AgentAlert Alert)> Sent { get; } = [];

        public int Fail { get; set; }

        public Task? Gate { get; set; }

        public async Task<AlertResult> SendAsync(AlertTarget target, AgentAlert alert, CancellationToken ct)
        {
            if (Gate is { } gate && !alert.Test)
            {
                await gate;
            }

            lock (Sent)
            {
                Sent.Add((target, alert));
                if (Fail > 0)
                {
                    Fail--;
                    return new AlertResult(false, "HTTP 503", Retry: true);
                }
            }

            return new AlertResult(true, "HTTP 200", false);
        }
    }

    private sealed class RecordingHandler : HttpMessageHandler
    {
        public Uri? Uri { get; private set; }

        public string? Authorization { get; private set; }

        public string? Body { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Uri = request.RequestUri;
            Authorization = request.Headers.Authorization?.ToString();
            Body = request.Content is null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }
}
