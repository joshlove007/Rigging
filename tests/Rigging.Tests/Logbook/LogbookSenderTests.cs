using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Logbook;
using static Rigging.Tests.Logbook.LogbookHarness;

namespace Rigging.Tests.Logbook;

/// <summary>The sender's pairing, outbox and answers (docs/design-events.md §2, §3 and §5).</summary>
public sealed class LogbookSenderTests
{
    private static readonly Actor Alex = new("admin alex");

    // ---- Pairing ----

    [Fact]
    public async Task Pairing_registers_the_key_waits_for_approval_then_sends()
    {
        await using var h = await CreateAsync();

        Assert.Null(await h.PairAsync());
        await h.TickAsync();

        var registration = Assert.Single(h.HomePort.Requests);
        Assert.Equal("/api/admin/v1/logbook/sources", registration.Path);
        Assert.Equal(["source", "name", "publicKey", "sourceUrl"], registration.Json.EnumerateObject().Select(p => p.Name));
        Assert.Equal("https://rigging.example.com", registration.Json.GetProperty("sourceUrl").GetString());
        Assert.Matches("^rigging://[0-9a-f]{32}$", registration.Json.GetProperty("source").GetString());
        var view = await h.Service.ViewAsync(Ct);
        Assert.Equal(LogbookPhase.Pending, view.Pairing!.Phase);
        Assert.Equal(6, view.Words!.Split(' ').Length);

        // Queued while pending, and not sent.
        h.Queue(Admin());
        await h.TickAsync(TimeSpan.FromSeconds(30));
        Assert.Empty(h.HomePort.Events);

        h.HomePort.State = "approved";
        await h.TickAsync(TimeSpan.FromMinutes(1));

        Assert.Equal(LogbookCatalogue.AdminChanged, Assert.Single(h.HomePort.AcceptedEvents()).Type);
        Assert.Contains(h.HomePort.Accepted, r => r.Type == LogbookEnvelope.HeartbeatType);
        Assert.Empty(await h.OutboxAsync());
        Assert.Equal(["logbook.token", "logbook.paired", "logbook.approved"], await h.AuditAsync());
    }

    [Theory]
    [InlineData("", "address")]
    [InlineData("http://home.example.com", "https")]
    public async Task A_bad_intake_address_is_refused(string address, string says)
    {
        await using var h = await CreateAsync();

        var problem = await h.Service.PairAsync(address, FakeHomePort.Token, null, new Uri("https://rigging.example.com"), Alex, Ct);

        Assert.Contains(says, problem, StringComparison.Ordinal);
        Assert.Null((await h.StateAsync()).Pairing);
    }

    [Fact]
    public async Task The_read_token_and_a_public_address_without_https_are_refused()
    {
        await using var h = await CreateAsync();

        Assert.Contains("second token", await h.Service.PairAsync("https://home.example.com", "same", "same", new Uri("https://rigging.example.com"), Alex, Ct), StringComparison.Ordinal);
        Assert.Contains("https", await h.Service.PairAsync("https://home.example.com", "events", "read", new Uri("http://nas:8080"), Alex, Ct), StringComparison.Ordinal);
        Assert.False(Directory.Exists(h.KeyDirectory));
    }

    [Theory]
    [InlineData("http://homeport:8080", true)]
    [InlineData("http://127.0.0.1:8080", true)]
    [InlineData("https://home.example.com/base", true)]
    [InlineData("http://192.168.1.10:8080", false)]
    [InlineData("http://home.example.com", false)]
    [InlineData("ftp://home.example.com", false)]
    [InlineData("https://user:pw@home.example.com", false)]
    public void Only_https_or_a_private_name_reaches_the_intake(string address, bool allowed) =>
        Assert.Equal(allowed, LogbookClient.TryParseIntake(address, out _));

    [Theory]
    [InlineData("https://rigging.example.com/", "https://rigging.example.com")]
    [InlineData("https://Rigging.Example.com:8443/", "https://rigging.example.com:8443")]
    [InlineData("https://192.168.1.10/", "https://192.168.1.10")]
    [InlineData("http://rigging.example.com/", null)]
    [InlineData("https://[2001:db8::1]/", null)]
    public void The_source_url_is_in_the_one_form_HomePort_takes(string publicUrl, string? expected) =>
        Assert.Equal(expected, LogbookClient.SourceUrl(new Uri(publicUrl)));

    // ---- HomePort down, and retries ----

    [Fact]
    public async Task Events_wait_out_an_outage_and_a_restart_and_go_critical_first_with_the_same_bytes()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;

        h.Queue(Ordinary());
        h.Queue(Admin());
        await h.TickAsync();
        var first = Assert.Single(h.HomePort.Events, r => r.Type == LogbookCatalogue.AdminChanged);
        h.Restart();
        await h.TickAsync(TimeSpan.FromHours(6));
        h.HomePort.Down = false;
        await h.TickAsync(TimeSpan.FromMinutes(6));

        var sent = h.HomePort.AcceptedEvents().ToList();
        Assert.Equal([LogbookCatalogue.AdminChanged, "io.rigging.test.happened.v1"], sent.Select(r => r.Type));
        Assert.Equal(first.Body, sent[0].Body);
        Assert.Equal(first.Signature, sent[0].Signature);
        Assert.Empty(await h.OutboxAsync());
    }

    [Fact]
    public async Task A_failure_backs_off_instead_of_hammering()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Admin());

        for (var i = 0; i < 600; i++)
        {
            await h.TickAsync(TimeSpan.FromSeconds(1));
        }

        // 2 s doubling to 5 minutes, each half to all of that: a dozen tries in 10 minutes, not hundreds.
        Assert.InRange(h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged), 4, 14);
    }

    // ---- C5 §4's answers ----

    [Theory]
    [InlineData(202, null, false, (int)LogbookPause.None)]
    [InlineData(200, null, true, (int)LogbookPause.None)]
    [InlineData(400, "invalid-envelope", false, (int)LogbookPause.None)]
    [InlineData(400, "too-old", false, (int)LogbookPause.None)]
    [InlineData(413, "request.too-large", false, (int)LogbookPause.None)]
    [InlineData(400, "bad-signature", true, (int)LogbookPause.Key)]
    [InlineData(400, "source-mismatch", true, (int)LogbookPause.Key)]
    [InlineData(401, "auth.token-refused", true, (int)LogbookPause.Token)]
    [InlineData(403, "auth.scope", true, (int)LogbookPause.Token)]
    [InlineData(403, "source-pending", true, (int)LogbookPause.Pending)]
    [InlineData(403, "source-revoked", true, (int)LogbookPause.Revoked)]
    [InlineData(403, "source-unregistered", true, (int)LogbookPause.Pairing)]
    [InlineData(415, "request.media-type", true, (int)LogbookPause.Format)]
    [InlineData(409, "time-ahead", true, (int)LogbookPause.None)]
    [InlineData(429, "rate-limited", true, (int)LogbookPause.None)]
    [InlineData(503, "store-full", true, (int)LogbookPause.None)]
    [InlineData(503, "critical-store-full", true, (int)LogbookPause.None)]
    [InlineData(500, null, true, (int)LogbookPause.None)]
    [InlineData(404, "not-found", true, (int)LogbookPause.None)]
    [InlineData(301, null, true, (int)LogbookPause.None)]
    public async Task Each_answer_keeps_or_drops_the_event_and_pauses_as_the_contract_says(int status, string? code, bool kept, int pause)
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) ? (status, code, null) : null;
        h.Queue(Admin());

        await h.TickAsync();

        var queued = await h.OutboxAsync();
        Assert.Equal(kept, queued.Any(e => e.Type == LogbookCatalogue.AdminChanged));
        var state = await h.StateAsync();
        Assert.Equal((LogbookPause)pause, state.Pairing!.Pause);
        // An event dropped for good is counted and reported.
        var dropped = status is 400 or 413 && !kept;
        Assert.Equal(dropped, state.Losses.Alert == 1 || queued.Any(e => e.Type == LogbookEnvelope.DroppedType));
        // One try each, never a loop.
        Assert.Single(h.HomePort.Events, r => r.Type == LogbookCatalogue.AdminChanged);
    }

    [Theory]
    [InlineData(429, "rate-limited")]
    [InlineData(503, "store-full")]
    public async Task An_accepted_heartbeat_does_not_end_a_wait_HomePort_asked_for(int status, string code)
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var limited = true;
        h.HomePort.Answer = r => limited && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (status, code, 1800) : null;
        h.Queue(Admin());
        await h.TickAsync();
        limited = false;
        int Tries() => h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged);
        var beats = h.HomePort.Accepted.Count;

        await h.TickAsync(TimeSpan.FromMinutes(16));

        Assert.True(h.HomePort.Accepted.Count > beats, "The heartbeat wasn't accepted.");
        Assert.Equal(1, Tries());
        await h.TickAsync(TimeSpan.FromMinutes(15));
        Assert.Equal(2, Tries());
    }

    [Fact]
    public async Task An_accepted_heartbeat_keeps_the_backoff_of_queued_events()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var failing = true;
        h.HomePort.Answer = r => failing && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (503, null, 3000) : null;
        h.Queue(Admin());
        await h.TickAsync();
        failing = false;

        await h.TickAsync(TimeSpan.FromMinutes(16));

        Assert.Single(h.HomePort.Events, r => r.Type == LogbookCatalogue.AdminChanged);
        await h.TickAsync(TimeSpan.FromMinutes(35));
        Assert.Equal(2, h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged));
    }

    [Fact]
    public async Task A_format_pause_waits_out_a_Retry_After()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        (int, string?, int?) answer = (415, null, null);
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? answer : null;
        h.Queue(Admin());
        await h.TickAsync();
        answer = (429, "rate-limited", 3600);
        await h.TickAsync(TimeSpan.FromMinutes(16));
        int Tries() => h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged);
        Assert.Equal(2, Tries());

        await h.TickAsync(TimeSpan.FromMinutes(16));
        await h.TickAsync(TimeSpan.FromMinutes(16));

        Assert.Equal(2, Tries());
        await h.TickAsync(TimeSpan.FromMinutes(30));
        Assert.Equal(3, Tries());
    }

    [Fact]
    public async Task Disconnect_sends_critical_events_that_were_set_aside()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var full = true;
        h.HomePort.Answer = r => full && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (503, "critical-store-full", 600) : null;
        h.Queue(Admin());
        await h.TickAsync();
        full = false;

        Assert.True((await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct)).Done);

        Assert.Equal([LogbookCatalogue.AdminChanged, LogbookCatalogue.LogbookChanged], h.HomePort.AcceptedEvents().Select(r => r.Type));
    }

    [Fact]
    public async Task An_interrupted_disconnect_is_finished_after_a_restart()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.LogbookChanged
            ? throw new InvalidOperationException("the process stops here") : null;

        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct));
        Assert.Equal(Alex.Name, (await h.StateAsync()).Pairing!.DisconnectingBy);
        h.Restart();
        h.HomePort.Requests.Clear();
        var saved = (await h.StateAsync()).Pairing!.Goodbye!;
        h.HomePort.Answer = null;
        await h.TickAsync();

        Assert.Null((await h.StateAsync()).Pairing);
        Assert.Empty(await h.OutboxAsync());
        // The same bytes, so the same id, and then the token goes.
        Assert.Equal(saved, Assert.Single(h.HomePort.AcceptedEvents()).Body);
        Assert.Equal(["POST", "DELETE"], h.HomePort.Requests.Select(r => r.Method));
        Assert.Contains(LogbookService.DisconnectedAction, await h.AuditAsync());
        Assert.DoesNotContain(LogbookService.LostAction, await h.AuditAsync());
    }

    [Fact]
    public async Task A_resumed_disconnect_counts_and_audits_an_event_HomePort_never_takes()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.LogbookChanged
            ? throw new InvalidOperationException("the process stops here") : null;
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct));
        h.Restart();
        h.HomePort.Answer = null;
        h.HomePort.Down = true;

        await h.TickAsync();

        Assert.Null((await h.StateAsync()).Pairing);
        Assert.Equal(1, (await h.StateAsync()).Losses.Alert);
        Assert.Contains(LogbookService.LostAction, await h.AuditAsync());
    }

    [Fact]
    public async Task The_disconnect_event_is_retried_with_the_same_bytes()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var limited = true;
        h.HomePort.Answer = r =>
        {
            if (!limited || r.Type != LogbookCatalogue.LogbookChanged || !r.Path.EndsWith("/events", StringComparison.Ordinal))
            {
                return null;
            }

            limited = false;
            return (429, "rate-limited", 30);
        };

        var result = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(true, 0, true), result);
        var tries = h.HomePort.Events.Where(r => r.Type == LogbookCatalogue.LogbookChanged).ToList();
        Assert.Equal(2, tries.Count);
        Assert.Equal(tries[0].Body, tries[1].Body);
    }

    [Theory]
    [InlineData(400, "invalid-envelope")]
    [InlineData(400, "too-old")]
    [InlineData(413, "too-large")]
    public async Task A_disconnect_event_refused_for_good_is_counted_and_does_not_stop_the_disconnect(int status, string code)
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.LogbookChanged
            ? (status, code, null) : null;

        var result = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(true, 1, true), result);
        Assert.Single(h.HomePort.Events, r => r.Type == LogbookCatalogue.LogbookChanged);
        Assert.Contains(LogbookService.LostAction, await h.AuditAsync());
    }

    [Fact]
    public async Task A_confirmed_disconnect_still_sends_its_event_when_the_heartbeat_is_limited()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookEnvelope.HeartbeatType
            ? (429, "rate-limited", 60) : null;

        var asked = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);
        var result = await h.Service.DisconnectAsync(confirmLoss: true, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(false, 1), asked);
        Assert.Equal(new LogbookDisconnect(true, 0, true), result);
        Assert.Single(h.HomePort.AcceptedEvents(), r => r.Type == LogbookCatalogue.LogbookChanged);
    }

    [Fact]
    public async Task Saving_the_same_address_again_keeps_a_Retry_After()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var limited = true;
        h.HomePort.Answer = r => limited && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (429, "rate-limited", 3600) : null;
        h.Queue(Admin());
        await h.TickAsync();
        limited = false;

        Assert.Null(await h.PairAsync());
        await h.TickAsync(TimeSpan.FromMinutes(2));

        Assert.Single(h.HomePort.Events, r => r.Type == LogbookCatalogue.AdminChanged);
    }

    [Fact]
    public async Task A_goodbye_whose_answer_is_lost_still_disconnects()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.LogbookChanged
            ? (504, null, null) : null;

        var result = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(true, 1, true), result);
        Assert.Null((await h.StateAsync()).Pairing);
        Assert.Contains(LogbookService.LostAction, await h.AuditAsync());
        // Backing off for about a minute.
        Assert.Equal(7, h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.LogbookChanged));
    }

    [Fact]
    public async Task A_Retry_After_ends_with_the_pairing_it_was_said_to()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (429, "rate-limited", 3600) : null;
        h.Queue(Admin());
        await h.TickAsync();
        Assert.True((await h.Service.DisconnectAsync(confirmLoss: true, Alex, Ct)).Done);
        h.HomePort.Answer = null;
        h.HomePort.State = "pending";
        await h.ApproveAsync();

        h.Queue(Admin());
        await h.TickAsync();

        Assert.Single(h.HomePort.AcceptedEvents(), r => r.Type == LogbookCatalogue.AdminChanged);
    }

    // C5 §7.5: what ends the wait depends on why the report was refused.
    [Theory]
    [InlineData(400, "too-old", true)]
    [InlineData(400, "invalid-envelope", false)]
    [InlineData(413, "too-large", false)]
    [InlineData(413, null, false)]
    public async Task Only_after_too_old_does_another_accepted_event_end_the_wait_for_a_loss_report(int status, string? code, bool ends)
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var refusing = true;
        h.HomePort.Answer = r => refusing && r.Path.EndsWith("/events", StringComparison.Ordinal)
            && r.Type != LogbookEnvelope.HeartbeatType ? (status, code, null) : null;
        h.Queue(Ordinary());
        await h.TickAsync();
        await h.TickAsync(TimeSpan.FromMinutes(1));
        Assert.Equal(1, (await h.StateAsync()).Losses.BackoffHours);
        refusing = false;
        int Reported() => h.HomePort.AcceptedEvents().Count(r => r.Type == LogbookEnvelope.DroppedType);

        // Another event and a heartbeat are accepted.
        h.Queue(Admin());
        await h.TickAsync(TimeSpan.FromMinutes(15));
        await h.TickAsync();

        Assert.Equal(ends ? 1 : 0, Reported());
        Assert.Equal(ends ? 0 : 1, (await h.StateAsync()).Losses.BackoffHours);
        await h.TickAsync(TimeSpan.FromHours(1));
        await h.TickAsync();
        Assert.Equal(1, Reported());
        // The report itself was accepted, which ends it whatever it was.
        var losses = (await h.StateAsync()).Losses;
        Assert.Equal((0, null), (losses.BackoffHours, losses.WaitBuild));
    }

    [Fact]
    public async Task An_update_of_Rigging_ends_the_wait_for_a_loss_report_and_a_restart_does_not()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var refusing = true;
        h.HomePort.Answer = r => refusing && r.Path.EndsWith("/events", StringComparison.Ordinal)
            && r.Type != LogbookEnvelope.HeartbeatType ? (400, "invalid-envelope", null) : null;
        h.Queue(Ordinary());
        await h.TickAsync();
        await h.TickAsync(TimeSpan.FromMinutes(1));
        refusing = false;

        h.Restart();
        await h.TickAsync(TimeSpan.FromMinutes(1));
        await h.TickAsync();
        Assert.DoesNotContain(h.HomePort.AcceptedEvents(), r => r.Type == LogbookEnvelope.DroppedType);

        // As if the refused report had been sent by an earlier build.
        await h.QueryAsync(async db =>
        {
            var row = await db.Settings.AsTracking().SingleAsync(s => s.Value!.Contains(LogbookQueue.Build), Ct);
            row.Value = row.Value!.Replace(LogbookQueue.Build, "an-earlier-build", StringComparison.Ordinal);
            return await db.SaveChangesAsync(Ct);
        });
        await h.TickAsync(TimeSpan.FromMinutes(1));
        await h.TickAsync();

        Assert.Single(h.HomePort.AcceptedEvents(), r => r.Type == LogbookEnvelope.DroppedType);
    }

    [Theory]
    [InlineData("two\nlines")]
    [InlineData(" padded")]
    [InlineData("padded ")]
    [InlineData("turned\u202Eround")]
    public void A_name_that_is_not_plain_text_does_not_pass_the_catalogue(string name)
    {
        var source = "rigging://" + new string('0', 32);

        Assert.Null(LogbookBuilder.Build(Admin(name), source, DateTimeOffset.UnixEpoch.AddYears(57)));
        Assert.NotNull(LogbookBuilder.Build(Admin("plain name"), source, DateTimeOffset.UnixEpoch.AddYears(57)));
    }

    [Fact]
    public async Task A_missing_key_file_is_said_to_be_missing()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        File.Delete(Assert.Single(Directory.GetFiles(h.KeyDirectory)));
        h.Queue(Admin());
        await h.TickAsync();

        await h.TickAsync(TimeSpan.FromMinutes(2));

        Assert.Contains("missing", (await h.StateAsync()).Pairing!.Problem, StringComparison.Ordinal);
        Assert.Single(await h.OutboxAsync());
    }

    [Theory]
    [InlineData("http://home.example.com/x", true)]
    [InlineData("http://homeport:8080/x", true)]
    [InlineData("https://home.example.com/x", false)]
    public void A_plain_http_call_never_goes_through_the_proxy(string address, bool direct)
    {
        var proxy = new Rigging.Web.HomePort.TlsOnlyProxy(new System.Net.WebProxy("http://192.168.1.10:3128"));

        Assert.Equal(direct, proxy.IsBypassed(new Uri(address)));
        Assert.Equal(direct, proxy.GetProxy(new Uri(address)) is null);
    }

    [Fact]
    public void A_hidden_character_does_not_smuggle_a_token_into_a_name()
    {
        var token = "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789";

        Assert.Equal("hidden", LogbookBuilder.Name(token.Insert(4, "\u200B")));
        Assert.Equal("hidden", LogbookBuilder.Name(new string('x', 50) + " " + token.Insert(4, "\u200B")));
    }

    [Fact]
    public async Task A_status_answer_with_the_held_key_resumes_a_paused_sender()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var refuse = true;
        h.HomePort.Answer = r => refuse && r.Path.EndsWith("/events", StringComparison.Ordinal) ? (400, "bad-signature", null) : null;
        h.Queue(Admin());
        await h.TickAsync();
        refuse = false;

        await h.TickAsync(TimeSpan.FromMinutes(1));

        var accepted = Assert.Single(h.HomePort.AcceptedEvents());
        // Signed again, not sent with the signature HomePort refused.
        Assert.NotEqual(h.HomePort.Events.First(r => r.Type == accepted.Type).Signature, accepted.Signature);
    }

    [Fact]
    public async Task A_time_ahead_event_is_set_aside_probed_and_released()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var ahead = true;
        h.HomePort.Answer = r => ahead && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type != LogbookEnvelope.HeartbeatType
            ? (409, "time-ahead", null) : null;
        h.Queue(Admin("one"));
        h.Queue(Admin("two"));
        await h.TickAsync();
        Assert.All(await h.OutboxAsync(), e => Assert.Equal(LogbookHold.TimeAhead, e.Hold));
        var tries = h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged);

        await h.TickAsync(TimeSpan.FromMinutes(1));
        Assert.Equal(tries, h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged));
        await h.TickAsync(TimeSpan.FromMinutes(5));
        // One probe, not the lot.
        Assert.Equal(tries + 1, h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged));

        ahead = false;
        await h.TickAsync(TimeSpan.FromMinutes(5));

        Assert.Equal(2, h.HomePort.AcceptedEvents().Count());
        Assert.Empty(await h.OutboxAsync());
    }

    [Fact]
    public async Task A_full_reserve_retries_one_critical_event_then_releases_them_all()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var full = true;
        h.HomePort.Answer = r => full && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (503, "critical-store-full", 600) : null;
        h.Queue(Admin("one"));
        h.Queue(Admin("two"));
        h.Queue(Ordinary());
        await h.TickAsync();

        // Ordinary events carry on past the held ones.
        Assert.Equal("io.rigging.test.happened.v1", Assert.Single(h.HomePort.AcceptedEvents()).Type);
        Assert.Single(h.HomePort.Events, r => r.Type == LogbookCatalogue.AdminChanged);
        await h.TickAsync(TimeSpan.FromMinutes(10));
        Assert.Equal(2, h.HomePort.Events.Count(r => r.Type == LogbookCatalogue.AdminChanged));

        full = false;
        await h.TickAsync(TimeSpan.FromMinutes(10));

        Assert.Empty(await h.OutboxAsync());
    }

    [Fact]
    public async Task Revoked_keeps_the_keys_and_the_queue_and_is_audited_once()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.State = "revoked";
        h.Queue(Admin());

        await h.TickAsync();
        await h.TickAsync(TimeSpan.FromMinutes(20));
        await h.TickAsync(TimeSpan.FromMinutes(20));

        Assert.Single(await h.OutboxAsync());
        Assert.Single(Directory.GetFiles(h.KeyDirectory));
        Assert.Single(await h.AuditAsync(), a => a == LogbookService.RevokedAction);
    }

    // ---- The queue's limits ----

    [Fact]
    public async Task A_full_queue_evicts_the_oldest_of_the_lowest_severity_and_never_a_critical_event()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        for (var i = 0; i < LogbookQueue.Capacity - 1; i++)
        {
            h.Queue(Ordinary());
        }

        h.Queue(Ordinary("warning"));
        await h.TickAsync();
        h.Queue(Ordinary("warning"));
        h.Queue(Admin());
        await h.TickAsync();

        var queued = await h.OutboxAsync();
        var state = await h.StateAsync();
        Assert.Equal(LogbookQueue.Capacity, queued.Count);
        Assert.Equal(2, state.Losses.Info);
        Assert.Equal(2, queued.Count(e => e.Severity == "warning"));
        Assert.Single(queued, e => e.Critical is not null);

        // Room again: one report is queued, with the counts.
        h.HomePort.Down = false;
        await h.TickAsync(TimeSpan.FromMinutes(6));
        await h.TickAsync(TimeSpan.FromSeconds(1));

        var report = Assert.Single(await h.OutboxAsync(), e => e.Type == LogbookEnvelope.DroppedType);
        using var body = JsonDocument.Parse(report.Body);
        Assert.Equal(2, body.RootElement.GetProperty("data").GetProperty("dropped").GetProperty("info").GetInt32());
        Assert.Equal(0, (await h.StateAsync()).Losses.Info);
    }

    [Fact]
    public async Task Critical_events_are_never_capped_and_a_pile_of_them_raises_the_alarm_once()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        for (var i = 0; i < LogbookQueue.Capacity + 5; i++)
        {
            h.Queue(Admin());
        }

        await h.TickAsync();
        await h.TickAsync(TimeSpan.FromDays(30));

        Assert.Equal(LogbookQueue.Capacity + 5, (await h.OutboxAsync()).Count);
        Assert.Single(await h.AuditAsync(), a => a == LogbookService.BacklogAction);
        var view = await h.Service.ViewAsync(Ct);
        Assert.Equal(LogbookQueue.Capacity + 5, view.CriticalOverdue);
        Assert.True(view.Unreachable);
    }

    [Fact]
    public async Task Ordinary_events_age_out_after_seven_days_and_are_reported()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Ordinary());
        h.Queue(Admin());
        await h.TickAsync();

        await h.TickAsync(TimeSpan.FromDays(7) + TimeSpan.FromMinutes(1));

        var queued = await h.OutboxAsync();
        Assert.Equal([LogbookCatalogue.AdminChanged, LogbookEnvelope.DroppedType], queued.Select(e => e.Type));
    }

    [Fact]
    public async Task A_refused_loss_report_waits_an_hour_then_twice_as_long()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        // As with a slow clock: heartbeats are refused too, so nothing resets the wait.
        h.HomePort.Answer = r => r.Path.EndsWith("/events", StringComparison.Ordinal) ? (400, "too-old", null) : null;
        h.Queue(Ordinary());
        await h.TickAsync();
        await h.TickAsync(TimeSpan.FromSeconds(5));
        int Reports() => h.HomePort.Events.Count(r => r.Type == LogbookEnvelope.DroppedType);
        Assert.Equal(1, Reports());

        await h.TickAsync(TimeSpan.FromMinutes(59));
        Assert.Equal(1, Reports());
        await h.TickAsync(TimeSpan.FromMinutes(2));
        Assert.Equal(2, Reports());
        await h.TickAsync(TimeSpan.FromMinutes(61));
        Assert.Equal(2, Reports());
        await h.TickAsync(TimeSpan.FromMinutes(60));
        Assert.Equal(3, Reports());

        // The counts survived every refusal.
        var state = await h.StateAsync();
        var held = (await h.OutboxAsync()).Count(e => e.Type == LogbookEnvelope.DroppedType);
        Assert.Equal(1, state.Losses.Info + held);
    }

    // ---- The outbox clock (issue #54) ----

    [Fact]
    public async Task A_wall_clock_jump_neither_ages_out_nor_keeps_events()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Ordinary());
        await h.TickAsync();

        h.Time.Jump(TimeSpan.FromDays(30));
        await h.TickAsync(TimeSpan.FromMinutes(1));
        Assert.Single(await h.OutboxAsync(), e => e.Type == "io.rigging.test.happened.v1");

        h.Time.Jump(TimeSpan.FromDays(-400));
        await h.TickAsync(TimeSpan.FromDays(7) + TimeSpan.FromMinutes(1));
        Assert.DoesNotContain(await h.OutboxAsync(), e => e.Type == "io.rigging.test.happened.v1");
    }

    [Theory]
    [InlineData(30 * 24 * 3600, 3600)]
    [InlineData(-30 * 24 * 3600, 0)]
    [InlineData(600, 600)]
    public async Task A_restart_counts_the_gap_but_no_more_than_an_hour_and_never_backwards(int gapSeconds, int counted)
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var before = (await h.StateAsync()).Clock;

        h.Time.Jump(TimeSpan.FromSeconds(gapSeconds));
        h.Restart();
        await h.TickAsync();

        Assert.Equal(before + counted, (await h.StateAsync()).Clock, 1.0);
    }

    [Fact]
    public async Task The_clock_never_restarts_below_a_queued_event()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Ordinary());
        await h.TickAsync(TimeSpan.FromHours(2));
        // As after a crash that lost the last saved reading.
        await h.QueryAsync(async db =>
        {
            var state = await LogbookState.LoadAsync(db, Ct);
            state.Clock = 0;
            await state.PutAsync(db, Ct);
            return await db.SaveChangesAsync(Ct);
        });

        h.Restart();
        await h.TickAsync();

        Assert.True((await h.StateAsync()).Clock >= (await h.OutboxAsync()).Max(e => e.EnqueuedAt));
    }

    // ---- Disconnect ----

    [Fact]
    public async Task Disconnect_says_goodbye_revokes_the_token_and_deletes_everything()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.Queue(Admin());

        var result = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(true, 0, TokenRevoked: true), result);
        Assert.Equal([LogbookCatalogue.AdminChanged, LogbookCatalogue.LogbookChanged], h.HomePort.AcceptedEvents().Select(r => r.Type));
        Assert.Equal("disconnected", h.HomePort.AcceptedEvents().Last().Json.GetProperty("data").GetProperty("change").GetString());
        Assert.Equal("DELETE", h.HomePort.Requests[^1].Method);
        Assert.Null((await h.StateAsync()).Pairing);
        Assert.Empty(Directory.GetFiles(h.KeyDirectory));
        Assert.Null(await h.QueryAsync(db => db.Settings.Where(s => s.Key == LogbookService.TokenKey).Select(s => s.ProtectedValue).SingleAsync(Ct)));
        Assert.Contains(LogbookService.DisconnectedAction, await h.AuditAsync());
    }

    [Fact]
    public async Task Disconnect_asks_before_losing_important_events_and_counts_them()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Admin());

        var asked = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        // The disconnect event itself is one of the two, and none is queued for a pairing that goes on.
        Assert.Equal(new LogbookDisconnect(false, 2), asked);
        Assert.DoesNotContain(h.HomePort.Events, r => r.Type == LogbookCatalogue.LogbookChanged);
        Assert.NotNull((await h.StateAsync()).Pairing);
        Assert.Equal(LogbookCatalogue.AdminChanged, Assert.Single(await h.OutboxAsync()).Type);

        var done = await h.Service.DisconnectAsync(confirmLoss: true, Alex, Ct);

        Assert.True(done.Done);
        Assert.False(done.TokenRevoked);
        Assert.Empty(await h.OutboxAsync());
        Assert.Equal(2, (await h.StateAsync()).Losses.Alert);
        Assert.Contains(LogbookService.LostAction, await h.AuditAsync());
    }

    [Fact]
    public async Task HomePort_never_hears_of_a_disconnect_that_does_not_happen()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var ahead = true;
        h.HomePort.Answer = r => ahead && r.Path.EndsWith("/events", StringComparison.Ordinal) && r.Type == LogbookCatalogue.AdminChanged
            ? (409, "time-ahead", null) : null;
        h.Queue(Admin());
        await h.TickAsync();

        var asked = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(false, 1), asked);
        Assert.DoesNotContain(h.HomePort.Events, r => r.Type == LogbookCatalogue.LogbookChanged);

        // The clock is right again: the set-aside event is tried, and the goodbye follows it.
        ahead = false;
        Assert.True((await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct)).Done);
        Assert.Equal([LogbookCatalogue.AdminChanged, LogbookCatalogue.LogbookChanged], h.HomePort.AcceptedEvents().Select(r => r.Type));
    }

    [Fact]
    public async Task A_goodbye_HomePort_does_not_take_is_removed()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;

        var asked = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal(new LogbookDisconnect(false, 1), asked);
        Assert.Empty(await h.OutboxAsync());
        Assert.NotNull((await h.StateAsync()).Pairing);
    }

    [Fact]
    public async Task A_cancelled_disconnect_leaves_no_goodbye_behind()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Admin());
        await h.TickAsync();
        h.HomePort.Down = false;
        using var cancel = new CancellationTokenSource();
        h.HomePort.Answer = r =>
        {
            cancel.Cancel();
            return null;
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => h.Service.DisconnectAsync(confirmLoss: false, Alex, cancel.Token));

        Assert.DoesNotContain(await h.OutboxAsync(), e => e.Type == LogbookCatalogue.LogbookChanged);
        Assert.NotNull((await h.StateAsync()).Pairing);
    }

    [Fact]
    public async Task A_failing_producer_does_not_stop_a_disconnect()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.Producer.Fails = true;

        // What couldn't be read might hold critical events, so it asks first.
        var asked = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.Equal((false, 1), (asked.Done, asked.Unsent));
        Assert.True((await h.Service.DisconnectAsync(confirmLoss: true, Alex, Ct)).Done);
    }

    [Fact]
    public async Task Disconnect_before_approval_sends_no_goodbye()
    {
        await using var h = await CreateAsync();
        Assert.Null(await h.PairAsync());
        await h.TickAsync();

        var result = await h.Service.DisconnectAsync(confirmLoss: false, Alex, Ct);

        Assert.True(result.Done);
        Assert.Empty(h.HomePort.Events);
    }

    [Fact]
    public async Task Pairing_again_makes_a_new_key_keeps_the_queue_and_resigns_it()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var oldKey = (await h.StateAsync()).Pairing!.KeyId;
        h.HomePort.Down = true;
        h.Queue(Admin());
        await h.TickAsync();

        Assert.Null(await h.PairAsync("example-events-token-9876543210"));

        var pairing = (await h.StateAsync()).Pairing!;
        Assert.NotEqual(oldKey, pairing.KeyId);
        Assert.Equal(2, Directory.GetFiles(h.KeyDirectory).Length);
        Assert.Single(await h.OutboxAsync());

        h.HomePort.Down = false;
        h.HomePort.AnyToken = true;
        h.HomePort.State = "pending";
        await h.TickAsync();
        h.HomePort.State = "approved";
        await h.TickAsync(TimeSpan.FromMinutes(1));

        Assert.Single(h.HomePort.AcceptedEvents(), r => r.Type == LogbookCatalogue.AdminChanged);
        // The old keys go once the new pairing is approved.
        Assert.Single(Directory.GetFiles(h.KeyDirectory));
    }

    [Fact]
    public async Task A_rigging_that_never_paired_writes_nothing()
    {
        await using var h = await CreateAsync();
        h.Queue(Admin());

        await h.TickAsync();
        await h.TickAsync(TimeSpan.FromHours(1));

        Assert.Empty(await h.QueryAsync(db => db.Settings.ToListAsync(Ct)));
        Assert.Empty(h.HomePort.Requests);
    }

    [Fact]
    public async Task A_failing_producer_does_not_stop_what_is_queued()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        h.HomePort.Down = true;
        h.Queue(Admin());
        await h.TickAsync();
        h.HomePort.Down = false;
        h.Producer.Fails = true;

        await h.TickAsync(TimeSpan.FromMinutes(6));

        Assert.Single(h.HomePort.AcceptedEvents());
    }

    [Fact]
    public async Task A_status_answer_naming_an_earlier_pairings_key_deletes_nothing()
    {
        await using var h = await CreateAsync();
        await h.ApproveAsync();
        var earlier = (await h.StateAsync()).Pairing!.KeyId;
        Assert.Null(await h.PairAsync("example-events-token-9876543210"));
        h.HomePort.AnyToken = true;
        h.HomePort.State = "pending";
        await h.TickAsync();
        h.HomePort.State = "approved";
        h.HomePort.StatusKeyId = earlier;

        await h.TickAsync(TimeSpan.FromMinutes(1));

        Assert.Equal(2, Directory.GetFiles(h.KeyDirectory).Length);
        Assert.Equal(LogbookPause.Key, (await h.StateAsync()).Pairing!.Pause);
    }

    // ---- Nothing secret ----

    [Fact]
    public async Task No_token_or_key_is_in_anything_sent_stored_or_audited()
    {
        await using var h = await CreateAsync();
        Assert.Null(await h.PairAsync());
        await h.TickAsync();
        var keyFile = Assert.Single(Directory.GetFiles(h.KeyDirectory));
        var privateKey = Convert.ToBase64String(await File.ReadAllBytesAsync(keyFile, Ct));
        h.Queue(Admin());
        h.HomePort.State = "approved";
        await h.TickAsync(TimeSpan.FromMinutes(1));

        var sent = string.Join('\n', h.HomePort.Requests.Select(r => Encoding.UTF8.GetString(r.Body)));
        var stored = await h.QueryAsync(async db =>
            string.Join('\n', (await db.Settings.AsNoTracking().ToListAsync(Ct)).Select(s => s.Value + "|" + s.ProtectedValue))
            + string.Join('\n', (await db.Audit.AsNoTracking().ToListAsync(Ct)).Select(a => a.Details)));

        foreach (var text in new[] { sent, stored })
        {
            Assert.DoesNotContain(FakeHomePort.Token, text, StringComparison.Ordinal);
            Assert.DoesNotContain(privateKey[..40], text, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("web", "web")]
    [InlineData("  web\u202E\u0000app \n", "webapp")]
    [InlineData("\u200B", "unknown")]
    [InlineData(null, "unknown")]
    [InlineData("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "hidden")]
    public void Names_are_plain_short_and_never_credentials(string? name, string expected) =>
        Assert.Equal(expected, LogbookBuilder.Name(name));

    // Not an InlineData case: test data can't carry a lone surrogate.
    [Fact]
    public void A_lone_surrogate_in_a_name_becomes_the_replacement_character() =>
        Assert.Equal("\uFFFDx", LogbookBuilder.Name("\uD800x"));

    [Fact]
    public void A_name_is_cut_at_64_code_points_without_splitting_one()
    {
        var name = LogbookBuilder.Name(new string('a', 63) + "\U0001F600 tail");

        Assert.Equal(new string('a', 63) + "\U0001F600", name);
    }

    [Fact]
    public void A_draft_that_would_break_the_catalogue_is_not_built()
    {
        var source = "rigging://" + new string('0', 32);

        Assert.NotNull(LogbookBuilder.Build(Admin(), source, DateTimeOffset.UnixEpoch));
        // An extra member, such as one that could hold a secret, isn't part of the type.
        var extra = Admin() with { Data = [.. Admin().Data, ("token", "x")] };
        Assert.Null(LogbookBuilder.Build(extra, source, DateTimeOffset.UnixEpoch));
    }
}
