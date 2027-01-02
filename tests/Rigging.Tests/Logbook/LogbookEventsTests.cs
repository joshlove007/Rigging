using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Alerts;
using Rigging.Web.Apps;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Framing;
using Rigging.Web.Hosting;
using Rigging.Web.Logbook;
using Rigging.Web.Settings;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Logbook;

/// <summary>What Rigging records becomes its A and B events (docs/design-events.md §4), through the running app.</summary>
public sealed class LogbookEventsTests
{
    private const string ReadToken = "example-homeport-read-token";
    private const string WebhookUrl = "https://hooks.example.com/services/T000/B000/secret-path-token";
    private const string WebhookSecret = "a-signing-secret-of-enough-length";
    private const string Topic = "rigging-alerts-example-topic";

    // Alerts go nowhere: these tests are about the events.
    private sealed class Nowhere : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
    }

    private static (WebApplicationFactory<Program> App, FakeHomePort HomePort) Start(RiggingFactory factory)
    {
        var homeport = new FakeHomePort();
        var app = AgentTestHost.Create(factory).WithWebHostBuilder(b => b.ConfigureTestServices(services =>
        {
            services.AddSingleton(new LogbookTiming(System.Threading.Timeout.InfiniteTimeSpan));
            services.AddHttpClient(LogbookClient.HttpName).ConfigurePrimaryHttpMessageHandler(() => homeport);
            services.AddSingleton(new AlertNetwork(_ => new Nowhere()));
            services.AddSingleton(new AlertRetry([TimeSpan.Zero]));
        }));
        _ = app.Services;
        return (app, homeport);
    }

    private static LogbookService Service(WebApplicationFactory<Program> app) => app.Services.GetRequiredService<LogbookService>();

    private static Task<string?> PairAsync(WebApplicationFactory<Program> app) => Service(app).PairAsync(
        "https://home.example.com", FakeHomePort.Token, ReadToken, new Uri("https://rigging.example.com"), new Actor("admin alex"), Ct);

    // Paired and approved, with the producer's first look (which only notes how things are) done.
    private static async Task ConnectAsync(WebApplicationFactory<Program> app, FakeHomePort homeport)
    {
        Assert.Null(await PairAsync(app));
        await Service(app).TickAsync(Ct);
        homeport.State = "approved";
        // Saving the same token again restarts the schedule, so the status is read at once.
        Assert.Null(await PairAsync(app));
        await Service(app).TickAsync(Ct);
    }

    private static List<JsonElement> Events(FakeHomePort homeport, string type) =>
        [.. homeport.AcceptedEvents().Select(r => r.Json).Where(e => e.GetProperty("type").GetString() == type)];

    private static string Data(JsonElement e, string name) => e.GetProperty("data").GetProperty(name).GetString()!;

    private static object? Value(LogbookDraft draft, string name) => draft.Data.FirstOrDefault(d => d.Name == name).Value;

    [Fact]
    public async Task Changes_made_in_Rigging_reach_HomePort_without_any_secret()
    {
        await using var factory = new RiggingFactory();
        var (app, homeport) = Start(factory);
        await using var _ = app;
        var (admin, secret) = await CreateAdminAsync(app, "sam");
        await ConnectAsync(app, homeport);

        // A host paired and removed, HomePort's token, a sign-in with a password, and alert channels, each by its own code.
        var code = await AgentTestHost.NewCodeAsync(app);
        using (var paired = await AgentTestHost.PairAsync(app.CreateClient(), AgentTestHost.NewRequest(code.Code)))
        {
            paired.EnsureSuccessStatusCode();
        }

        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.SingleAsync(Ct));
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var protection = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>();
            await HomePortSettings.SetUrlAsync(db, "https://home.example.com", "admin sam", null, Ct);
            await HomePortSettings.SetTokenAsync(db, protection, ReadToken, "admin sam", null, Ct);
            Assert.True(await scope.ServiceProvider.GetRequiredService<Hosts>().RemoveAsync(db, admin.Id, host.Id, null, Ct));
        }

        Assert.Null(await app.Services.GetRequiredService<AlertSettingsStore>().SaveAsync(
            new AlertSettings { Webhook = new() { Enabled = true }, Ntfy = new() { Enabled = true, Server = "https://ntfy.example.com" } },
            new AlertSecretsInput { WebhookUrl = WebhookUrl, WebhookSecret = WebhookSecret, NtfyTopic = Topic, NtfyToken = "tk_example" },
            "admin sam", null, Ct));

        using (var client = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false }))
        using (var signedIn = await SignInAsync(client, "sam", secret))
        {
            Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        }

        await Service(app).TickAsync(Ct);

        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => db.LogbookOutbox.Select(e => e.Type).ToListAsync(Ct)));
        Assert.Single(Events(homeport, LogbookCatalogue.LogbookChanged), e => Data(e, "change") == "approved");
        var pairedEvent = Assert.Single(Events(homeport, LogbookCatalogue.HostPaired));
        Assert.Equal((host.Id, "nas", host.Fingerprint, "/hosts/" + host.Id),
            (Data(pairedEvent, "hostId"), Data(pairedEvent, "hostName"), Data(pairedEvent, "fingerprint"), Data(pairedEvent, "link")));
        Assert.Equal("sam", Data(Assert.Single(Events(homeport, LogbookCatalogue.HostRemoved)), "by"));
        var homePortChanges = Events(homeport, LogbookCatalogue.HomePortChanged).Select(e => (Data(e, "what"), Data(e, "change"))).ToList();
        Assert.Contains(("events-token", "added"), homePortChanges);
        Assert.Contains(("url", "changed"), homePortChanges);
        Assert.Contains(("read-token", "changed"), homePortChanges);
        Assert.Equal([("push", "added"), ("webhook", "added")], Events(homeport, LogbookCatalogue.ChannelChanged)
            .Select(e => (Data(e, "channel"), Data(e, "change"))).Order());
        var breakGlass = Assert.Single(Events(homeport, LogbookCatalogue.BreakGlassUsed));
        Assert.Equal(("local-admin", "sam"), (Data(breakGlass, "kind"), Data(breakGlass, "admin")));

        var everything = string.Join('\n', homeport.Requests.Select(r => Encoding.UTF8.GetString(r.Body)));
        foreach (var hidden in new[] { FakeHomePort.Token, ReadToken, "secret-path-token", "hooks.example.com", WebhookSecret, Topic, "tk_example",
            "ntfy.example.com", Password, code.Code, code.Code.Replace("-", "", StringComparison.Ordinal) })
        {
            Assert.DoesNotContain(hidden, everything, StringComparison.OrdinalIgnoreCase);
        }

        // Nothing is queued twice.
        var sent = homeport.AcceptedEvents().Count();
        await Service(app).TickAsync(Ct);
        Assert.Equal(sent, homeport.AcceptedEvents().Count());
    }

    private const string HostId = "0123456789abcdef0123";
    private const string OnHost = $"agent nas ({HostId})";

    private static readonly (string Actor, string Action, string? Details, string Type, string Change)[] Mapped =
    [
        ("admin alex", "admin.created", "admin sam", LogbookCatalogue.AdminChanged, "created"),
        ("system", "admin.jit-created", "admin sam from entra (active)", LogbookCatalogue.AdminChanged, "created"),
        ("system (admin command)", "admin.approved", "admin sam", LogbookCatalogue.AdminChanged, "jit-approved"),
        ("system (admin command)", "admin.approved", "admin sam, new enrollment code", LogbookCatalogue.AdminChanged, "link-replaced"),
        ("admin alex", "admin.enabled", "admin sam", LogbookCatalogue.AdminChanged, "re-enabled"),
        ("admin alex", "admin.disabled", "admin sam", LogbookCatalogue.AdminChanged, "disabled"),
        ("system", "admin.linked", "admin sam to entra subject abc123 at sign-in", LogbookCatalogue.AdminChanged, "link-replaced"),
        ("anonymous", "admin.password.reset", "admin sam, by email link", LogbookCatalogue.AdminChanged, "link-replaced"),
        ("system (admin command)", "admin.totp.reset", "admin sam", LogbookCatalogue.AdminChanged, "link-replaced"),
        ("system (admin command)", "admin.linked", "admin sam (new account) to entra subject abc123", LogbookCatalogue.AdminChanged, "created"),
        ("system (admin command)", "admin.linked", "admin sam to entra subject abc (new account)", LogbookCatalogue.AdminChanged, "link-replaced"),
        ("system (admin command)", "admin.unlinked", "admin sam from entra", LogbookCatalogue.AdminChanged, "link-replaced"),
        ("system (admin command)", "admin.unlinked", "admin sam from entra, deprovisioned", LogbookCatalogue.AdminChanged, "deprovisioned"),
        ("admin sam", "admin.signin", "password", LogbookCatalogue.BreakGlassUsed, ""),
        ("system", "admin.recheck.ended", "admin sam: the provider no longer grants access", LogbookCatalogue.AdminChanged, "deprovisioned"),
        ("system (admin command)", "signin.sso.disabled", null, LogbookCatalogue.ProviderChanged, "sso-off"),
        ("system (admin command)", "signin.sso.enabled", null, LogbookCatalogue.ProviderChanged, "sso-on"),
        ("admin alex", "settings.signin.provider", "entra: added, on, new client secret", LogbookCatalogue.ProviderChanged, "added"),
        ("admin alex", "settings.signin.provider", "entra: saved, off", LogbookCatalogue.ProviderChanged, "changed"),
        ("admin alex", "settings.signin.provider", "entra: deleted", LogbookCatalogue.ProviderChanged, "removed"),
        ("admin alex", "settings.signin.certificate", "entra: new certificate 0011AABB", LogbookCatalogue.ProviderChanged, "changed"),
        ("admin alex", "settings.signin.ldap", "saved, on", LogbookCatalogue.ProviderChanged, "changed"),
        ("admin alex", "settings.signin.local", "anything", LogbookCatalogue.ProviderChanged, "changed"),
        ("admin alex", "settings.signin.auto", "off", LogbookCatalogue.ProviderChanged, "changed"),
        ("system", "settings.signin.imported", "entra", LogbookCatalogue.ProviderChanged, "added"),
        ("admin alex", "settings.dns", "zone example.com", LogbookCatalogue.DnsChanged, "changed"),
        ("admin alex", "connections.save", $"duckdns \"DuckDNS\", token replaced on {OnHost}", LogbookCatalogue.DnsChanged, "changed"),
        ("admin alex", "connections.delete", $"azure-dns on {OnHost}", LogbookCatalogue.DnsChanged, "removed"),
        ("admin alex", "connections.delete", $"duckdns-a1b2c3 on {OnHost}", LogbookCatalogue.DnsChanged, "removed"),
        ("admin alex", "stack.settings", $"{OnHost}: writes-on : done", LogbookCatalogue.DockerChanged, "enabled"),
        ("admin alex", "stack.settings", $"{OnHost}: writes-off : done", LogbookCatalogue.DockerChanged, "disabled"),
        ("admin alex", "stack.settings", $"{OnHost}: add-folder /path/to/docker: done", LogbookCatalogue.DockerChanged, "changed"),
        ("admin alex", "stack.settings", $"{OnHost}: remove-protected example/app: done", LogbookCatalogue.PolicyChanged, ""),
        ("admin alex", "settings.hosting.frame-ancestor.added", "https://home.example.com may show Rigging in a frame", LogbookCatalogue.FramingChanged, "added"),
        ("admin alex", "settings.hosting.frame-ancestor.removed", "x", LogbookCatalogue.FramingChanged, "removed"),
        ("admin alex", "settings.hosting.full-app.on", "x", LogbookCatalogue.FramingChanged, "changed"),
        ("admin alex", "dock.paired", "https://home.example.com paired", LogbookCatalogue.DockChanged, "paired"),
        ("admin alex", "dock.unpaired", "x", LogbookCatalogue.DockChanged, "unpaired"),
        ("admin alex", "settings.portal", "Office at https://home.example.com, address kept, token replaced", LogbookCatalogue.HomePortChanged, "changed"),
        ("admin alex", "settings.portal.removed", "homeport-a1b2c3", LogbookCatalogue.HomePortChanged, "removed"),
        ("admin alex", "settings.homeport.url", "cleared", LogbookCatalogue.HomePortChanged, "removed"),
        ("admin alex", "settings.homeport.token", "removed", LogbookCatalogue.HomePortChanged, "removed"),
        ("system (Logbook)", "logbook.revoked", "key AAAAAAAAAAAAAAAAAAAAAA", LogbookCatalogue.LogbookChanged, "revoked"),
        ("admin alex", "settings.confirm.weakened", "from on, every 8 hours to off; weaker: confirm-its-you on to off", LogbookEnvelope.WeakenedType, ""),
        ("admin alex", "settings.hosting.trusted-proxy.added", "client addresses forwarded by 172.18.0.2/32 are believed", LogbookEnvelope.WeakenedType, ""),
    ];

    private static AuditEntry Entry(string actor, string action, string? details) =>
        new() { At = DateTimeOffset.UtcNow, Actor = actor, Action = action, Details = details, Address = "192.168.1.10" };

    [Fact]
    public async Task Every_mapped_entry_makes_a_valid_event()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        await producer.ReadAsync(db, after, Ct);
        db.Audit.AddRange(Mapped.Select(e => Entry(e.Actor, e.Action, e.Details)));
        // Entries that aren't A or B events.
        db.Audit.AddRange(
            Entry("admin alex", "admin.signin.failed", "x"),
            Entry("admin alex", "admin.signin", "oidc, Rigging's two-factor code"),
            Entry("admin alex", "connections.save", $"caddy \"Caddy\" on {OnHost}"),
            Entry("admin alex", "connections.save.refused", OnHost),
            Entry("admin alex", "stack.settings", $"{OnHost}: cancel writes-on : done"),
            Entry("admin alex", "logbook.token", "saved again"),
            Entry("admin alex", "stack.settings", $"{OnHost}: writes-on : refused"),
            Entry("admin alex", "proxy.rule.saved", "x"),
            Entry("admin alex", "settings.signin.page", "x"),
            Entry("admin alex", "alerts.settings", "x"));
        await db.SaveChangesAsync(Ct);

        var batch = await producer.ReadAsync(db, after, Ct);

        Assert.Equal(await db.Audit.MaxAsync(a => a.Id, Ct), batch.Checkpoint);
        Assert.Equal(Mapped.Select(e => (e.Type, e.Change)),
            batch.Events.Select(e => (e.Draft.Type, Value(e.Draft, "change") as string ?? Value(e.Draft, "writePath") as string ?? "")));
        var source = "rigging://" + new string('0', 32);
        foreach (var (draft, at) in batch.Events)
        {
            Assert.True(LogbookBuilder.Build(draft, source, at) is not null, $"{draft.Type}: {string.Join(", ", draft.Data)}");
        }

        // "by" is only there when someone signed in did it.
        Assert.Null(Value(batch.Events.Single(e => Value(e.Draft, "change") as string == "jit-approved").Draft, "by"));
        Assert.Equal("192.168.1.10", Value(batch.Events.Single(e => e.Draft.Type == LogbookCatalogue.BreakGlassUsed).Draft, "client"));
    }

    [Theory]
    [InlineData("/path/to/docker")]
    [InlineData("/path/to/docker (cancel)")]
    [InlineData("/path/to/(cancel): done")]
    [InlineData("/path/to/docker: refused")]
    public async Task A_host_setting_is_read_whatever_its_value_says(string folder)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;

        var drafts = await DraftsAsync(app, ("stack.settings", $"{OnHost}: add-folder {folder}: done"),
            ("stack.settings", $"{OnHost}: cancel add-folder {folder}: done"), ("stack.settings", $"{OnHost}: add-folder {folder}: refused"));

        Assert.Equal(LogbookCatalogue.DockerChanged, Assert.Single(drafts).Type);
    }

    // Through the real call, to a scripted agent.
    [Theory]
    [InlineData(AgentOps.StackSettings, "offline", "refused", 0)]
    [InlineData(AgentOps.StackSettings, "busy", "refused", 0)]
    [InlineData(AgentOps.StackSettings, "hangs-up", "not confirmed", 1)]
    [InlineData(AgentOps.StackSettings, "page-closed", "not confirmed", 1)]
    [InlineData(AgentOps.StackSettings, "restarted", "not confirmed", 1)]
    [InlineData(AgentOps.StackAdopt, "offline", "refused", 0)]
    [InlineData(AgentOps.StackAdopt, "hangs-up", "not confirmed", 0)]
    [InlineData(AgentOps.StackRestart, "busy", "refused", 0)]
    [InlineData(AgentOps.StackRestart, "page-closed", "not confirmed", 0)]
    [InlineData(AgentOps.StackRestart, "restarted", "not confirmed", 0)]
    public async Task A_host_change_records_its_outcome(string op, string how, string outcome, int events)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var page = CancellationTokenSource.CreateLinkedTokenSource(patience.Token);
        using var agent = SigningKey.Create();
        Assert.True(PeerKey.TryImport(agent.PublicKey, out var peer));
        using var ownedPeer = peer;
        var connections = app.Services.GetRequiredService<AgentConnections>();
        using var socket = new ScriptedWebSocket();
        var session = Task.FromResult(true);
        if (how != "offline")
        {
            session = connections.RunAsync(HostId, "key", socket, peer!, patience.Token);
            while (!connections.IsConnected(HostId))
            {
                await Task.Delay(10, patience.Token);
            }
        }

        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        await producer.ReadAsync(db, after, Ct);
        await db.SaveChangesAsync(Ct);

        var stacks = app.Services.GetRequiredService<StacksService>();
        var actor = new Actor("admin alex");
        var call = op switch
        {
            AgentOps.StackSettings => stacks.SettingsAsync(HostId, new StackSettingsArgs(StackSettingKinds.WritesOff), actor, null, page.Token),
            AgentOps.StackAdopt => stacks.RunAsync(HostId, "blog", adopt: true, "0123456789", actor, page.Token),
            _ => stacks.RunActionAsync(HostId, op, "blog", "0123456789", actor, null, page.Token),
        };
        string? asked = null;
        if (how != "offline")
        {
            // Rigging sends other requests of its own to a host that just connected.
            while ((asked = socket.Sent.ToArray().FirstOrDefault(m => m.Contains($"\"op\":\"{op}\"", StringComparison.Ordinal))) is null)
            {
                await Task.Delay(10, patience.Token);
            }
        }

        if (how == "restarted")
        {
            // As the next start would find it: Rigging stopped while it was still waiting.
            await stacks.SettleOpenChangesAsync(patience.Token);
            await page.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
            socket.Hangup();
        }
        else if (how == "page-closed")
        {
            await page.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
            socket.Hangup();
        }
        else
        {
            if (how == "busy")
            {
                var request = ChannelMessages.TryParse(Encoding.UTF8.GetBytes(asked!))!;
                socket.Deliver(ChannelMessages.Serialize(ChannelMessages.Create(agent, HostId, ChannelKinds.Response,
                    request.Id, request.Op, new ChannelResponse(false, Error: ChannelErrors.Busy), DateTimeOffset.UtcNow)));
            }
            else
            {
                socket.Hangup();
            }

            Assert.False((await call).Ok);
            socket.Hangup();
        }

        await session.WaitAsync(patience.Token);
        var entry = await db.Audit.AsNoTracking().SingleAsync(a => a.Action == op, Ct);
        Assert.Equal("admin alex", entry.Actor);
        Assert.EndsWith(": " + outcome, entry.Details, StringComparison.Ordinal);
        Assert.False(await db.Settings.AsNoTracking().AnyAsync(s => s.Key.StartsWith("audit.open."), Ct));
        Assert.Equal(events, (await producer.ReadAsync(db, after, Ct)).Events.Count(e => e.Draft.Type == LogbookCatalogue.DockerChanged));
    }

    // The job a start, stop, restart or remove runs on the host.
    [Theory]
    [InlineData("waited", "succeeded. Done.")]
    [InlineData("page-closed", "succeeded. Done.")]
    [InlineData("restarted", "not confirmed")]
    [InlineData("gave-up", "not confirmed")]
    public async Task A_started_job_records_how_it_ended(string how, string outcome)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        using var patience = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var page = CancellationTokenSource.CreateLinkedTokenSource(patience.Token);
        using var agent = SigningKey.Create();
        Assert.True(PeerKey.TryImport(agent.PublicKey, out var peer));
        using var ownedPeer = peer;
        var connections = app.Services.GetRequiredService<AgentConnections>();
        using var socket = new ScriptedWebSocket();
        var session = connections.RunAsync(HostId, "key", socket, peer!, patience.Token);
        while (!connections.IsConnected(HostId))
        {
            await Task.Delay(10, patience.Token);
        }

        var stacks = app.Services.GetRequiredService<StacksService>();
        stacks.PollEvery = TimeSpan.FromMilliseconds(20);
        if (how == "gave-up")
        {
            stacks.FollowFor = TimeSpan.FromMilliseconds(500);
        }

        var call = stacks.RunActionAsync(HostId, AgentOps.StackRestart, "blog", "0123456789", new Actor("admin alex"), null, page.Token);

        async Task AnswerAsync<T>(string op, T result)
        {
            string? asked;
            while ((asked = socket.Sent.ToArray().FirstOrDefault(m => m.Contains($"\"op\":\"{op}\"", StringComparison.Ordinal))) is null)
            {
                await Task.Delay(10, patience.Token);
            }

            var request = ChannelMessages.TryParse(Encoding.UTF8.GetBytes(asked))!;
            socket.Deliver(ChannelMessages.Serialize(ChannelMessages.Create(agent, HostId, ChannelKinds.Response, request.Id, request.Op,
                new ChannelResponse(true, JsonSerializer.SerializeToElement(result, RiggingJson.Options)), DateTimeOffset.UtcNow)));
        }

        await AnswerAsync(AgentOps.StackRestart, new StackReply(true, "Restarting.", Job: "job-1"));
        while (!socket.Sent.ToArray().Any(m => m.Contains($"\"op\":\"{AgentOps.JobStatus}\"", StringComparison.Ordinal)))
        {
            await Task.Delay(10, patience.Token);
        }

        if (how == "restarted")
        {
            // As the next start would find it: Rigging stopped while the job ran.
            await stacks.SettleOpenChangesAsync(patience.Token);
        }

        if (how is "page-closed" or "restarted")
        {
            await page.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => call);
        }

        var last = new JobResult("job-1", JobStates.Succeeded, "Done.");
        if (how == "gave-up")
        {
            // Still running once Rigging has followed it as long as it does.
            await Task.Delay(700, patience.Token);
            last = new JobResult("job-1", JobStates.Running);
        }

        await AnswerAsync(AgentOps.JobStatus, last);
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        while (await db.Settings.AsNoTracking().AnyAsync(s => s.Key.StartsWith("audit.open."), patience.Token))
        {
            await Task.Delay(10, patience.Token);
        }

        // Nothing answers the inventory read that follows, so the connection ends.
        socket.Hangup();
        if (how is "waited" or "gave-up")
        {
            Assert.Equal(how == "waited", (await call).Ok);
        }

        await session.WaitAsync(patience.Token);
        Assert.EndsWith(": started", (await db.Audit.AsNoTracking().SingleAsync(a => a.Action == AgentOps.StackRestart, Ct)).Details, StringComparison.Ordinal);
        var result = await db.Audit.AsNoTracking().SingleAsync(a => a.Action == AgentOps.StackRestart + ".result", Ct);
        Assert.Equal("admin alex", result.Actor);
        Assert.EndsWith("blog, plan 01234567: " + outcome, result.Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_click_the_frame_guard_refuses_records_no_change()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var stacks = app.Services.GetRequiredService<StacksService>();
        FramedSubmit.Enter(new FramedSubmits(null!, TimeProvider.System));
        try
        {
            await Assert.ThrowsAsync<FramedSubmitRefusedException>(() =>
                stacks.SettingsAsync(HostId, new StackSettingsArgs(StackSettingKinds.WritesOff), new Actor("admin alex"), null, Ct));
        }
        finally
        {
            FramedSubmit.Leave();
        }

        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        Assert.False(await db.Audit.AsNoTracking().AnyAsync(a => a.Action == AgentOps.StackSettings, Ct));
        Assert.False(await db.Settings.AsNoTracking().AnyAsync(s => s.Key.StartsWith("audit.open."), Ct));
    }

    [Theory]
    [InlineData("Office at https://home.example.com", "url changed")]
    [InlineData("Office at https://home.example.com, token replaced", "url changed, read-token changed")]
    [InlineData("Office at https://home.example.com, address kept, token replaced", "read-token changed")]
    [InlineData("Office at https://home.example.com, address kept, token removed", "read-token removed")]
    [InlineData("Office at https://home.example.com, address kept", "")]
    [InlineData("a, token replaced, address kept at https://home.example.com", "url changed")]
    public async Task A_portal_save_says_only_what_changed(string details, string changes)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;

        var drafts = await DraftsAsync(app, ("settings.portal", details));

        Assert.Equal(changes, string.Join(", ", drafts.Select(d => $"{Value(d, "what")} {Value(d, "change")}")));
    }

    // Nobody has a provider on in this app: what the entry says counts, not how things are when it's read.
    [Theory]
    [InlineData("password", "local-admin")]
    [InlineData("password, single sign-on is on", "break-glass")]
    public async Task A_password_sign_in_is_described_as_it_was(string details, string kind)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;

        var draft = Assert.Single(await DraftsAsync(app, ("admin.signin", details)));

        Assert.Equal((kind, "alex"), (Value(draft, "kind") as string, Value(draft, "admin") as string));
    }

    [Fact]
    public async Task A_pairing_keeps_its_own_fingerprint_and_a_lost_sign_in_names_the_admin()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        await producer.ReadAsync(db, after, Ct);
        await db.SaveChangesAsync(Ct);
        db.Audit.AddRange(
            Entry(OnHost, "host.paired", "new host; fingerprint alpha bravo"),
            Entry(OnHost, "host.paired", "re-paired; the old key is replaced; fingerprint charlie delta"),
            Entry("system", "admin.recheck.ended", "admin sam: the provider no longer grants access"));
        await db.SaveChangesAsync(Ct);

        var drafts = (await producer.ReadAsync(db, after, Ct)).Events.Select(e => e.Draft).ToList();

        Assert.Equal(["alpha bravo", "charlie delta"], drafts.Take(2).Select(d => (string)Value(d, "fingerprint")!));
        Assert.Equal("sam", Value(drafts[2], "admin"));
    }

    [Theory]
    [InlineData(0, false, "sam")]
    [InlineData(0, true, "system")]
    [InlineData(LogbookAuditEvents.Batch, false, "system")]
    public async Task A_channel_change_is_put_on_an_admin_only_when_it_can_only_be_theirs(int backlog, bool another, string by)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        await producer.ReadAsync(db, after, Ct);
        await db.SaveChangesAsync(Ct);
        if (another)
        {
            db.Audit.Add(Entry("admin alex", AlertSettingsStore.SavedAction, "saved"));
            await db.SaveChangesAsync(Ct);
        }

        Assert.Null(await app.Services.GetRequiredService<AlertSettingsStore>().SaveAsync(
            new AlertSettings { Webhook = new() { Enabled = true } },
            new AlertSecretsInput { WebhookUrl = WebhookUrl, WebhookSecret = WebhookSecret }, "admin sam", null, Ct));
        db.Audit.AddRange(Enumerable.Range(0, backlog).Select(_ => Entry("admin alex", "admin.signin.failed", "x")));
        await db.SaveChangesAsync(Ct);

        var draft = Assert.Single((await producer.ReadAsync(db, after, Ct)).Events, e => e.Draft.Type == LogbookCatalogue.ChannelChanged).Draft;

        Assert.Equal(by, Value(draft, "by"));
    }

    [Fact]
    public async Task Allowing_a_channel_onto_the_local_network_is_a_channel_change()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        var alerts = app.Services.GetRequiredService<AlertSettingsStore>();
        var secrets = new AlertSecretsInput { WebhookUrl = WebhookUrl, WebhookSecret = WebhookSecret };
        Assert.Null(await alerts.SaveAsync(new AlertSettings { Webhook = new() { Enabled = true } }, secrets, "admin sam", null, Ct));
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        await producer.ReadAsync(db, after, Ct);
        await db.SaveChangesAsync(Ct);

        Assert.Null(await alerts.SaveAsync(
            new AlertSettings { Webhook = new() { Enabled = true, AllowLan = true } }, secrets, "admin sam", null, Ct));

        var draft = Assert.Single((await producer.ReadAsync(db, after, Ct)).Events).Draft;
        Assert.Equal(("webhook", "changed"), ((string?)Value(draft, "channel"), (string?)Value(draft, "change")));
    }

    // Through Compose's own setting: the same site, now with less allowed inside its frame.
    [Fact]
    public async Task A_Compose_sites_full_app_permission_is_part_of_the_framing_snapshot()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        await using var framed = app.WithWebHostBuilder(b => b.UseSetting("Rigging:FrameAncestors", "https://home.example.com"));
        var producer = framed.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = framed.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await producer.ReadAsync(db, long.MaxValue, Ct);
        await db.SaveChangesAsync(Ct);
        var row = await db.Settings.AsTracking().SingleAsync(s => s.Key == LogbookAuditEvents.FramingKey, Ct);
        Assert.Contains("(full app)", row.Value, StringComparison.Ordinal);
        row.Value = row.Value!.Replace(" (full app)", "", StringComparison.Ordinal);
        await db.SaveChangesAsync(Ct);

        var draft = Assert.Single((await producer.ReadAsync(db, long.MaxValue, Ct)).Events).Draft;

        Assert.Equal((LogbookCatalogue.FramingChanged, "changed"), (draft.Type, (string?)Value(draft, "change")));
    }

    // One event for each setting that asks less, from the words the real writer puts in the entry.
    [Fact]
    public async Task Each_weakened_setting_is_one_routine_alert_with_who_did_it()
    {
        var before = ConfirmPolicy.Default.With(ConfirmGroup.Recovery, ConfirmChoice.EveryTime);
        var after = before.WithSetting(true, 24).With(ConfirmGroup.Recovery, ConfirmChoice.Follow).With(ConfirmGroup.DynamicDns, ConfirmChoice.DontAsk);
        var details = "from x to y" + StepUp.WeakerMark
            + string.Join(", ", before.Weakenings(after).Select(w => $"{w.Setting} {w.Before} to {w.After}"));
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;

        var drafts = await DraftsAsync(app, ("settings.confirm.weakened", details),
            ("settings.hosting.trusted-proxy.added", "client addresses forwarded by 172.18.0.2/32 are believed" + HostingSettings.NoProxiesBefore),
            ("settings.hosting.trusted-proxy.added", "client addresses forwarded by 172.18.0.3/32 are believed" + HostingSettings.ProxyAlreadyTrusted),
            ("settings.hosting.trusted-proxy.removed", "client addresses forwarded by 172.18.0.2/32 are no longer believed"),
            ("settings.confirm.changed", "from off to on, every 8 hours"));

        Assert.Equal(
            [
                ("confirm-its-you", "on", "on"), ("confirm-recovery", "every-time", "follow-setting"),
                ("confirm-dynamic-dns", "follow-setting", "dont-ask"), ("trusted-proxies", "none", "listed"),
            ],
            drafts.Select(d => ((string)Value(d, "setting")!, (string)Value(d, "before")!, (string)Value(d, "after")!)));
        Assert.All(drafts, d =>
        {
            Assert.Equal((LogbookEnvelope.WeakenedType, "alert", (string?)Value(d, "setting"), null, "alex"),
                (d.Type, d.Severity, d.Subject, d.Critical, (string?)Value(d, "by")));
            Assert.NotNull(LogbookBuilder.Build(d, "rigging://" + new string('0', 32), DateTimeOffset.UtcNow));
        });
    }

    [Theory]
    [InlineData("[]", "none")]
    [InlineData("[\"10.0.0.1/32\"]", "listed")]
    [InlineData("[\"172.18.0.0/16\"]", null)]
    [InlineData("[\"172.16.0.0/12\"]", null)]
    public async Task A_proxy_newly_trusted_by_Compose_is_sent_without_who(string lastSeen, string? was)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        await using var proxied = app.WithWebHostBuilder(b => b.UseSetting("Rigging:TrustedProxies", "172.18.0.0/16"));
        var producer = proxied.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = proxied.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await producer.ReadAsync(db, long.MaxValue, Ct);
        await db.SaveChangesAsync(Ct);
        var row = await db.Settings.AsTracking().SingleAsync(s => s.Key == LogbookAuditEvents.ProxiesKey, Ct);
        row.Value = lastSeen;
        await db.SaveChangesAsync(Ct);

        var drafts = (await producer.ReadAsync(db, long.MaxValue, Ct)).Events.Select(e => e.Draft).ToList();

        if (was is null)
        {
            Assert.Empty(drafts);
            return;
        }

        var draft = Assert.Single(drafts);
        Assert.Equal(("trusted-proxies", was, null), (draft.Subject, (string?)Value(draft, "before"), (string?)Value(draft, "by")));
    }

    // C5 §8.3 and §11.2: the exact form.
    [Theory]
    [InlineData(true, null, null)]
    [InlineData(true, "by", null)]
    [InlineData(true, "delivered", "\"source\"")]
    [InlineData(false, "subject", null)]
    [InlineData(false, "subject", "\"confirm-its-you\"")]
    [InlineData(false, "subject", "\"host/trusted-proxies\"")]
    [InlineData(false, "severity", "\"warning\"")]
    [InlineData(false, "critical", "\"tier0\"")]
    [InlineData(false, "data.before", null)]
    [InlineData(false, "data.extra", "\"x\"")]
    [InlineData(false, "data.before", "\"\"")]
    [InlineData(false, "data.before", "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"")]
    [InlineData(false, "data.before", "\"list2\"")]
    [InlineData(false, "data.before", "\"a.b\"")]
    [InlineData(false, "data.before", "\"a b\"")]
    [InlineData(false, "data.before", "\"None\"")]
    [InlineData(false, "data.before", "\"-none\"")]
    [InlineData(false, "data.before", "\"none-\"")]
    [InlineData(false, "data.before", "\"no--ne\"")]
    [InlineData(false, "data.by", "\"\"")]
    [InlineData(false, "data.by", "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"")]
    public void A_weakened_setting_passes_only_in_its_exact_form(bool passes, string? member, string? value)
    {
        var body = JsonNode.Parse($$"""
            {"specversion":"1.0","id":"{{new string('a', 32)}}","source":"rigging://{{new string('0', 32)}}",
            "type":"{{LogbookEnvelope.WeakenedType}}","subject":"trusted-proxies","time":"2027-01-01T00:00:00.000Z",
            "datacontenttype":"application/json","severity":"alert",
            "data":{"setting":"trusted-proxies","by":"alex","before":"none","after":"listed"} }
            """)!.AsObject();
        if (member == "by")
        {
            body["data"]!.AsObject().Remove("by");
        }
        else if (member is not null)
        {
            var (on, name) = member.StartsWith("data.", StringComparison.Ordinal)
                ? (body["data"]!.AsObject(), member[5..]) : (body, member);
            if (value is null)
            {
                on.Remove(name);
            }
            else
            {
                on[name] = JsonNode.Parse(value);
            }
        }

        Assert.Equal(passes, LogbookParser.Parse(Encoding.UTF8.GetBytes(body.ToJsonString()), "rigging") is not null);
    }

    [Theory]
    [InlineData("192.168.1.0/24", "192.168.0.0/16", true)]
    [InlineData("192.168.0.0/16", "192.168.1.0/24", false)]
    [InlineData("192.168.0.0/24", "192.168.0.128/25 192.168.0.0/25", true)]
    [InlineData("192.168.0.0/24", "192.168.0.0/25", false)]
    [InlineData("10.0.0.0/8", "0.0.0.0/0", true)]
    [InlineData("fc00::/7", "::/0", true)]
    [InlineData("::/0", "0.0.0.0/0", false)]
    [InlineData("::/0", "::/0", true)]
    public void A_range_is_covered_when_every_address_of_it_was_allowed(string network, string allowed, bool covered) =>
        Assert.Equal(covered, LogbookAuditEvents.Covered(
            IPNetwork.Parse(network), [.. allowed.Split(' ').Select(n => IPNetwork.Parse(n))]));

    // The test app allows "any" network, which two halves already did.
    [Fact]
    public async Task The_same_addresses_written_another_way_are_not_a_widening()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await producer.ReadAsync(db, long.MaxValue, Ct);
        await db.SaveChangesAsync(Ct);
        var row = await db.Settings.AsTracking().SingleAsync(s => s.Key == LogbookAuditEvents.NetworksKey, Ct);
        row.Value = "[\"0.0.0.0/1\",\"128.0.0.0/1\",\"::/0\"]";
        await db.SaveChangesAsync(Ct);

        Assert.Empty((await producer.ReadAsync(db, long.MaxValue, Ct)).Events);
    }

    // Through the real save: the address is recorded only when it changes.
    [Fact]
    public async Task Replacing_only_HomePorts_token_does_not_say_its_address_changed()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var connections = app.Services.GetRequiredService<Rigging.Web.Connections.ConnectionsService>();
        var actor = new Actor("admin alex");
        Assert.True((await connections.SaveHomePortAsync("https://home.example.com", "one-token", false, actor, Ct)).Ok);

        Assert.True((await connections.SaveHomePortAsync("https://home.example.com", "another-token", false, actor, Ct)).Ok);
        Assert.True((await connections.SaveHomePortAsync("https://home.example.com/", null, false, actor, Ct)).Ok);

        var actions = await AgentTestHost.WithDbAsync(app, db => db.Audit.Select(a => a.Action).ToListAsync(Ct));
        Assert.Single(actions, "settings.homeport.url");
        Assert.Equal(2, actions.Count(a => a == "settings.homeport.token"));
    }

    [Fact]
    public async Task What_changed_while_disconnected_is_not_sent_after_pairing_again()
    {
        await using var factory = new RiggingFactory();
        var (app, homeport) = Start(factory);
        await using var __ = app;
        await ConnectAsync(app, homeport);
        Assert.True((await Service(app).DisconnectAsync(confirmLoss: false, new Actor("admin alex"), Ct)).Done);
        // As if these had changed since: the next first look mustn't compare with them.
        await AgentTestHost.WithDbAsync(app, db => db.Settings.Where(s => s.Key == LogbookAuditEvents.FramingKey
            || s.Key == LogbookAuditEvents.NetworksKey).ExecuteUpdateAsync(u => u.SetProperty(s => s.Value, "[]"), Ct));
        homeport.State = "pending";

        await ConnectAsync(app, homeport);
        await Service(app).TickAsync(Ct);

        Assert.Empty(Events(homeport, LogbookCatalogue.FramingChanged));
        Assert.Empty(Events(homeport, LogbookCatalogue.BreakGlassWidened));
    }

    private static async Task<List<LogbookDraft>> DraftsAsync(WebApplicationFactory<Program> app, params (string Action, string Details)[] entries)
    {
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        await producer.ReadAsync(db, after, Ct);
        await db.SaveChangesAsync(Ct);
        db.Audit.AddRange(entries.Select(e => Entry("admin alex", e.Action, e.Details)));
        await db.SaveChangesAsync(Ct);
        return [.. (await producer.ReadAsync(db, after, Ct)).Events.Select(e => e.Draft)];
    }

    // The service reads inside a write transaction, so a long log is taken a piece at a time.
    [Fact]
    public async Task A_long_log_is_read_in_bounded_batches()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var after = await db.Audit.MaxAsync(a => (long?)a.Id, Ct) ?? 0;
        db.Audit.AddRange(Enumerable.Range(0, LogbookAuditEvents.Batch + 20).Select(_ => Entry("admin alex", "admin.disabled", "admin sam")));
        await db.SaveChangesAsync(Ct);

        var first = await producer.ReadAsync(db, after, Ct);
        // As the service does after every batch.
        await db.SaveChangesAsync(Ct);
        var second = await producer.ReadAsync(db, first.Checkpoint, Ct);

        Assert.Equal((LogbookAuditEvents.Batch, 20), (first.Events.Count, second.Events.Count));
    }

    [Fact]
    public async Task Disconnect_sends_everything_recorded_before_it_not_only_the_first_batch()
    {
        await using var factory = new RiggingFactory();
        var (app, homeport) = Start(factory);
        await using var _ = app;
        await ConnectAsync(app, homeport);
        await AgentTestHost.WithDbAsync(app, async db =>
        {
            db.Audit.AddRange(Enumerable.Range(0, LogbookAuditEvents.Batch + 20).Select(__ => Entry("admin alex", "admin.disabled", "admin sam")));
            return await db.SaveChangesAsync(Ct);
        });

        Assert.True((await Service(app).DisconnectAsync(confirmLoss: false, new Actor("admin alex"), Ct)).Done);

        Assert.Equal(LogbookAuditEvents.Batch + 20, Events(homeport, LogbookCatalogue.AdminChanged).Count);
    }

    [Fact]
    public async Task Disconnect_reads_everything_recorded_before_it_however_long_the_log_is()
    {
        await using var factory = new RiggingFactory();
        var (app, homeport) = Start(factory);
        await using var _ = app;
        await ConnectAsync(app, homeport);
        await AgentTestHost.WithDbAsync(app, async db =>
        {
            db.Audit.AddRange(Enumerable.Range(0, (LogbookAuditEvents.Batch * 100) + 5).Select(__ => Entry("admin alex", "admin.signin.failed", "x")));
            db.Audit.Add(Entry("admin alex", "admin.disabled", "admin sam"));
            return await db.SaveChangesAsync(Ct);
        });

        Assert.True((await Service(app).DisconnectAsync(confirmLoss: false, new Actor("admin alex"), Ct)).Done);

        Assert.Single(Events(homeport, LogbookCatalogue.AdminChanged));
    }

    [Theory]
    [InlineData(LogbookAuditEvents.FramingKey, "[\"https://old.example.com\"]", LogbookCatalogue.FramingChanged)]
    [InlineData(LogbookAuditEvents.NetworksKey, "[\"192.168.1.0/24\"]", LogbookCatalogue.BreakGlassWidened)]
    public async Task A_change_in_Compose_is_seen_at_the_next_start(string key, string lastSeen, string type)
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var producer = app.Services.GetRequiredService<ILogbookProducer>();
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await producer.ReadAsync(db, long.MaxValue, Ct);
        await db.SaveChangesAsync(Ct);
        // As if the last start had seen another list. The test app allows "any" network.
        var row = await db.Settings.AsTracking().SingleAsync(s => s.Key == key, Ct);
        row.Value = lastSeen;
        await db.SaveChangesAsync(Ct);

        var draft = Assert.Single((await producer.ReadAsync(db, long.MaxValue, Ct)).Events).Draft;

        Assert.Equal(type, draft.Type);
        Assert.NotNull(LogbookBuilder.Build(draft, "rigging://" + new string('0', 32), DateTimeOffset.UtcNow));
    }

    [Fact]
    public void What_the_Logbook_records_about_itself_alerts_directly()
    {
        foreach (var action in new[] { LogbookService.TokenAction, LogbookService.PairedAction, LogbookService.ApprovedAction,
            LogbookService.RevokedAction, LogbookService.DisconnectedAction, LogbookService.BacklogAction })
        {
            var alert = AlertWatcher.Classify(new AuditEntry { Id = 1, Actor = "system (Logbook)", Action = action, At = DateTimeOffset.UnixEpoch });
            Assert.True(alert!.Tier0, action);
        }
    }

    [Fact]
    public async Task The_Portals_page_offers_to_send_events()
    {
        await using var factory = new RiggingFactory();
        var (app, _) = Start(factory);
        await using var __ = app;
        var (admin, _) = await CreateAdminAsync(app, "sam");
        var token = await AddSessionAsync(app, admin.Id);
        using var client = app.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false });

        using var response = await GetWithSessionAsync(client, "/settings/portals", token);
        var page = await response.Content.ReadAsStringAsync(Ct);

        Assert.Contains("Send events to HomePort", page, StringComparison.Ordinal);
        Assert.Contains("data-rg-submit=\"logbook.connect\"", page, StringComparison.Ordinal);
    }
}
