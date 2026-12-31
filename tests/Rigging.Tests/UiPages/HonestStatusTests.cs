using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Web.Components.Pages;
using Rigging.Web.Components.Parts;
using Rigging.Web.Connections;
using Rigging.Web.Expiry;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Wiring;
using static Rigging.Tests.Status.Inv;
using ConnectionInfo = Rigging.Web.Connections.ConnectionInfo;

namespace Rigging.Tests.UiPages;

/// <summary>Status never sounds surer than Rigging is (UX review, group 2).</summary>
public sealed class HonestStatusTests
{
    private static readonly string[] Lan = ["192.168.0.10"];

    private static ConnectionInfo Arcane(
        bool configured = true, ConnectionCheck? check = null, string? store = null, string key = "h1/arcane-1") =>
        new(key, ConnectionKind.Containers, ProviderCatalog.Arcane, "Arcane", "h1", "josh-pc", configured,
            configured ? null : "Enter the API key.",
            new Dictionary<string, SettingValue>
            {
                ["url"] = new("http://127.0.0.1:3552", SettingSource.Ui),
                ["apiKey"] = new(configured ? SettingValue.Masked : null, SettingSource.Ui),
            },
            check, store);

    private static ConnectionCheck Tried(bool ok, string message = "msg") => new(ok, message, Now);

    // UX-019: "Ready" only meant "saved".
    [Fact]
    public void A_connection_card_says_working_only_after_a_try_that_worked()
    {
        Assert.Equal(("—", Tone.Neutral, "not checked yet"), ConnectionState.Of(Arcane(), checking: false));
        Assert.Equal(("—", Tone.Neutral, "checking…"), ConnectionState.Of(Arcane(), checking: true));
        Assert.Equal(("OK", Tone.Good, null), ConnectionState.Of(Arcane(check: Tried(true)), checking: false));
        Assert.Equal(("Problem", Tone.Bad, null), ConnectionState.Of(Arcane(check: Tried(false)), checking: false));
        Assert.Equal(("Needs setup", Tone.Warn, null), ConnectionState.Of(Arcane(configured: false), checking: false));
    }

    [Fact]
    public void A_try_is_tried_again_once_it_is_half_an_hour_old()
    {
        Assert.False(Tried(true).Stale(Now.AddMinutes(29)));
        Assert.True(Tried(true).Stale(Now.AddMinutes(31)));
    }

    // A list read while a try was running hasn't got its result: the page's own try is put back.
    [Fact]
    public void A_reload_during_a_try_keeps_the_try()
    {
        var mine = new ConnectionCheck(true, "Connected", Now);
        var tried = new Dictionary<string, ConnectionCheck> { ["h1/arcane-1"] = mine, ["cp/1"] = mine };
        var portal = new ConnectionInfo("cp/1", ConnectionKind.Portal, ProviderCatalog.HomePort, "HomePort", null, null, true, null,
            new Dictionary<string, SettingValue>());
        var gate = portal with { Key = "cp/1/gate", Kind = ConnectionKind.ReverseProxy, Provider = ProviderCatalog.HomePortGate };

        var kept = ConnectionState.KeepNewer([Arcane(), portal, gate], tried);
        Assert.All(kept, c => Assert.Same(mine, c.Check));

        // A newer try in the list (another page's) wins.
        var newer = new ConnectionCheck(false, "refused", Now.AddMinutes(1));
        Assert.Same(newer, ConnectionState.KeepNewer([Arcane(check: newer)], tried).Single().Check);
        Assert.Equal("cp/1", ConnectionState.CheckKey("cp/1/gate"));
        Assert.Equal("h1/gate", ConnectionState.CheckKey("h1/gate"));
    }

    // UX-039: a plain 404 gets a sentence too, with or without HomePort's code.
    [Theory]
    [InlineData(null)]
    [InlineData("not-found")]
    public void A_homeport_404_is_said_in_words(string? code)
    {
        var text = WiringService.Refusal(new WiringService.Answer(Status: System.Net.HttpStatusCode.NotFound, Code: code));

        Assert.StartsWith("HomePort couldn't find what Rigging asked for", text, StringComparison.Ordinal);
        Assert.DoesNotContain("HTTP", text, StringComparison.Ordinal);
    }

    // UX-020: a locked store isn't a missing key.
    [Fact]
    public void A_locked_or_damaged_store_comes_before_needs_setup()
    {
        var locked = Arcane(configured: false, store: SecretStoreStates.Locked);
        var damaged = Arcane(configured: false, store: SecretStoreStates.Damaged);

        Assert.Equal(("Problem", Tone.Bad, "store locked"), ConnectionState.Of(locked, checking: false));
        Assert.Equal(("Problem", Tone.Bad, "store damaged"), ConnectionState.Of(damaged, checking: false));
        Assert.Contains("locked", locked.StoreProblem, StringComparison.Ordinal);
        Assert.Contains("josh-pc", locked.StoreProblem, StringComparison.Ordinal);
        Assert.DoesNotContain("API key", locked.StoreProblem, StringComparison.Ordinal);
        Assert.True(ConnectionState.Saved(locked));
        Assert.False(locked.Works);
    }

    // UX-019: the setup checklist and the settings tiles.
    [Fact]
    public void The_checklist_ticks_a_connection_only_once_it_worked()
    {
        Assert.Equal((false, (string?)null), ConnectionState.Step([]));
        Assert.True(ConnectionState.Step([Arcane(check: Tried(true))]).Done);

        var failing = ConnectionState.Step([Arcane(check: Tried(false, "The agent couldn't reach Arcane at that address."))]);
        Assert.False(failing.Done);
        Assert.Equal("Saved, but it doesn't work. Arcane on josh-pc: The agent couldn't reach Arcane at that address.", failing.Hint);

        // "Checking" only while a try is running: none may run (nobody signed in, or the try threw).
        var unchecked_ = ConnectionState.Step([Arcane()]);
        Assert.False(unchecked_.Done);
        Assert.Equal("Saved, not checked yet. Open it and press Test.", unchecked_.Hint);
        Assert.Equal("Saved. Rigging is checking that it works.",
            ConnectionState.Step([Arcane()], new HashSet<string> { "h1/arcane-1" }).Hint);

        var locked = ConnectionState.Step([Arcane(configured: false, store: SecretStoreStates.Locked)]);
        Assert.False(locked.Done);
        Assert.Contains("Unlock it on the host page", locked.Hint, StringComparison.Ordinal);
    }

    [Fact]
    public void A_settings_tile_shows_the_worst_of_its_connections()
    {
        Assert.Null(ConnectionState.Tile([], "Arcane on josh-pc"));
        Assert.Equal(("OK", Tone.Good, "Arcane on josh-pc"),
            ConnectionState.Tile([Arcane(check: Tried(true))], "Arcane on josh-pc"));
        Assert.Equal(("—", Tone.Neutral, "Not checked yet. x"), ConnectionState.Tile([Arcane(check: Tried(true)), Arcane(key: "h1/b")], "x"));
        Assert.Equal(("—", Tone.Neutral, "Checking… x"), ConnectionState.Tile([Arcane(key: "h1/b")], "x", new HashSet<string> { "h1/b" }));
        Assert.Equal(("Problem", Tone.Bad, "Arcane on josh-pc: refused"),
            ConnectionState.Tile([Arcane(check: Tried(true)), Arcane(check: Tried(false, "refused"), key: "h1/b")], "x"));
        Assert.Equal("Problem",
            ConnectionState.Tile([Arcane(check: Tried(false)), Arcane(configured: false, store: SecretStoreStates.Locked, key: "h1/b")], "x")!.Value.State);
    }

    // UX-018: an empty or malformed form isn't saved.
    [Fact]
    public void An_empty_or_malformed_form_is_refused_before_saving()
    {
        var arcane = ProviderCatalog.Find(ProviderCatalog.Arcane)!;

        Assert.StartsWith("Fill in ", ConnectionState.Problem(arcane, new Dictionary<string, string?>(), isNew: true), StringComparison.Ordinal);
        Assert.EndsWith("that isn't a web address. Start with http:// or https://",
            ConnectionState.Problem(arcane, new Dictionary<string, string?> { ["url"] = "not a url", ["apiKey"] = "k" }, isNew: true),
            StringComparison.Ordinal);
        Assert.Null(ConnectionState.Problem(arcane, new Dictionary<string, string?> { ["url"] = "http://192.168.0.10:3552", ["apiKey"] = "k" }, isNew: true));
        // Changing one: the saved key stays when the field is left empty.
        Assert.Null(ConnectionState.Problem(arcane, new Dictionary<string, string?> { ["url"] = "http://192.168.0.10:3552" }, isNew: false));
    }

    // UX-020: the Overview says so too.
    [Fact]
    public void A_locked_or_damaged_store_is_a_red_item_on_the_overview()
    {
        var issues = Home.StoreIssues(
        [
            new HostStore("h1", "josh-pc", new SecretStoreInfo(SecretStoreStates.Locked, false, [])),
            new HostStore("h2", "nas", new SecretStoreInfo(SecretStoreStates.Damaged, false, [])),
            new HostStore("h3", "pi", new SecretStoreInfo(SecretStoreStates.Open, false, [])),
        ]);

        Assert.Equal(["The secret store on josh-pc is locked", "The secret store on nas is damaged"], issues.Select(i => i.Title));
        Assert.All(issues, i => Assert.Equal(Tone.Bad, i.Tone));
        Assert.Equal("/hosts/h1#secrets", issues[0].Href);
    }

    // UX-021: until someone has saved it, the Overview keeps saying so.
    [Fact]
    public void An_unsaved_recovery_key_is_a_warning_on_the_overview()
    {
        var issue = Assert.Single(Home.StoreIssues([new HostStore("h3", "pi", new SecretStoreInfo(SecretStoreStates.Open, true, []))]));

        Assert.Equal("The recovery key for pi isn't saved", issue.Title);
        Assert.Equal(Tone.Warn, issue.Tone);
        Assert.Equal("/hosts/h3#secrets", issue.Href);
    }

    // UX-028 and UX-043: counts that aren't known aren't 0.
    [Fact]
    public void Gate_route_counts_say_how_many_match_and_unknown_when_homeport_cant_be_read()
    {
        var report = new StatusReport(Now, [], 1, new HomePortState(true, null), [], GateRoutes: 5);
        var unread = new StatusReport(Now, [], 1, new HomePortState(true, "HomePort can't be read."), []);

        Assert.Equal("5 routes, 0 matched to apps", GateRouteText.Summary(report));
        Assert.Equal(5, GateRouteText.Unmatched(report));
        Assert.Equal("routes unknown: HomePort can't be read", GateRouteText.Summary(unread));
        Assert.Null(GateRouteText.Unmatched(unread));
    }

    // UX-026: the Overview and the Ports tab use the same words.
    [Fact]
    public void Ports_on_127_0_0_1_are_this_host_only_everywhere()
    {
        var container = Container("uxlab", ports: [Port("127.0.0.1", 15432, 5432), Port("127.0.0.1", 18081, 80)]);

        Assert.Equal([15432, 18081], AppFacts.HostOnlyPorts([container]));
        Assert.Equal("Only this host can open it: ports 15432, 18081 are published on 127.0.0.1.", AppFacts.HostOnlyText([15432, 18081]));
        // A port open to the network isn't also "this host only".
        Assert.Empty(AppFacts.HostOnlyPorts([Container("web", ports: [Port("0.0.0.0", 8080, 80), Port("127.0.0.1", 8080, 80)])]));
    }

    // UX-027: one sentence for routes that share a cause, and "can't tell" on the Overview.
    [Fact]
    public void Routes_that_cant_be_matched_for_the_same_reason_are_told_once()
    {
        var app = Container("uxlab", ports: [Port("127.0.0.1", 18081, 80), Port("127.0.0.1", 18082, 81), Port("127.0.0.1", 18083, 82)]);
        var gates = new[]
        {
            Gate("web.lab.example.com", "http://127.0.0.1:18081", health: GateHealth.Unhealthy),
            Gate("public.lab.example.com", "http://127.0.0.1:18082", health: GateHealth.Unhealthy),
            Gate("api.lab.example.com", "http://127.0.0.1:18083", health: GateHealth.Unhealthy),
        };
        var status = Compute(HomePort(gates), Host("h1", Snapshot(app), Lan, edge: true)).App("container:uxlab");

        Assert.Equal(AddressState.Unknown, status.Address.State);
        Assert.True(status.Address.EdgeUnknown);
        Assert.StartsWith("3 HomePort routes might lead here (", status.Address.Text, StringComparison.Ordinal);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(status.Address.Text, "edge container"));

        var report = new StatusReport(Now, [new AppRow(status, "josh-pc", [app])], 1, new HomePortState(true, null), [], GateRoutes: 3);
        var strays = Home.Strays(report, gates, new Uri("https://home.example.com/"));
        Assert.Equal(3, strays.Count);
        Assert.All(strays, s => Assert.StartsWith("Rigging can't tell where ", s.Title, StringComparison.Ordinal));
        Assert.DoesNotContain(strays, s => s.Title.Contains("points at nothing", StringComparison.Ordinal));
    }

    // UX-039: a rig waiting for approval shows outside the Rig page.
    [Fact]
    public void A_rig_waiting_for_approval_is_an_overview_item_with_where_to_see_it()
    {
        var waiting = new WireRun("h1", "container:uxlab", "uxlab", "uxlab.example.com", false,
        [
            new WireStep(WireSteps.Dns, "DNS", StepState.Ok),
            new WireStep(WireSteps.HomePort, "HomePort", StepState.Waiting, "Waiting for approval in HomePort.", "https://home.example.com/admin/plans/7"),
        ], Finished: false);
        var done = waiting with { Finished = true };

        Assert.True(WirePipeline.IsWaiting(waiting));
        Assert.False(WirePipeline.IsWaiting(done));
        Assert.Equal("https://home.example.com/admin/plans/7", WirePipeline.ApprovalLink(waiting));

        var issue = Assert.Single(Home.Waiting([waiting]));
        Assert.Equal(("Rigging uxlab is waiting for approval in HomePort", Tone.Warn), (issue.Title, issue.Tone));
        Assert.Equal(Links.Publish("h1", "container:uxlab"), issue.Href);
    }

    // UX-040: a page load reads everything again but the certificates.
    [Fact]
    public async Task A_cheap_refresh_reads_every_source_but_the_certificates()
    {
        await using var factory = new RiggingFactory();
        var tls = new CountingSource(TlsExpirySource.SourceId);
        var tokens = new CountingSource(RiggingExpirySource.SourceId);
        var service = new ExpiryService([tls, tokens], factory.Services.GetRequiredService<IServiceScopeFactory>(), new ManualTime(),
            NullLogger<ExpiryService>.Instance);

        await service.RefreshAsync(TestContext.Current.CancellationToken);
        await service.RefreshCheapAsync(TestContext.Current.CancellationToken);

        Assert.Equal((1, 2), (tls.Reads, tokens.Reads));
    }

    [Fact]
    public async Task Quick_refreshes_at_the_same_time_share_one_read()
    {
        await using var factory = new RiggingFactory();
        var gate = new TaskCompletionSource();
        var tokens = new CountingSource(RiggingExpirySource.SourceId) { Before = () => gate.Task };
        var service = new ExpiryService([tokens], factory.Services.GetRequiredService<IServiceScopeFactory>(), new ManualTime(),
            NullLogger<ExpiryService>.Instance);

        var first = service.RefreshCheapAsync(TestContext.Current.CancellationToken);
        var second = service.RefreshCheapAsync(TestContext.Current.CancellationToken);
        gate.SetResult();
        await Task.WhenAll(first, second);

        Assert.Equal(1, tokens.Reads);
    }

    [Fact]
    public async Task A_slow_quick_refresh_never_puts_older_results_over_a_newer_check()
    {
        await using var factory = new RiggingFactory();
        var slow = new TaskCompletionSource();
        var tokens = new CountingSource(RiggingExpirySource.SourceId);
        // Worked out before the read is counted: the first read is the slow, older one.
        tokens.Before = () => tokens.Reads == 0 ? slow.Task : Task.CompletedTask;
        tokens.Name = () => tokens.Reads == 0 ? "older" : "newer";
        var service = new ExpiryService([tokens], factory.Services.GetRequiredService<IServiceScopeFactory>(), new ManualTime(),
            NullLogger<ExpiryService>.Instance);

        var cheap = service.RefreshCheapAsync(TestContext.Current.CancellationToken);
        while (tokens.Reads == 0)
        {
            await Task.Yield();
        }

        await service.RefreshAsync(TestContext.Current.CancellationToken);
        slow.SetResult();
        await cheap;

        Assert.Equal("newer", Assert.Single(service.Latest!.Items).Name);
    }

    private sealed class CountingSource(string id) : IExpirySource
    {
        private int _reads;

        public string Id => id;

        public int Reads => Volatile.Read(ref _reads);

        public Func<Task>? Before { get; set; }

        /// <summary>The name of the one item it lists, worked out when a read starts; none when null.</summary>
        public Func<string>? Name { get; set; }

        public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
        {
            var before = Before?.Invoke();
            var name = Name?.Invoke();
            Interlocked.Increment(ref _reads);
            if (before is not null)
            {
                await before;
            }

            return name is null ? ExpirySourceResult.Empty
                : new ExpirySourceResult([new ExpiryItem($"rigging:{name}", name, "API token", [], DateTimeOffset.UnixEpoch.AddYears(80))], []);
        }
    }
}
