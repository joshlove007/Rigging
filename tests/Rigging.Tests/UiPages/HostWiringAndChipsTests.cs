using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;
using static Rigging.Tests.UiPages.StatusHarness;

namespace Rigging.Tests.UiPages;

public sealed class HostWiringAndChipsTests
{
    [Theory]
    [InlineData(null, "bad address!")]
    [InlineData("bad container name;", "")]
    [InlineData("-starts-with-dash", "")]
    [InlineData(null, "10.0.0.1, http://10.0.0.2")]
    public void Host_wiring_refuses_what_is_not_a_container_name_or_an_address(string? container, string addresses) =>
        Assert.NotNull(HostWirings.TryParse(true, container, addresses, out _));

    [Fact]
    public void Host_wiring_normalises_addresses_and_drops_the_container_without_an_edge()
    {
        Assert.Null(HostWirings.TryParse(true, "/homeport", "192.168.0.10, NAS.Local. [::1] 192.168.0.10", out var edge));
        Assert.Null(HostWirings.TryParse(false, "homeport", "", out var noEdge));

        Assert.True(edge.RunsEdge);
        Assert.Equal("homeport", edge.EdgeContainer);
        Assert.Equal(["192.168.0.10", "nas.local", "::1"], edge.Addresses);
        Assert.False(noEdge.RunsEdge);
        Assert.Null(noEdge.EdgeContainer);
    }

    [Fact]
    public async Task Host_wiring_is_stored_as_settings_audited_and_cleared()
    {
        await using var harness = await CreateAsync();
        await harness.AddHostAsync("h1", "nas");
        await harness.SetWiringAsync("h1", edge: true, container: "homeport", addresses: "192.168.0.10");

        await harness.WithDbAsync(async (db, _) =>
        {
            var wiring = (await HostWirings.GetAllAsync(db, Ct))["h1"];
            Assert.True(wiring.RunsEdge);
            Assert.Equal("homeport", wiring.EdgeContainer);
            Assert.Equal(["192.168.0.10"], wiring.Addresses);
            Assert.Equal("true", (await db.Settings.FindAsync(["host:h1:edge"], Ct))?.Value);
            var audit = await db.Audit.SingleAsync(a => a.Action == "host.wiring", Ct);
            Assert.Equal("admin test", audit.Actor);
            Assert.Contains("edge in container homeport", audit.Details, StringComparison.Ordinal);

            await HostWirings.ClearAsync(db, "h1", Ct);
            var cleared = await HostWirings.GetAsync(db, "h1", Ct);
            Assert.False(cleared.RunsEdge);
            Assert.Empty(cleared.Addresses);
            Assert.False(await db.Settings.AnyAsync(s => s.Key.StartsWith("host:h1:"), Ct));
        });
    }

    [Fact]
    public void Problems_are_warnings_or_worse_and_the_filter_matches_app_names()
    {
        var statuses = Compute(null, Host("h1", Snapshot(
            Container("quiet", "traefik/whoami"),
            Container("published", "linuxserver/sonarr:latest", ports: [Port("0.0.0.0", 8989, 8989)]),
            Container("stopped", "traefik/whoami", state: Rigging.Contracts.ContainerState.Exited))));
        var rows = statuses.Select(s => new AppRow(s, "nas", [])).ToList();

        Assert.False(StatusChips.HasProblem(statuses.App("container:quiet")));
        Assert.True(StatusChips.HasProblem(statuses.App("container:published")));
        Assert.True(StatusChips.HasProblem(statuses.App("container:stopped")));
        Assert.Equal(["container:published", "container:stopped"],
            StatusChips.Filter(rows, null, problemsOnly: true).Select(r => r.Status.AppId).Order());
        // "sonarr" finds the app by the name the index recognises, not only by its container name.
        Assert.Equal(["container:published"], StatusChips.Filter(rows, " SONARR ", problemsOnly: false).Select(r => r.Status.AppId));
    }

    [Fact]
    public void Every_column_says_why_in_the_details_and_icons_come_only_from_the_index()
    {
        var statuses = Compute(null, Host("h1", Snapshot(Container("sonarr", "linuxserver/sonarr"), Container("mystery", "example/mystery"))));
        var sonarr = statuses.App("container:sonarr");
        var mystery = statuses.App("container:mystery");
        var columns = StatusChips.Columns(sonarr);

        Assert.Equal(new Uri("https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/sonarr.svg"), StatusChips.IconUrl(sonarr));
        Assert.Null(StatusChips.IconUrl(mystery));
        Assert.Equal("M", StatusChips.Initial(mystery.Name));
        Assert.Equal("gate only", StatusChips.SignIn(sonarr.SignIn).Label);
        Assert.Contains("isn't in Rigging's index", StatusChips.SignIn(mystery.SignIn).Explanation, StringComparison.Ordinal);
        Assert.Equal(["Address", "DNS", "Certificate", "Route and gate", "Tab", "Sign-in", "Health", "Backups"], columns.Select(c => c.Column));
        Assert.Equal(("unknown", "HomePort isn't connected, so routes can't be seen"),
            (columns[0].Chip.Label, columns[0].Chip.Explanation));
    }

    [Fact]
    public void The_compose_service_only_asks_for_what_v0_uses()
    {
        var compose = Rigging.Web.Agents.AgentSetupText.Compose("joshlove007/rigging-agent");
        var volumes = compose.Split('\n').Select(l => l.Trim()).Where(l => l.StartsWith("- /", StringComparison.Ordinal)).ToList();

        Assert.Equal(["- /var/run/docker.sock:/var/run/docker.sock:ro", "- /var/lib/rigging-agent:/state  # where the pair command saved the keys"], volumes);
        Assert.Contains("group_add:", compose, StringComparison.Ordinal);
        Assert.Contains($"Find it on the host with: {Rigging.Web.Agents.AgentSetupText.SocketGroupCommand}", compose, StringComparison.Ordinal);
        Assert.Contains("\"0\" is right on Docker Desktop", compose, StringComparison.Ordinal);
        Assert.Equal("stat -c %g /var/run/docker.sock", Rigging.Web.Agents.AgentSetupText.SocketGroupCommand);
    }

    [Fact]
    public void A_route_set_that_is_only_partly_served_is_a_warning_and_a_problem()
    {
        var app = Compute(null, Host("h1", Snapshot(Container("quiet", "traefik/whoami")))).App("container:quiet");
        var served = Gate("a.example.com", "http://quiet:80", "Admins only");
        var partly = new RouteStatus(RouteState.Routed, [served, Gate("b.example.com", "http://quiet:80") with { Served = false }],
            "a.example.com: Admins only; b.example.com: set up in HomePort, but the gate isn't serving it");
        var withTurnedOff = partly with { Routes = [served, Gate("b.example.com", "http://quiet:80") with { Enabled = false, Served = false }] };

        Assert.Equal(("partly served", ChipTone.Warning), (StatusChips.Route(partly).Label, StatusChips.Route(partly).Tone));
        Assert.Equal(partly.Text, StatusChips.Route(partly).Explanation);
        Assert.True(StatusChips.HasProblem(app with { Route = partly }));
        Assert.Equal(ChipTone.Good, StatusChips.Route(withTurnedOff).Tone);
    }

    [Fact]
    public void A_tab_turned_off_in_homeport_is_a_warning_and_only_enabled_tabs_are_named()
    {
        var app = Compute(null, Host("h1", Snapshot(Container("quiet", "traefik/whoami")))).App("container:quiet");
        Tab On(string name) => new(name, "https://sonarr.example.com", null);
        Tab Off(string name) => new(name, "https://sonarr.example.com", null, Enabled: false);
        var disabled = new TabStatus(TabState.Disabled, [Off("Sonarr")], "Sonarr: turned off in HomePort");
        var found = new TabStatus(TabState.Found, [On("Sonarr"), Off("Old Sonarr")], "Sonarr, Old Sonarr: turned off in HomePort");

        var chip = StatusChips.Tab(disabled);

        Assert.Equal(("turned off", ChipTone.Warning), (chip.Label, chip.Tone));
        Assert.Contains("Sonarr: turned off in HomePort", chip.Explanation, StringComparison.Ordinal);
        Assert.Equal(("Sonarr", ChipTone.Good), (StatusChips.Tab(found).Label, StatusChips.Tab(found).Tone));
        Assert.False(StatusChips.HasProblem(app));
        Assert.True(StatusChips.HasProblem(app with { Tab = disabled }));
    }

    [Fact]
    public void The_details_add_a_containers_health_only_while_it_runs()
    {
        Assert.Equal("running, unhealthy", StatusChips.ContainerState(Container("a", health: HealthState.Unhealthy)));
        Assert.Equal("running, healthy", StatusChips.ContainerState(Container("a", health: HealthState.Healthy)));
        Assert.Equal("running", StatusChips.ContainerState(Container("a")));
        Assert.Equal("exited", StatusChips.ContainerState(Container("a", state: ContainerState.Exited, health: HealthState.Unhealthy)));
        Assert.Equal("restarting", StatusChips.ContainerState(Container("a", state: ContainerState.Restarting, health: HealthState.Healthy)));
    }

    [Fact]
    public void Homeport_test_connection_gives_counts_or_rigging_s_sentence_with_the_next_step()
    {
        var now = DateTimeOffset.UtcNow;
        const string refused = "HomePort refused the token: it's unknown, ended or revoked, not allowed from Rigging's address, or its Admin can't sign in (HTTP 401).";

        Assert.Equal((true, "Connected: 1 gate app and 2 tabs."),
            HomePortCheck.Describe(new HomePortSnapshot([Gate("a.example.com", "a:80")], [new Tab("A", "https://a", null), new Tab("B", "https://b", null)], now, null)));
        Assert.Equal((true, "Connected: 0 gate apps. HomePort doesn't offer tabs yet, so the Tab column shows unknown."),
            HomePortCheck.Describe(new HomePortSnapshot([], null, now, null, TabsNotOffered: true)));
        Assert.Equal((false, "Connected: 1 gate app, but not its tabs. Tabs: HomePort answered HTTP 500."),
            HomePortCheck.Describe(new HomePortSnapshot([Gate("a.example.com", "a:80")], null, now, "Tabs: HomePort answered HTTP 500.")));
        // Test connection is on the page where the token is entered; elsewhere the next step says where that is.
        Assert.Equal((false, refused + " Make a new service token for Rigging in HomePort (Admin > API tokens) and enter it here as the service token."),
            HomePortCheck.Describe(new HomePortSnapshot(null, null, now, refused, "auth.token-refused")));
        Assert.Equal(refused + " Make a new service token for Rigging in HomePort (Admin > API tokens) and enter it in Settings > Portals.",
            HomePortCheck.Problem(new HomePortSnapshot(null, null, now, refused, "auth.token-refused")));
        Assert.Equal((false, "HomePort didn't accept the token (HTTP 401)."),
            HomePortCheck.Describe(new HomePortSnapshot(null, null, now, "HomePort didn't accept the token (HTTP 401).")));
    }

    [Fact]
    public void Routes_the_gate_does_not_serve_are_a_problem_and_owners_read_as_one_line()
    {
        var app = Compute(null, Host("h1", Snapshot(Container("quiet", "traefik/whoami")))).App("container:quiet");
        var notServed = new RouteStatus(RouteState.NotServed,
            [Gate("a.example.com", "http://quiet:80") with { Served = false, Owner = HomePortOwner.HomePort }],
            "a.example.com: set up in HomePort, but the gate isn't serving it (managed in HomePort)");
        var mixed = notServed with { Routes = [.. notServed.Routes, Gate("b.example.com", "http://quiet:80") with { Owner = HomePortOwner.Rigging }] };

        Assert.Equal(("not served", ChipTone.Warning), (StatusChips.Route(notServed).Label, StatusChips.Route(notServed).Tone));
        Assert.Equal(notServed.Text, StatusChips.Route(notServed).Explanation);
        Assert.True(StatusChips.HasProblem(app with { Route = notServed }));
        Assert.Equal("managed in HomePort", StatusChips.RouteOwner(notServed));
        Assert.Equal("managed by several", StatusChips.RouteOwner(mixed));
        Assert.Null(StatusChips.RouteOwner(app.Route));
    }

    [Fact]
    public void The_tab_chip_carries_owner_docked_and_who_sees()
    {
        Tab plex = new("Plex", "https://plex.example.com", "Media", Owner: HomePortOwner.Rigging, Docked: true, Group: 1, GroupMax: 0);
        var found = new TabStatus(TabState.Found, [plex],
            "Plex (Media): docked, seen by Admins and Co-Admins (managed by Rigging)");

        var chip = StatusChips.Tab(found);

        Assert.Equal(("Plex", ChipTone.Good), (chip.Label, chip.Tone));
        Assert.Equal("HomePort tab: Plex (Media): docked, seen by Admins and Co-Admins (managed by Rigging)", chip.Explanation);
        Assert.Equal("managed by Rigging, docked, seen by Admins and Co-Admins", StatusChips.TabNote(found));
    }

    [Fact]
    public void Several_tabs_share_one_owner_line_and_leave_who_sees_to_the_details()
    {
        Tab a = new("A", "https://a.example.com", null, Owner: HomePortOwner.HomePort, Group: 0, GroupMax: 0);
        Tab b = new("B", "https://a.example.com/b", null, Owner: HomePortOwner.External, Group: 999, GroupMax: 0);
        Tab off = new("Off", "https://a.example.com/off", null, Enabled: false, Owner: HomePortOwner.Rigging, Docked: true);

        Assert.Equal("managed by several", StatusChips.TabNote(new TabStatus(TabState.Found, [a, b, off], "")));
        Assert.Equal("managed in HomePort, seen by Admins only", StatusChips.TabNote(new TabStatus(TabState.Found, [a, off], "")));
        Assert.Equal("managed by Rigging, docked", StatusChips.TabNote(new TabStatus(TabState.Disabled, [off], "")));
        Assert.Null(StatusChips.TabNote(new TabStatus(TabState.None, [], "No tab")));
    }

    [Theory]
    [InlineData(HealthVerdict.Unhealthy, ContainerHealth.NoCheck, GateHealth.Unhealthy, 503, "HTTP 503 at the gate", ChipTone.Bad)]
    [InlineData(HealthVerdict.Unhealthy, ContainerHealth.NoCheck, GateHealth.Unhealthy, null, "gate can't reach it", ChipTone.Bad)]
    [InlineData(HealthVerdict.Unhealthy, ContainerHealth.SomeUnhealthy, GateHealth.Unhealthy, 503, "unhealthy", ChipTone.Bad)]
    [InlineData(HealthVerdict.Healthy, ContainerHealth.NoCheck, GateHealth.Healthy, 401, "healthy", ChipTone.Good)]
    [InlineData(HealthVerdict.Unknown, ContainerHealth.NoCheck, GateHealth.Unknown, null, "not checked yet", ChipTone.Neutral)]
    [InlineData(HealthVerdict.NotRunning, ContainerHealth.NotRunning, null, null, "not running", ChipTone.Bad)]
    public void The_health_chip_follows_the_overall_verdict(
        HealthVerdict overall, ContainerHealth containers, GateHealth? gate, int? code, string label, ChipTone tone)
    {
        var chip = StatusChips.Health(new HealthStatus(overall, containers, gate, code, 1, 1, "the sentence"));

        Assert.Equal((label, tone, "the sentence"), (chip.Label, chip.Tone, chip.Explanation));
    }
}
