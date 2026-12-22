using Microsoft.EntityFrameworkCore;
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
    public void Unknown_columns_say_why_and_icons_come_only_from_the_index()
    {
        var statuses = Compute(null, Host("h1", Snapshot(Container("sonarr", "linuxserver/sonarr"), Container("mystery", "example/mystery"))));
        var sonarr = statuses.App("container:sonarr");
        var mystery = statuses.App("container:mystery");

        Assert.Equal(new Uri("https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/sonarr.svg"), StatusChips.IconUrl(sonarr));
        Assert.Null(StatusChips.IconUrl(mystery));
        Assert.Equal("M", StatusChips.Initial(mystery.Name));
        Assert.Equal("gate only · configured: unknown", StatusChips.SignIn(sonarr.SignIn).Label);
        Assert.Equal("unknown", StatusChips.Address(sonarr.Address).Label);
        Assert.Contains(StatusChips.UnknownReasons(sonarr), r => r.StartsWith("Address: HomePort isn't connected", StringComparison.Ordinal));
        Assert.Contains(StatusChips.UnknownReasons(sonarr), r => r.StartsWith("Backups:", StringComparison.Ordinal));
    }

    [Fact]
    public void Homeport_test_connection_gives_counts_or_the_problem()
    {
        var now = DateTimeOffset.UtcNow;
        Assert.Equal((true, "Connected: 1 gate app and 2 tabs."),
            HomePortCheck.Describe(new HomePortSnapshot([Gate("a.example.com", "a:80")], [new Tab("A", "https://a", null), new Tab("B", "https://b", null)], now, null)));
        Assert.Equal((false, "Connected: 0 gate apps and tabs aren't available. Tabs: something"),
            HomePortCheck.Describe(new HomePortSnapshot([], null, now, "Tabs: something")));
        Assert.Equal((false, "HomePort didn't accept the token (HTTP 401)."),
            HomePortCheck.Describe(new HomePortSnapshot(null, null, now, "HomePort didn't accept the token (HTTP 401).")));
    }
}
