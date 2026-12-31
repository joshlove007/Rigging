using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Wiring;
using static Rigging.Tests.Status.Inv;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>UX-011: apps stopped on purpose aren't listed as problems, and one that's down can be quieted and shown again.</summary>
public sealed class QuietAppTests
{
    private static ContainerInfo Stopped(string name, long? exitCode, string? project = null) =>
        Container(name, project: project, state: ContainerState.Exited, exitCode: exitCode);

    private static AppStatus One(HomePortSnapshot? homePort, params ContainerInfo[] containers) =>
        Assert.Single(Compute(homePort, Host("h1", Snapshot(containers), ["192.168.0.10"])));

    [Theory]
    [InlineData(0L, true)]
    [InlineData(137L, true)]
    [InlineData(143L, true)]
    [InlineData(1L, false)]
    [InlineData(139L, false)]
    [InlineData(null, false)]
    public void A_cleanly_stopped_app_with_no_route_is_not_a_problem(long? exitCode, bool onPurpose)
    {
        var app = One(null, Stopped("web", exitCode));
        var row = new AppRow(app, "nas", []);

        Assert.Equal(onPurpose, app.StoppedOnPurpose);
        Assert.Equal(("Stopped", onPurpose ? Tone.Neutral : Tone.Bad), AppFacts.State(app));
        Assert.Equal(!onPurpose, AppFacts.Issues(row).Any(i => i.App == ("h1", app.AppId)));
        Assert.Equal(!onPurpose, StatusChips.HasProblem(app));
    }

    [Fact]
    public void An_app_with_a_route_or_one_container_still_up_is_still_a_problem()
    {
        Assert.False(One(HomePort(Gate("web.example.com", "http://192.168.0.10:8080")),
            Stopped("web", 0) with { Ports = [Port("0.0.0.0", 8080, 80)] }).StoppedOnPurpose);
        Assert.False(One(null, Container("web", project: "media"), Stopped("db", 0, "media")).StoppedOnPurpose);
        Assert.False(One(null, Stopped("web", 0, "media"), Stopped("db", 1, "media")).StoppedOnPurpose);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void Running_out_of_memory_or_failing_to_start_is_not_a_stop_on_purpose(bool outOfMemory, bool startFailed) =>
        Assert.False(One(null, Stopped("web", 137) with { Runtime = new ContainerRuntime(0, outOfMemory, null, null, startFailed) })
            .StoppedOnPurpose);

    [Fact]
    public void Nothing_is_taken_as_on_purpose_while_homeports_routes_are_unknown() =>
        Assert.False(One(new HomePortSnapshot(null, null, Now, "no answer"), Stopped("web", 0)).StoppedOnPurpose);

    [Fact]
    public async Task A_quieted_app_stays_quiet_until_it_is_up_again()
    {
        await using var harness = await StatusHarness.CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(Stopped("web", 1)));
        var service = harness.CreateService();
        async Task<AppRow> RowAsync() => Assert.Single((await service.RefreshAsync(Ct)).Apps);
        var down = await RowAsync();
        Assert.Contains(AppFacts.Issues(down), i => i.App is not null);

        await harness.WithDbAsync((db, _) => QuietApps.QuietAsync(db, "h1", down.Status.AppId, "web on nas", "admin", null, Ct));
        var quiet = await RowAsync();

        Assert.True(quiet.Status.Quiet);
        Assert.Equal(("Stopped", Tone.Neutral), AppFacts.State(quiet.Status));
        Assert.Equal("quieted", AppFacts.StateDetail(quiet.Status));
        Assert.DoesNotContain(AppFacts.Issues(quiet), i => i.App is not null);

        // It comes back up: listed again, so the next time it goes down is news.
        await harness.WithDbAsync(async (db, _) =>
        {
            var record = await db.Inventories.AsTracking().SingleAsync(Ct);
            record.SnapshotJson = JsonSerializer.Serialize(Snapshot(Container("web")), RiggingJson.Options);
            await db.SaveChangesAsync(Ct);
        });

        Assert.False((await RowAsync()).Status.Quiet);
        await harness.WithDbAsync(async (db, _) =>
        {
            Assert.Empty(await QuietApps.ListAsync(db, Ct));
            Assert.Equal([QuietApps.QuietAction, QuietApps.ShownAction],
                await db.Audit.OrderBy(a => a.Id).Select(a => a.Action).ToListAsync(Ct));
        });
    }

    [Fact]
    public async Task Show_again_undoes_it_and_it_can_be_quieted_again()
    {
        await using var harness = await StatusHarness.CreateAsync();
        await harness.WithDbAsync(async (db, _) =>
        {
            await QuietApps.QuietAsync(db, "h1", "compose:media", "media on nas", "admin", null, Ct);
            Assert.Equal([("h1", "compose:media")], await QuietApps.ListAsync(db, Ct));
            await QuietApps.ShowAsync(db, "h1", "compose:media", "media on nas", "admin", null, Ct);
            Assert.Empty(await QuietApps.ListAsync(db, Ct));
            await QuietApps.QuietAsync(db, "h1", "compose:media", "media on nas", "admin", null, Ct);
            Assert.Single(await QuietApps.ListAsync(db, Ct));
        });
    }

    [Fact]
    public async Task A_rigged_app_that_stopped_cleanly_is_still_listed()
    {
        await using var harness = await StatusHarness.CreateAsync();
        await harness.AddHostAsync("h1", "nas", Snapshot(Stopped("web", 0)));
        var service = harness.CreateService();
        var id = Assert.Single((await service.RefreshAsync(Ct)).Apps).Status.AppId;
        await harness.WithDbAsync(async (db, _) =>
        {
            db.Settings.Add(new Setting { Key = WiringStore.Key("h1", id), Value = "{}" });
            await db.SaveChangesAsync(Ct);
        });

        var app = Assert.Single((await service.RefreshAsync(Ct)).Apps).Status;

        Assert.False(app.StoppedOnPurpose);
        Assert.Equal(("Stopped", Tone.Bad), AppFacts.State(app));
    }

    [Fact]
    public async Task The_overview_quiets_in_one_click_and_lists_what_was_quieted_with_its_undo()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "quiet");
        var token = await AddSessionAsync(factory, admin.Id);
        async Task DbAsync(Func<RiggingDb, Task> action)
        {
            await using var scope = factory.Services.CreateAsyncScope();
            await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
        }

        await DbAsync(async db =>
        {
            db.Hosts.Add(new AgentHost
            {
                Id = "h1",
                Name = "nas",
                AgentSigningKey = "key",
                Fingerprint = "otter maple comet lunar pilot ember",
                PairedAt = DateTimeOffset.UtcNow,
            });
            db.Inventories.Add(new InventoryRecord
            {
                HostId = "h1",
                TakenAt = DateTimeOffset.UtcNow,
                SnapshotJson = JsonSerializer.Serialize(Snapshot(Stopped("web", 1)), RiggingJson.Options),
            });
            await db.SaveChangesAsync(Ct);
        });
        using var client = Client(factory, cookies: false);
        async Task<string> OverviewAsync()
        {
            // The page shows the last report while it works out a new one, so have the new one ready.
            await factory.Services.GetRequiredService<StatusService>().RefreshAsync(Ct);
            using var page = await GetWithSessionAsync(client, "/", token);
            return await page.Content.ReadAsStringAsync(Ct);
        }

        var before = await OverviewAsync();
        Assert.Contains("web is stopped", before, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Quiet: web is stopped\"", before, StringComparison.Ordinal);

        await DbAsync(db => QuietApps.QuietAsync(db, "h1", "container:web", "web on nas", "admin", null, Ct));
        var after = await OverviewAsync();
        Assert.DoesNotContain("web is stopped", after, StringComparison.Ordinal);
        Assert.Contains("1 quieted app", after, StringComparison.Ordinal);
        Assert.Contains("aria-label=\"Show web again\"", after, StringComparison.Ordinal);
    }
}
