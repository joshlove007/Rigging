using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Agents;
using Rigging.Web.Vpn;
using Inv = Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Vpn;

/// <summary>The one-click restart, from the control plane through a connected agent to Arcane.</summary>
public sealed class VpnRestartTests
{
    [Fact]
    public async Task The_vpn_restarts_first_then_the_apps_on_its_network_and_stopped_ones_stay_stopped()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () =>
        [
            Vpn(), Rider("qbittorrent"), Rider("sonarr"), Rider("old", ContainerState.Exited),
            Rider("radarr", ContainerState.Exited) with { Runtime = new ContainerRuntime(0, false, null, null, true) },
        ];

        var result = await RestartAsync(h);

        Assert.True(result.Ok, result.Message);
        // One Docker couldn't start restarts too; one that was stopped stays so.
        Assert.Equal("Restarted gluetun, then qbittorrent, radarr, sonarr. Didn't restart old: not running before.", result.Message);
        Assert.Equal(["id-gluetun", "id-qbittorrent", "id-radarr", "id-sonarr"], Restarted(h));
        var audit = await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().Where(a => a.Action.StartsWith("vpn.restart")).OrderBy(a => a.Id).ToListAsync(h.Ct));
        Assert.Equal(["vpn.restart", "vpn.restart.result"], audit.Select(a => a.Action));
        Assert.All(audit, a => Assert.Equal(EngineHarness.Admin.Name, a.Actor));
    }

    [Fact]
    public async Task Without_arcane_nothing_is_restarted()
    {
        await using var h = await EngineHarness.StartAsync();
        h.Docker.Containers = () => [Vpn(), Rider("qbittorrent")];

        var result = await RestartAsync(h);

        Assert.False(result.Ok);
        Assert.Contains("goes through Arcane", result.Message, StringComparison.Ordinal);
        Assert.Empty(h.Arcane.Requests);
    }

    [Fact]
    public async Task An_app_arcane_cant_restart_is_named_and_the_others_still_restart()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(), Rider("qbittorrent"), Rider("sonarr")];
        h.Arcane.Backups = (_, path, _) => path.Contains("id-qbittorrent", StringComparison.Ordinal)
            ? (System.Net.HttpStatusCode.InternalServerError, "{}") : null;

        var result = await RestartAsync(h);

        Assert.False(result.Ok);
        Assert.Contains("couldn't restart qbittorrent, which has no network until it is. Restarted sonarr.", result.Message, StringComparison.Ordinal);
        Assert.Equal(3, Restarted(h).Count);
    }

    [Fact]
    public async Task A_vpn_that_doesnt_come_back_leaves_its_apps_alone()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(ContainerState.Exited), Rider("qbittorrent")];

        var result = await RestartAsync(h);

        Assert.False(result.Ok);
        Assert.Contains("didn't start again", result.Message, StringComparison.Ordinal);
        Assert.Equal(["id-gluetun"], Restarted(h));
    }

    [Fact]
    public async Task An_unhealthy_vpn_still_gets_its_apps_restarted_and_is_said_to_be_unhealthy()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(health: HealthState.Unhealthy), Rider("qbittorrent")];

        var result = await RestartAsync(h);

        Assert.True(result.Ok, result.Message);
        Assert.Contains("gluetun is still unhealthy.", result.Message, StringComparison.Ordinal);
        Assert.Equal(["id-gluetun", "id-qbittorrent"], Restarted(h));
    }

    [Fact]
    public async Task A_vpn_that_started_again_though_arcane_didnt_confirm_it_still_gets_its_apps_restarted()
    {
        await using var h = await StartAsync();
        var started = DateTimeOffset.UnixEpoch;
        h.Docker.Containers = () => [Vpn() with { Runtime = new ContainerRuntime(0, false, started, null, false) }, Rider("qbittorrent")];
        h.Arcane.Backups = (_, path, _) =>
        {
            if (!path.Contains("id-gluetun", StringComparison.Ordinal))
            {
                return null;
            }

            started = started.AddHours(1);
            return (System.Net.HttpStatusCode.InternalServerError, "{}");
        };

        var result = await RestartAsync(h);

        Assert.True(result.Ok, result.Message);
        Assert.Contains("Arcane didn't confirm that restart, but it did start again.", result.Message, StringComparison.Ordinal);
        Assert.Equal(["id-gluetun", "id-qbittorrent"], Restarted(h));
    }

    [Fact]
    public async Task A_vpn_restart_arcane_fails_names_the_apps_that_may_have_no_network()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(), Rider("qbittorrent"), Rider("sonarr")];
        h.Arcane.Backups = (_, _, _) => (System.Net.HttpStatusCode.InternalServerError, "{}");

        var result = await RestartAsync(h);

        Assert.False(result.Ok);
        Assert.Contains("Arcane didn't confirm restarting gluetun", result.Message, StringComparison.Ordinal);
        Assert.Contains("qbittorrent, sonarr have no network until they're restarted.", result.Message, StringComparison.Ordinal);
        Assert.Equal(["id-gluetun"], Restarted(h));
    }

    // What the real Docker client throws: an error answer, a slow one, and one that's too large.
    [Theory]
    [InlineData(typeof(HttpRequestException))]
    [InlineData(typeof(TimeoutException))]
    [InlineData(typeof(InvalidDataException))]
    public async Task A_docker_error_while_the_vpn_comes_back_is_waited_out(Type error)
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(), Rider("qbittorrent")];
        h.Docker.InspectError = (Exception)Activator.CreateInstance(error)!;
        h.Docker.InspectFails = 3;

        var result = await RestartAsync(h);

        Assert.True(result.Ok, result.Message);
        Assert.Equal(["id-gluetun", "id-qbittorrent"], Restarted(h));
    }

    [Fact]
    public async Task A_vpn_that_cant_be_checked_in_time_names_the_apps_left_alone()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(), Rider("qbittorrent")];
        h.Docker.InspectFails = int.MaxValue;

        var result = await RestartAsync(h);

        Assert.False(result.Ok);
        Assert.Contains("couldn't check that gluetun came back", result.Message, StringComparison.Ordinal);
        Assert.Contains("qbittorrent", result.Message, StringComparison.Ordinal);
        Assert.Equal(["id-gluetun"], Restarted(h));
    }

    [Theory]
    [InlineData("web")]
    [InlineData("nothing")]
    public async Task Only_a_vpn_container_can_be_named(string container)
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(), Inv.Container("web")];

        var result = await RestartAsync(h, container);

        Assert.False(result.Ok);
        Assert.Equal("This host has no VPN container by that name.", result.Message);
        Assert.Empty(h.Arcane.Requests);
    }

    [Fact]
    public async Task Arcane_on_the_vpn_stops_the_restart_before_it_starts()
    {
        await using var h = await StartAsync();
        h.Docker.Containers = () => [Vpn(), Rider("arcane", image: "ghcr.io/getarcaneapp/arcane")];

        var result = await RestartAsync(h);

        Assert.False(result.Ok);
        Assert.Empty(h.Arcane.Requests);
    }

    private static async Task<EngineHarness> StartAsync()
    {
        var h = await EngineHarness.StartAsync();
        var key = Path.GetTempFileName();
        File.WriteAllText(key, h.Arcane.ApiKey);
        h.AgentEnvironment["RIGGING_ARCANE_URL"] = "http://192.168.1.10:3552";
        h.AgentEnvironment["RIGGING_ARCANE_API_KEY_FILE"] = key;
        return h;
    }

    private static Task<Rigging.Web.Engine.ServiceResult> RestartAsync(EngineHarness h, string container = "gluetun")
    {
        var actions = h.Get<VpnActions>();
        actions.PollEvery = TimeSpan.FromMilliseconds(20);
        return actions.RestartAsync(h.HostId, "nas", container, EngineHarness.Admin, h.Ct);
    }

    private static List<string> Restarted(EngineHarness h) =>
    [
        .. h.Arcane.Requests.Where(r => r.Line.EndsWith("action=restart", StringComparison.Ordinal))
            .Select(r => r.Line.Split('/')[^1].Split('?')[0]),
    ];

    private static ContainerInfo Vpn(ContainerState state = ContainerState.Running, HealthState health = HealthState.Healthy) =>
        Inv.Container("gluetun", "qmcgaw/gluetun:v3", state: state, health: health, risk: Inv.NoRisk with { CapAdd = ["NET_ADMIN"] });

    private static ContainerInfo Rider(string name, ContainerState state = ContainerState.Running, string image = "example.com/app:1") =>
        Inv.Container(name, image, state: state, risk: Inv.NoRisk with { NetworkContainer = "id-gluetun" });
}
