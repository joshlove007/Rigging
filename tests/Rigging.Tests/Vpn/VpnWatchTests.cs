using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Agents;
using Rigging.Web.Alerts;
using Rigging.Web.Data;
using Rigging.Web.Vpn;
using Inv = Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Vpn;

public sealed class VpnWatchTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 31, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void An_app_has_no_network_once_its_vpn_restarted_or_stopped()
    {
        var rider = Rider("qbittorrent", T0);
        Assert.False(Riders(Vpn(T0.AddMinutes(-1)), rider).Single().LostNetwork);
        Assert.True(Riders(Vpn(T0.AddMinutes(1)), rider).Single().LostNetwork);
        Assert.True(Riders(Vpn(T0.AddMinutes(-1), ContainerState.Exited), rider).Single().LostNetwork);
    }

    [Fact]
    public void A_vpn_is_a_gluetun_or_a_vpn_client_that_others_join()
    {
        var wireguard = Inv.Container("wg", "example.com/wireguard:1", risk: Inv.NoRisk with { CapAdd = ["NET_ADMIN"] });
        var sidecar = Inv.Container("db", risk: Inv.NoRisk with { NetworkContainer = "id-web" });
        var rider = Inv.Container("app", risk: Inv.NoRisk with { NetworkContainer = "wg" });

        Assert.Equal(["wg"], VpnContainers.Find(Inv.Snapshot(wireguard, rider, Inv.Container("web"), sidecar)).Select(c => c.Name));
        Assert.Empty(VpnContainers.Find(Inv.Snapshot(wireguard)));
        var pihole = Inv.Container("wg", "example.com/pihole:1", risk: Inv.NoRisk with { CapAdd = ["NET_ADMIN"] });
        Assert.Empty(VpnContainers.Find(Inv.Snapshot(pihole, rider)));
        Assert.Equal(["stray"], VpnRules.Orphans(Inv.Snapshot(wireguard, rider,
            Inv.Container("stray", risk: Inv.NoRisk with { NetworkContainer = new string('f', 64) }))).Select(c => c.Name));
    }

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7", null, ExitCheck.Home)]
    [InlineData("198.51.100.20", "203.0.113.7", null, ExitCheck.Away)]
    [InlineData("198.51.100.20", null, "198.51.100.20", ExitCheck.Home)]
    [InlineData("198.51.100.20", null, null, ExitCheck.NotChecked)]
    // The home read failed: a typed address that differs proves nothing.
    [InlineData("198.51.100.20", null, "203.0.113.9", ExitCheck.NotChecked)]
    // Only IPv4 is read, so a typed IPv6 address can show home and never away.
    [InlineData("2001:db8::5", "203.0.113.7", "2001:db8::9", ExitCheck.NotChecked)]
    [InlineData("2001:db8::5", "203.0.113.7", "2001:db8::5", ExitCheck.Home)]
    [InlineData("2001:db8::5", "203.0.113.7", null, ExitCheck.NotChecked)]
    [InlineData(null, "203.0.113.7", null, ExitCheck.NotChecked)]
    public void The_exit_is_compared_with_the_addresses_read_and_typed_of_its_own_family(
        string? exit, string? home, string? typed, ExitCheck expected)
    {
        var verdict = VpnRules.Exit(new VpnReading("gluetun", null, exit), new VpnReport(T0, home, null, []),
            typed is null ? [] : [IPAddress.Parse(typed)]);
        Assert.Equal(expected, verdict.Check);
    }

    [Fact]
    public void An_address_looked_up_before_the_vpn_stopped_shows_nothing()
    {
        var verdict = VpnRules.Exit(new VpnReading("gluetun", null, "198.51.100.20", Status: "stopped"),
            new VpnReport(T0, "203.0.113.7", null, []), []);
        Assert.Equal(ExitCheck.NotChecked, verdict.Check);
    }

    [Fact]
    public async Task A_reading_is_not_shown_once_its_old_or_the_agent_is_gone()
    {
        await using var h = await StartReadingAsync();
        var time = new Fixed(DateTimeOffset.UtcNow);
        using var watch = Watching(h, time);
        await watch.ObserveAsync(h.HostId, await SnapshotAsync(h), h.Ct);
        await watch.SettledAsync(h.HostId);
        var host = Assert.Single(await watch.ListAsync(h.Ct));
        Assert.NotNull(host.Report);
        Assert.Equal(time.Now, host.ReadAt);

        time.Now += VpnWatch.StaleAfter;
        host = Assert.Single(await watch.ListAsync(h.Ct));
        Assert.Null(host.Report);
        Assert.Null(host.ReadAt);

        time.Now -= VpnWatch.StaleAfter;
        h.Get<AgentConnections>().Disconnect(h.HostId);
        Assert.Null(Assert.Single(await watch.ListAsync(h.Ct)).Report);
    }

    [Fact]
    public async Task A_reading_under_way_while_the_containers_change_is_dropped()
    {
        await using var h = await StartReadingAsync();
        var hold = h.Gluetun.Hold = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var watch = Watching(h, TimeProvider.System);
        var before = await SnapshotAsync(h);
        await watch.ObserveAsync(h.HostId, before, h.Ct);

        // Recreated while the control server hasn't answered yet.
        await watch.ObserveAsync(h.HostId, before with { Containers = [Vpn(T0.AddHours(1))] }, h.Ct);
        hold.SetResult();
        await watch.SettledAsync(h.HostId);

        Assert.Null(Assert.Single(await watch.ListAsync(h.Ct)).Report);

        // The next look reads it again.
        await watch.ObserveAsync(h.HostId, before with { Containers = [Vpn(T0.AddHours(1))] }, h.Ct);
        await watch.SettledAsync(h.HostId);
        Assert.NotNull(Assert.Single(await watch.ListAsync(h.Ct)).Report);
    }

    private static async Task<EngineHarness> StartReadingAsync()
    {
        var h = await EngineHarness.StartAsync();
        // The app reads the inventory itself when the agent connects. Saved after the record below, it would replace it.
        while (!await AgentTestHost.WithDbAsync(h.App, db => db.Inventories.AnyAsync(h.Ct)))
        {
            await Task.Delay(20, h.Ct);
        }

        h.Docker.Containers = () => [Vpn(T0, ports: [new PortBinding("0.0.0.0", 8000, 8000, "tcp")])];
        h.Gluetun.Servers["192.168.1.10:8000"] = new();
        // The inventory record the list is made from, stored without the app's own watch looking at it.
        Assert.True(await h.Get<InventoryRefresh>().SaveAsync(
            h.HostId, await h.Docker.HostFactsAsync(h.Ct), await SnapshotAsync(h), h.Ct));
        return h;
    }

    private static Task<InventorySnapshot> SnapshotAsync(EngineHarness h) => h.Docker.InventoryListAsync(h.Ct);

    private static VpnWatch Watching(EngineHarness h, TimeProvider time) => new(
        h.Get<IServiceScopeFactory>(), h.Get<AgentConnections>(), time, h.Get<ILogger<VpnWatch>>());

    [Fact]
    public async Task A_vpn_going_out_from_home_is_alerted_once_whatever_the_switches_say()
    {
        Rigging.Agent.Dns.DnsRecords.AllowDocumentationAddresses = true;
        await using var h = await EngineHarness.StartAsync();
        h.Docker.Containers = () => [Vpn(T0, ports: [new PortBinding("0.0.0.0", 8000, 8000, "tcp")]), Rider("qbittorrent", T0.AddMinutes(1))];
        h.Gluetun.Servers["192.168.1.10:8000"] = new() { PublicIp = h.HomeIp };
        var watch = h.Get<VpnWatch>();
        var refresh = h.Get<InventoryRefresh>();

        for (var i = 0; i < 2; i++)
        {
            await refresh.RefreshNowAsync(h.HostId, h.Ct);
            await watch.SettledAsync(h.HostId);
        }

        var entry = await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().SingleAsync(a => a.Action == VpnWatch.LeakAction, h.Ct));
        Assert.Contains("gluetun goes out from your home address.", entry.Details, StringComparison.Ordinal);
        Assert.Contains("go out there too: qbittorrent.", entry.Details, StringComparison.Ordinal);
        var alert = AlertWatcher.Classify(entry)!;
        Assert.Equal(AlertEvent.VpnLeak, alert.Event);
        Assert.False(alert.Tier0);
        Assert.True(new AlertSettings { ContainerProblem = false, Drift = false, ExpiryWarning = false }.IsOn(alert.Event));
        Assert.Contains(watch.Issues(h.HostId, "nas"), i => i.Title == "nas: gluetun goes out from your home address" && i.Href == "/vpn");
        var host = Assert.Single(await watch.ListAsync(h.Ct));
        Assert.Equal(VpnProblemKind.ExitAtHome, Assert.Single(host.Problems).Kind);
        Assert.Equal(ExitCheck.Home,
            VpnRules.Exit(VpnRules.Reading(host.Report, "gluetun"), host.Report, host.TypedAddresses).Check);
    }

    [Fact]
    public async Task An_app_that_stops_using_its_vpn_is_alerted_until_said_to_be_on_purpose()
    {
        await using var factory = new RiggingFactory();
        var time = new Fixed(T0);
        using var watch = await WatchAsync(factory, time);

        await watch.ObserveAsync("h1", Snapshot(Vpn(T0), Rider("qbittorrent", T0.AddMinutes(1))), Ct);
        // Recreated on its own network: a new container without the VPN's.
        var bare = Inv.Container("qbittorrent");
        await watch.ObserveAsync("h1", Snapshot(Vpn(T0), bare), Ct);
        await watch.ObserveAsync("h1", Snapshot(Vpn(T0), bare), Ct);

        var problem = Assert.Single(watch.Problems("h1"));
        Assert.Equal((VpnProblemKind.Bypass, "qbittorrent", true), (problem.Kind, problem.Container, problem.Leak));
        Assert.Single(await AuditAsync(factory, VpnWatch.LeakAction));

        // Rigging restarted: it still remembers, and doesn't say it again.
        using var again = new VpnWatch(factory.Services.GetRequiredService<IServiceScopeFactory>(),
            factory.Services.GetRequiredService<AgentConnections>(), time, factory.Services.GetRequiredService<ILogger<VpnWatch>>());
        await again.ObserveAsync("h1", Snapshot(Vpn(T0), bare), Ct);
        Assert.Single(again.Problems("h1"));
        Assert.Single(await AuditAsync(factory, VpnWatch.LeakAction));

        await again.ForgetAsync("h1", "qbittorrent", EngineHarness.Admin, Ct);
        Assert.Empty(again.Problems("h1"));
        Assert.Single(await AuditAsync(factory, VpnWatch.ForgottenAction));
    }

    [Fact]
    public async Task A_lost_network_is_said_after_two_minutes_not_during_a_restart()
    {
        await using var factory = new RiggingFactory();
        var time = new Fixed(T0);
        using var watch = await WatchAsync(factory, time);
        var lost = Snapshot(Vpn(T0.AddMinutes(1)), Rider("qbittorrent", T0));

        await watch.ObserveAsync("h1", lost, Ct);
        Assert.Equal(VpnProblemKind.LostNetwork, Assert.Single(watch.Problems("h1")).Kind);
        time.Now = T0.AddMinutes(1);
        await watch.ObserveAsync("h1", lost, Ct);
        Assert.Empty(await AuditAsync(factory, VpnWatch.ProblemAction));
        time.Now = T0.AddMinutes(2);
        await watch.ObserveAsync("h1", lost, Ct);
        time.Now = T0.AddMinutes(3);
        await watch.ObserveAsync("h1", lost, Ct);

        var entry = Assert.Single(await AuditAsync(factory, VpnWatch.ProblemAction));
        Assert.Equal(AlertEvent.ContainerProblem, AlertWatcher.Classify(entry)!.Event);
        Assert.Empty(await AuditAsync(factory, VpnWatch.LeakAction));
    }

    [Fact]
    public async Task A_vpn_recreated_under_an_apps_feet_is_said_to_need_a_redeploy()
    {
        await using var factory = new RiggingFactory();
        using var watch = await WatchAsync(factory, new Fixed(T0));
        await watch.ObserveAsync("h1", Snapshot(Vpn(T0), Rider("qbittorrent", T0.AddMinutes(1))), Ct);
        var newVpn = Vpn(T0.AddMinutes(5));
        var stray = Inv.Container("qbittorrent", risk: Inv.NoRisk with { NetworkContainer = new string('a', 64) });

        await watch.ObserveAsync("h1", Snapshot(newVpn, stray), Ct);

        var problem = Assert.Single(watch.Problems("h1"));
        Assert.Equal(VpnProblemKind.LostNetwork, problem.Kind);
        Assert.Contains("a restart can't fix this", problem.Detail, StringComparison.Ordinal);
    }

    private static async Task<VpnWatch> WatchAsync(RiggingFactory factory, TimeProvider time)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        db.Hosts.Add(new AgentHost { Id = "h1", Name = "nas", AgentSigningKey = "key", Fingerprint = "f" });
        await db.SaveChangesAsync(Ct);
        return new(factory.Services.GetRequiredService<IServiceScopeFactory>(), factory.Services.GetRequiredService<AgentConnections>(),
            time, factory.Services.GetRequiredService<ILogger<VpnWatch>>());
    }

    private static Task<List<AuditEntry>> AuditAsync(RiggingFactory factory, string action) =>
        AgentTestHost.WithDbAsync(factory, db => db.Audit.AsNoTracking().Where(a => a.Action == action).ToListAsync(Ct));

    private static IReadOnlyList<VpnRider> Riders(ContainerInfo vpn, ContainerInfo rider) =>
        VpnRules.Read(Snapshot(vpn, rider), null).Single().Riders;

    private static InventorySnapshot Snapshot(params ContainerInfo[] containers) => Inv.Snapshot(containers);

    private static ContainerInfo Vpn(DateTimeOffset started, ContainerState state = ContainerState.Running, PortBinding[]? ports = null) =>
        Inv.Container("gluetun", "qmcgaw/gluetun:v3", state: state, ports: ports, health: HealthState.Healthy,
            risk: Inv.NoRisk with { CapAdd = ["NET_ADMIN"] }) with { Runtime = new ContainerRuntime(0, false, started, null, false) };

    private static ContainerInfo Rider(string name, DateTimeOffset started) =>
        Inv.Container(name, risk: Inv.NoRisk with { NetworkContainer = "id-gluetun" })
            with { Runtime = new ContainerRuntime(0, false, started, null, false) };

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Fixed(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
