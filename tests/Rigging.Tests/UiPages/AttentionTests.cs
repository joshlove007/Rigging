using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.UiPages;

public sealed class AttentionTests
{
    [Fact]
    public void The_overview_lists_what_is_wrong_worst_first_and_groups_the_port_bypasses()
    {
        var statuses = Compute(
            HomePort(Gate("sonarr.example.com", "http://192.168.0.10:8989"), Gate("radarr.example.com", "http://192.168.0.10:7878")),
            Host("h1", Snapshot(
                Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)]),
                Container("radarr", ports: [Port("0.0.0.0", 7878, 7878)]),
                Container("db", state: ContainerState.Exited, exitCode: 1)), ["192.168.0.10"]));
        var rows = statuses.Select(s => new AppRow(s, "nas",
            [Container(s.Name, state: s.Name == "db" ? ContainerState.Exited : ContainerState.Running)])).ToList();
        var report = new StatusReport(Now, rows, 2, new HomePortState(true, null), []);

        var issues = Attention.Find(report, [("h2", "pi")]);

        Assert.Equal(
            ["pi is offline", "db is stopped", "2 apps can be opened by port without signing in"],
            issues.Select(i => i.Title));
        Assert.Equal("/hosts/h2", issues[0].Href);
        Assert.Equal("/apps/h1/container%3Adb?tab=containers", issues[1].Href);
        Assert.StartsWith("db: ", issues[1].Detail, StringComparison.Ordinal);
        Assert.Equal("/apps?show=direct", issues[2].Href);
    }

    [Theory]
    [InlineData(ContainerState.Exited, HealthState.None, "media is only partly running")]
    [InlineData(ContainerState.Running, HealthState.Unhealthy, "media is unhealthy")]
    public void An_app_with_something_wrong_is_not_titled_just_running(ContainerState state, HealthState health, string title)
    {
        var web = Container("web", project: "media");
        var db = Container("db", project: "media", state: state, exitCode: state == ContainerState.Exited ? 1 : null) with { Health = health };
        var status = Assert.Single(Compute(HomePort(), Host("h1", Snapshot(web, db))));

        Assert.Contains(AppFacts.Issues(new AppRow(status, "nas", [web, db])), i => i.Title == title);
    }

    [Fact]
    public void Path_mode_and_ipv6_addresses_link_correctly_and_an_unserved_route_is_reported()
    {
        Assert.Equal("https://home.example.com/sonarr/", AppFacts.RouteUrl("home.example.com", "/sonarr"));
        Assert.Equal("https://[fd00::10]/", AppFacts.RouteUrl("fd00::10"));

        var container = Container("web", ports: [Port("0.0.0.0", 8080, 80)]);
        var homePort = HomePort(
            Gate("a.example.com", "http://192.168.0.10:8080"),
            Gate("b.example.com", "http://192.168.0.10:8080") with { Served = false });
        var status = Assert.Single(Compute(homePort, Host("h1", Snapshot(container), ["192.168.0.10"])));

        Assert.Contains(AppFacts.Issues(new AppRow(status, "nas", [container])), i => i.Title == "web's address isn't being served");
    }

    [Fact]
    public void Without_homeport_the_overview_says_to_connect_it()
    {
        var report = new StatusReport(Now, [], 1, HomePortState.NotConfigured, []);

        var issue = Assert.Single(Attention.Find(report, []));

        Assert.Equal(("HomePort isn't connected", "/settings/portals"), (issue.Title, issue.Href));
    }

    [Theory]
    [InlineData("0.0.0.0", "Port 8080")]
    [InlineData("127.0.0.1", "This host only")]
    public void An_app_without_a_route_is_described_by_how_it_can_be_reached(string hostIp, string label)
    {
        var container = Container("web", ports: [Port(hostIp, 8080, 80)]);
        var status = Assert.Single(Compute(HomePort(), Host("h1", Snapshot(container))));

        Assert.Equal(label, AppFacts.Access(new AppRow(status, "nas", [container])).Label);
    }
}
