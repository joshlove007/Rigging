using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using Rigging.Web.Status.Catalog;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Status;

/// <summary>Which apps Rigging checks over HTTP itself, and how the answer shows (contract C25).</summary>
public sealed class AppChecksTests
{
    private static IReadOnlyList<AppCheckTarget> Targets(
        HomePortSnapshot? homePort, HostInventory host, params (string AppId, string? Path)[] rigged) =>
        AppChecks.Targets([host], Compute(homePort, host), homePort,
            rigged.ToDictionary(r => (host.HostId, r.AppId), r => new RiggedApp(r.Path)), KnownAppIndex.Default);

    private static HostInventory Nas(params ContainerInfo[] containers) => Host("h1", Snapshot(containers), ["192.168.1.10"]);

    private static ContainerInfo Web(string name, int hostPort, int containerPort = 80, string hostIp = "0.0.0.0") =>
        Container(name, ports: [Port(hostIp, hostPort, containerPort)]);

    [Fact]
    public void Without_HomePort_each_apps_web_port_is_checked_at_the_rigged_path_or_the_root()
    {
        var targets = Targets(null, Nas(Web("blog", 8081), Web("wiki", 8082)), ("container:wiki", "/health"));

        Assert.Equal(
            [("container:blog", new HttpProbeTarget("id-blog", 8081, "/")), ("container:wiki", new HttpProbeTarget("id-wiki", 8082, "/health"))],
            targets.OrderBy(t => t.AppId, StringComparer.Ordinal).Select(t => (t.AppId, t.Target)));
    }

    [Theory]
    [InlineData("//192.168.1.20/")]
    [InlineData("https://example.com/")]
    [InlineData("")]
    public void A_stored_path_that_is_not_a_path_is_not_asked_for(string path) =>
        Assert.Equal("/", Assert.Single(Targets(null, Nas(Web("blog", 8081)), ("container:blog", path))).Target.Path);

    [Fact]
    public void The_known_apps_own_port_comes_first_then_the_usual_web_ports()
    {
        var sonarr = Container("sonarr", "linuxserver/sonarr:latest",
            ports: [Port("0.0.0.0", 8080, 80), Port("0.0.0.0", 9000, 8989)]);
        var other = Container("other", ports: [Port("0.0.0.0", 3000, 3000), Port("0.0.0.0", 8443, 443)]);

        var targets = Targets(null, Nas(sonarr, other));

        Assert.Equal(9000, targets.Single(t => t.AppId == "container:sonarr").Target.Port);
        Assert.Equal(8443, targets.Single(t => t.AppId == "container:other").Target.Port);
    }

    [Fact]
    public void A_port_that_may_not_speak_HTTP_is_only_asked_when_a_rigged_app_has_no_other()
    {
        var database = Nas(Web("db", 5432, 5432));

        Assert.Empty(Targets(null, database));
        Assert.Equal(5432, Assert.Single(Targets(null, database, ("container:db", null))).Target.Port);
        Assert.Empty(Targets(null, Nas(Container("two", ports: [Port("0.0.0.0", 5000, 5000), Port("0.0.0.0", 9000, 9000)])),
            ("container:two", null)));
    }

    [Theory]
    [InlineData("http://192.168.1.10:9000", 9000, "/health")]
    [InlineData("https://nas.example.com:9000", 9000, "/health")]
    [InlineData("http://blog:3000", 9000, "/health")]
    [InlineData("http://192.168.1.10:8081", 8081, "/health")]
    // The rigged port isn't published: another is asked, and not for that port's path.
    [InlineData("http://blog:5000", 8081, "/")]
    [InlineData("http://192.168.1.10:7000", 8081, "/")]
    // A rig from before the port was kept.
    [InlineData(null, 8081, "/health")]
    public void The_rigged_path_is_asked_on_the_rigged_port(string? upstream, int port, string path)
    {
        var host = Nas(Container("blog", ports: [Port("0.0.0.0", 8081, 80), Port("0.0.0.0", 9000, 3000)]));

        var target = Assert.Single(AppChecks.Targets([host], Compute(null, host), null,
            new Dictionary<(string, string), RiggedApp> { [("h1", "container:blog")] = new("/health", upstream) },
            KnownAppIndex.Default)).Target;

        Assert.Equal((port, path), (target.Port, target.Path));
    }

    // Another container may publish the named one's inner port on the host.
    [Fact]
    public void An_upstream_naming_a_container_means_that_containers_port()
    {
        var host = Nas(Container("frontend", project: "site", ports: [Port("0.0.0.0", 8080, 80)]),
            Container("backend", project: "site", ports: [Port("0.0.0.0", 9000, 8080)]));

        var target = Assert.Single(AppChecks.Targets([host], Compute(null, host), null,
            new Dictionary<(string, string), RiggedApp> { [("h1", "compose:site")] = new("/health", "http://backend:8080") },
            KnownAppIndex.Default)).Target;

        Assert.Equal((9000, "/health"), (target.Port, target.Path));
    }

    [Fact]
    public void Nothing_is_asked_that_the_LAN_cannot_reach_or_that_is_not_running()
    {
        var targets = Targets(null, Nas(
            Web("loopback", 8081, hostIp: "127.0.0.1"),
            Web("public", 8082, hostIp: "203.0.113.5"),
            Web("unpublished", 0),
            Container("udp", ports: [Port("0.0.0.0", 8083, 80, "udp")]),
            Web("stopped", 8084) with { State = ContainerState.Exited },
            Web("uninspected", 8085) with { Inspected = false }));

        Assert.Empty(targets);
    }

    [Fact]
    public void With_HomePort_only_apps_it_does_not_list_are_checked()
    {
        var homePort = HomePort(Gate("blog.example.com", "http://192.168.1.10:8081"));

        var targets = Targets(homePort, Nas(Web("blog", 8081), Web("wiki", 8082)));

        Assert.Equal("container:wiki", Assert.Single(targets).AppId);
    }

    [Theory]
    [InlineData("http://nas.example.com:8082", false)]
    [InlineData("http://host.docker.internal:8082", false)]
    [InlineData("http://nas.example.com:9999", true)]
    [InlineData("http://192.168.1.50:8082", true)]
    public void A_route_by_a_name_Rigging_cannot_place_may_be_the_app_on_its_port(string upstream, bool checkedByRigging) =>
        Assert.Equal(checkedByRigging,
            Targets(HomePort(Gate("wiki.example.com", upstream)), Nas(Web("wiki", 8082))).Count == 1);

    // One public name, two paths: the one that's placed says nothing about the other.
    [Fact]
    public void Each_route_is_placed_on_its_own()
    {
        var homePort = HomePort(
            Gate("nas.example.com", "http://192.168.1.10:8081") with { PathPrefix = "/blog" },
            Gate("nas.example.com", "http://nas.example.com:8082") with { PathPrefix = "/wiki" });

        Assert.Empty(Targets(homePort, Nas(Web("blog", 8081), Web("wiki", 8082))));
    }

    [Fact]
    public void A_route_by_name_to_any_of_an_apps_ports_may_be_that_app() =>
        Assert.Empty(Targets(HomePort(Gate("blog.example.com", "https://nas.example.com:8443")),
            Nas(Container("blog", ports: [Port("0.0.0.0", 8081, 80), Port("0.0.0.0", 8443, 443)]))));

    [Fact]
    public void Nothing_is_checked_while_HomePorts_routes_are_unknown()
    {
        Assert.Empty(Targets(new HomePortSnapshot(null, null, Now, "no answer"), Nas(Web("blog", 8081))));
        // Nor on a host whose address isn't known: a route to it couldn't be recognised.
        Assert.Empty(Targets(HomePort(Gate("blog.example.com", "http://192.168.1.10:8081")), Host("h1", Snapshot(Web("blog", 8081)))));
    }

    [Theory]
    [InlineData(HttpProbeOutcome.Answered, 200, HealthState.None, HealthVerdict.Healthy, "healthy")]
    [InlineData(HttpProbeOutcome.Answered, 404, HealthState.None, HealthVerdict.Healthy, "healthy")]
    [InlineData(HttpProbeOutcome.Answered, 503, HealthState.None, HealthVerdict.Unhealthy, "HTTP 503")]
    [InlineData(HttpProbeOutcome.Answered, 503, HealthState.Healthy, HealthVerdict.Unhealthy, "HTTP 503")]
    [InlineData(HttpProbeOutcome.NoAnswer, null, HealthState.None, HealthVerdict.Unhealthy, "no answer")]
    [InlineData(HttpProbeOutcome.Refused, null, HealthState.Healthy, HealthVerdict.Unhealthy, "no answer")]
    [InlineData(HttpProbeOutcome.Refused, null, HealthState.Starting, HealthVerdict.Starting, "starting")]
    [InlineData(HttpProbeOutcome.Answered, 200, HealthState.Unhealthy, HealthVerdict.Unhealthy, "unhealthy")]
    [InlineData(HttpProbeOutcome.Unreachable, null, HealthState.None, HealthVerdict.NoCheck, "no check")]
    [InlineData(HttpProbeOutcome.Unreachable, null, HealthState.Healthy, HealthVerdict.Healthy, "healthy")]
    [InlineData(HttpProbeOutcome.NoAddress, null, HealthState.None, HealthVerdict.NoCheck, "no check")]
    public void The_check_decides_health_only_when_it_says_something_about_the_app(
        HttpProbeOutcome outcome, int? status, HealthState docker, HealthVerdict verdict, string label)
    {
        var health = StatusColumns.Health([Container("web", health: docker)], [], check: new AppCheck(8081, "/", outcome, status));

        Assert.Equal(verdict, health.Overall);
        Assert.Equal(label, StatusChips.Health(health).Label);
    }

    [Fact]
    public void The_text_says_what_was_asked_and_what_came_back()
    {
        string Text(HttpProbeOutcome outcome, int? status = null, string path = "/") =>
            StatusColumns.Health([Container("web")], [], check: new AppCheck(8081, path, outcome, status)).Text;

        Assert.EndsWith("; Rigging's check: HTTP 200 from port 8081", Text(HttpProbeOutcome.Answered, 200), StringComparison.Ordinal);
        Assert.EndsWith("; Rigging's check: the app answers HTTP 502 on /health on port 8081",
            Text(HttpProbeOutcome.Answered, 502, "/health"), StringComparison.Ordinal);
        Assert.EndsWith("; Rigging's check: nothing accepts connections on port 8081", Text(HttpProbeOutcome.Refused), StringComparison.Ordinal);
        Assert.EndsWith("; Rigging couldn't connect to port 8081 to check it", Text(HttpProbeOutcome.Unreachable), StringComparison.Ordinal);
    }

    [Fact]
    public void A_stopped_app_stays_stopped_whatever_the_check_said() =>
        Assert.Equal(HealthVerdict.NotRunning, StatusColumns.Health(
            [Container("web", state: ContainerState.Exited)], [], check: new AppCheck(8081, "/", HttpProbeOutcome.Answered, 200)).Overall);
}
