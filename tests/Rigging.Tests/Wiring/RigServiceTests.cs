using Rigging.Contracts;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Tests.Wiring;

/// <summary>A compose project with several services: Rig asks which one people open (UX-014).</summary>
public sealed class RigServiceTests
{
    private static readonly HostWiring Lan = new(false, null, ["192.168.1.10"]);

    [Fact]
    public void Each_service_is_picked_on_its_own_and_the_openable_web_ones_come_first()
    {
        ContainerInfo[] app =
        [
            Container("database", new PortBinding("0.0.0.0", 5432, 5432, "tcp")),
            Container("metrics", new PortBinding("0.0.0.0", 9100, 9100, "tcp")),
            Container("server", new PortBinding("0.0.0.0", 2283, 3000, "tcp")),
            Container("admin", new PortBinding("127.0.0.1", 8081, 80, "tcp")),
            Container("worker"),
        ];

        var services = UpstreamPicker.Services(app, app, Lan, []);

        Assert.Equal(["server", "metrics", "admin", "database", "worker"], services.Select(s => s.Name));
        Assert.Equal(["http://192.168.1.10:2283", "http://192.168.1.10:9100", null, null, null], services.Select(s => s.Choice.Upstream));
        Assert.Equal(UpstreamGap.LoopbackOnly, services[2].Choice.Gap);
    }

    [Fact]
    public void One_service_with_several_containers_asks_nothing()
    {
        ContainerInfo[] app = [Container("web", new PortBinding("0.0.0.0", 8080, 80, "tcp")), Container("web")];

        Assert.Empty(UpstreamPicker.Services(app, app, Lan, []));
    }

    [Fact]
    public void With_several_to_choose_from_Rig_waits_for_one()
    {
        var found = new UpstreamChoice("http://192.168.1.10:2283", "Published.");
        var form = new RigForm(
            "h1", "photos.example.com", "Photos", null, NewCategory: false, HomePort: true, HomePortProblem: null,
            Gate: true, Tab: true, Dns: true, Zones: ["example.com"], Proxies: 0, Proxy: null, ProxyKnowsGate: false,
            Upstream: null, Suggested: found, HealthPath: null, Record: null, Taken: new HashSet<string>(), ChooseFrom: "immich");

        Assert.Equal("Choose which part of immich people should open.", RigPreflight.Check(form)!.Text);
        Assert.Null(RigPreflight.Check(form with { Upstream = "http://192.168.1.10:2283" }));
        // Without a gate or a reverse proxy nothing is sent to it.
        Assert.Null(RigPreflight.Check(form with { Gate = false }));
    }

    private static ContainerInfo Container(string service, params PortBinding[] ports) => new(
        service, $"/immich-{service}-1", ContainerState.Running, HealthState.None, "unless-stopped", DateTimeOffset.UnixEpoch,
        new ImageInfo($"example/{service}:1", null), new ComposeInfo("immich", service, null, [], null), ports, [], [], [],
        new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []));
}
