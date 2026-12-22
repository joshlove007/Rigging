using Rigging.Web.HomePort;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Status;

public sealed class EndpointMatchingTests
{
    private static readonly string[] Lan = ["192.168.0.10"];

    [Fact]
    public void A_host_address_and_published_port_is_an_exact_match()
    {
        var host = Host("h1", Snapshot(
            Container("sonarr", "lscr.io/linuxserver/sonarr", ports: [Port("0.0.0.0", 8989, 8989)]),
            Container("radarr", "lscr.io/linuxserver/radarr", ports: [Port("0.0.0.0", 7878, 7878)])), Lan);

        var statuses = Compute(HomePort(Gate("sonarr.example.com", "http://192.168.0.10:8989", "Admins only")), host);

        var sonarr = statuses.App("container:sonarr");
        Assert.Equal(AddressState.Known, sonarr.Address.State);
        Assert.Equal(["sonarr.example.com"], sonarr.Address.Hosts);
        Assert.Equal(RouteState.Routed, sonarr.Route.State);
        Assert.Equal("sonarr.example.com: Admins only", sonarr.Route.Text);
        Assert.Equal(AddressState.None, statuses.App("container:radarr").Address.State);
        Assert.Equal(RouteState.None, statuses.App("container:radarr").Route.State);
    }

    [Fact]
    public void A_port_bound_to_another_address_of_the_host_does_not_match()
    {
        var host = Host("h1", Snapshot(Container("app", ports: [Port("192.168.0.10", 8080, 80)])), ["192.168.0.10", "192.168.0.11"]);

        Assert.Equal(AddressState.Known, Compute(HomePort(Gate("a.example.com", "192.168.0.10:8080")), host).App("container:app").Address.State);
        Assert.Equal(AddressState.None, Compute(HomePort(Gate("a.example.com", "192.168.0.11:8080")), host).App("container:app").Address.State);
    }

    [Theory]
    [InlineData("http://localhost:2283", true, AddressState.Known)]
    [InlineData("http://127.0.0.1:2283", true, AddressState.Known)]
    [InlineData("http://host.docker.internal:2283", true, AddressState.Known)]
    [InlineData("http://localhost:2283", false, AddressState.None)]
    public void Loopback_upstreams_mean_this_host_only_when_the_edge_runs_here(string upstream, bool edge, AddressState expected)
    {
        var host = Host("h1", Snapshot(Container("immich", ports: [Port("127.0.0.1", 2283, 2283)])), Lan, edge);

        Assert.Equal(expected, Compute(HomePort(Gate("photos.example.com", upstream)), host).App("container:immich").Address.State);
    }

    [Fact]
    public void A_container_name_or_alias_with_a_container_port_is_an_exact_match()
    {
        var host = Host("h1", Snapshot(
            Container("immich_server", "ghcr.io/immich-app/immich-server:v2", "immich", "immich-server", networks: [Net("edge", "photos-backend")]),
            Container("immich_db", "postgres:16", "immich", "database", networks: [Net("immich_default")])));

        foreach (var upstream in new[] { "http://immich_server:2283", "http://immich-server:2283", "photos-backend:2283" })
        {
            var immich = Compute(HomePort(Gate("photos.example.com", upstream)), host).App("compose:immich");
            Assert.Equal(AddressState.Known, immich.Address.State);
            Assert.Equal("immich", immich.Known?.Id);
        }
    }

    [Fact]
    public void The_same_alias_on_two_networks_is_unknown_for_both_apps()
    {
        var host = Host("h1", Snapshot(
            Container("api-one", project: "one", service: "api", ports: [Port("127.0.0.1", 3001, 3000)], networks: [Net("front", "api")]),
            Container("api-two", project: "two", service: "api", ports: [Port("127.0.0.1", 3002, 3000)], networks: [Net("back", "api")])));

        var statuses = Compute(HomePort(Gate("api.example.com", "http://api:3000")), host);

        foreach (var app in new[] { statuses.App("compose:one"), statuses.App("compose:two") })
        {
            Assert.Equal(AddressState.Unknown, app.Address.State);
            Assert.Empty(app.Address.Hosts);
            Assert.Contains("more than one app (one, two)", app.Address.Text, StringComparison.Ordinal);
            Assert.Equal(RouteState.Unknown, app.Route.State);
            Assert.Empty(app.Dns);
            Assert.DoesNotContain(app.Exposure, e => e.BypassesGate);
        }
    }

    [Fact]
    public void The_same_published_port_on_two_apps_is_unknown_for_both()
    {
        // Two hosts that both claim the address the upstream uses: the port can't say which app it is.
        var one = Host("h1", Snapshot(Container("web-a", ports: [Port("0.0.0.0", 8080, 80)])), ["10.0.0.5"]);
        var two = Host("h2", Snapshot(Container("web-b", ports: [Port("0.0.0.0", 8080, 80)])), ["10.0.0.5"]);

        var statuses = Compute(HomePort(Gate("web.example.com", "10.0.0.5:8080")), one, two);

        Assert.Equal(AddressState.Unknown, statuses.App("container:web-a", "h1").Address.State);
        Assert.Equal(AddressState.Unknown, statuses.App("container:web-b", "h2").Address.State);
    }

    [Fact]
    public void A_name_match_without_a_known_port_is_unknown_not_guessed()
    {
        var host = Host("h1", Snapshot(Container("wiki", "example/wiki:1", networks: [Net("edge")])));

        var wiki = Compute(HomePort(Gate("wiki.example.com", "http://wiki:3000")), host).App("container:wiki");

        Assert.Equal(AddressState.Unknown, wiki.Address.State);
        Assert.Contains("can't confirm the port", wiki.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Names_on_the_default_bridge_or_on_hosts_without_the_edge_do_not_match()
    {
        var bridged = Host("h1", Snapshot(Container("app", ports: [Port("127.0.0.1", 9000, 80)], networks: [Net("bridge")])), edge: true);
        var other = Host("h2", Snapshot(Container("other", ports: [Port("127.0.0.1", 9001, 80)], networks: [Net("edge")])));

        var statuses = Compute(HomePort(Gate("a.example.com", "http://app:80"), Gate("o.example.com", "http://other:80")), bridged, other);

        Assert.Equal(AddressState.None, statuses.App("container:app").Address.State);
        Assert.Equal(AddressState.None, statuses.App("container:other", "h2").Address.State);
    }

    [Fact]
    public void Without_HomePort_addresses_are_unknown()
    {
        var host = Host("h1", Snapshot(Container("app")));

        Assert.Equal(AddressState.Unknown, Compute(null, host).App("container:app").Address.State);
        var failed = Compute(new HomePortSnapshot(null, null, Now, "HomePort didn't accept the token (HTTP 401)."), host).App("container:app");
        Assert.Equal(AddressState.Unknown, failed.Address.State);
        Assert.Contains("HTTP 401", failed.Address.Text, StringComparison.Ordinal);
        Assert.Equal(TabState.Unknown, failed.Tab.State);
    }

    [Fact]
    public void Known_addresses_get_dns_certificate_and_tab_columns()
    {
        var host = Host("h1", Snapshot(Container("immich", "ghcr.io/immich-app/immich-server", ports: [Port("0.0.0.0", 2283, 2283)])), Lan);
        var homePort = new HomePortSnapshot(
            [Gate("photos.example.com", "192.168.0.10:2283", "Everyone signed in", GateHealth.Healthy)],
            [new Tab("Photos", "https://Photos.Example.com/", "Media"), new Tab("Other", "https://other.example.com", null)],
            Now,
            null);
        var options = Options;

        Assert.Equal(["photos.example.com"], AppStatusEngine.HostNamesToCheck([host], homePort, options));

        var app = AppStatusEngine.Compute(
            [host],
            homePort,
            new Dictionary<string, IReadOnlyList<System.Net.IPAddress>> { ["PHOTOS.example.com"] = [System.Net.IPAddress.Parse("203.0.113.7")] },
            new Dictionary<string, Rigging.Contracts.CertificateStatus>
            {
                ["photos.example.com"] = new("photos.example.com", 443, true, "R11", ["*.example.com"], Now.AddDays(61.5), true, null),
            },
            options).Single();

        Assert.Equal(Rigging.Web.Status.DnsState.Resolves, Assert.Single(app.Dns).State);
        Assert.Equal("Valid, expires in 61 days", Assert.Single(app.Certificates).Text);
        Assert.Equal(TabState.Found, app.Tab.State);
        Assert.Equal("Photos (Media)", app.Tab.Text);
        Assert.Equal(GateHealth.Healthy, app.Health.Gate);
        Assert.Equal("Supports OIDC; configured: unknown", app.SignIn.Text);
        Assert.Equal(BackupState.Unknown, app.Backups.State);
        Assert.Contains(app.Exposure, e => e.Text == "immich is reachable on 0.0.0.0:2283, bypassing the gate");
    }
}
