using Rigging.Contracts;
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

    [Theory]
    [InlineData(HomePortOwner.Rigging, null, "sonarr.example.com: Admins only (managed by Rigging)")]
    [InlineData(HomePortOwner.HomePort, null, "sonarr.example.com: Admins only (managed in HomePort)")]
    [InlineData(HomePortOwner.External, "/sonarr", "sonarr.example.com/sonarr: Admins only (managed by another tool)")]
    [InlineData(HomePortOwner.Unknown, null, "sonarr.example.com: Admins only")]
    public void The_route_says_who_manages_it(HomePortOwner owner, string? pathPrefix, string text)
    {
        var host = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), Lan);
        var gate = Gate("sonarr.example.com", "http://192.168.0.10:8989", "Admins only") with
        {
            Owner = owner,
            OwnerRef = owner == HomePortOwner.Rigging ? "container:sonarr" : null,
            PathPrefix = pathPrefix,
        };

        var route = Compute(HomePort(gate), host).App("container:sonarr").Route;

        Assert.Equal(text, route.Text);
        Assert.Equal(owner, Assert.Single(route.Routes).Owner);
    }

    [Fact]
    public void A_port_bound_to_another_address_of_the_host_does_not_match()
    {
        var host = Host("h1", Snapshot(Container("app", ports: [Port("192.168.0.10", 8080, 80)])), ["192.168.0.10", "192.168.0.11"]);

        Assert.Equal(AddressState.Known, Compute(HomePort(Gate("a.example.com", "192.168.0.10:8080")), host).App("container:app").Address.State);
        Assert.Equal(AddressState.Known, Compute(HomePort(Gate("a.example.com", "http://[::ffff:192.168.0.10]:8080")), host).App("container:app").Address.State);
        Assert.Equal(AddressState.None, Compute(HomePort(Gate("a.example.com", "192.168.0.11:8080")), host).App("container:app").Address.State);
    }

    [Theory]
    [InlineData("http://127.0.0.1:2283", "127.0.0.1", AddressState.Known)]
    [InlineData("http://127.0.0.2:2283", "0.0.0.0", AddressState.Known)]
    [InlineData("http://127.0.0.2:2283", "127.0.0.1", AddressState.None)]
    [InlineData("http://[::1]:2283", "::", AddressState.Known)]
    [InlineData("http://[::1]:2283", "127.0.0.1", AddressState.None)]
    [InlineData("http://127.0.0.1:2283", "::", AddressState.Unknown)]
    [InlineData("http://localhost:2283", "127.0.0.1", AddressState.Unknown)]
    [InlineData("http://localhost:2283", "127.0.0.1,::1", AddressState.Known)]
    public void Loopback_upstreams_need_a_binding_that_covers_the_exact_address(string upstream, string bindings, AddressState expected)
    {
        var app = Container("immich", ports: [.. bindings.Split(',').Select(ip => Port(ip, 2283, 2283))]);
        var host = Host("h1", Snapshot(app, EdgeOnHostNetwork()), Lan, edge: true);

        Assert.Equal(expected, Compute(HomePort(Gate("photos.example.com", upstream)), host).App("container:immich").Address.State);
    }

    [Fact]
    public void Loopback_upstreams_match_only_when_the_edge_uses_host_networking()
    {
        var app = Container("immich", ports: [Port("127.0.0.1", 2283, 2283)]);
        var gate = HomePort(Gate("photos.example.com", "http://127.0.0.1:2283"));

        var hostNetwork = Compute(gate, Host("h1", Snapshot(app, EdgeOnHostNetwork()), Lan, edge: true)).App("container:immich");
        var bridged = Compute(gate, Host("h1", Snapshot(app, Edge("edge")), Lan, edge: true)).App("container:immich");
        var noEdgeContainer = Compute(gate, Host("h1", Snapshot(app), Lan, edge: true)).App("container:immich");
        var noEdgeHost = Compute(gate, Host("h1", Snapshot(app), Lan)).App("container:immich");

        Assert.Equal(AddressState.Known, hostNetwork.Address.State);
        Assert.Equal(AddressState.Unknown, bridged.Address.State);
        Assert.Contains("isn't on the host network", bridged.Address.Text, StringComparison.Ordinal);
        Assert.Equal(AddressState.Unknown, noEdgeContainer.Address.State);
        Assert.Equal(AddressState.Unknown, noEdgeHost.Address.State);

        // Another HomePort runs somewhere Rigging doesn't know, so this host's edge says nothing about its routes.
        var elsewhere = HomePort(Gate("photos.example.com", "http://127.0.0.1:2283") with { OtherPortal = true });
        Assert.Equal(AddressState.Unknown,
            Compute(elsewhere, Host("h1", Snapshot(app, EdgeOnHostNetwork()), Lan, edge: true)).App("container:immich").Address.State);
    }

    [Theory]
    [InlineData("0.0.0.0,::", AddressState.Known)]
    [InlineData("0.0.0.0", AddressState.Unknown)]
    [InlineData("::", AddressState.Unknown)]
    [InlineData("127.0.0.1", AddressState.Unknown)]
    [InlineData("192.168.0.10", AddressState.Unknown)]
    public void Host_docker_internal_is_exact_only_for_ports_bound_to_every_address(string bindings, AddressState expected)
    {
        var app = Container("immich", ports: [.. bindings.Split(',').Select(ip => Port(ip, 2283, 2283))]);
        var host = Host("h1", Snapshot(app, Edge("edge")), Lan, edge: true);

        var immich = Compute(HomePort(Gate("photos.example.com", "http://host.docker.internal:2283")), host).App("container:immich");

        Assert.Equal(expected, immich.Address.State);
    }

    [Theory]
    [InlineData("http://[fd00::10]:8080", "0.0.0.0", AddressState.Unknown)]
    [InlineData("http://[fd00::10]:8080", "::", AddressState.Known)]
    [InlineData("http://192.168.0.10:8080", "::", AddressState.Unknown)]
    [InlineData("http://192.168.0.10:8080", "", AddressState.Known)]
    [InlineData("http://nas.local:8080", "0.0.0.0", AddressState.Unknown)]
    [InlineData("http://nas.local:8080", "0.0.0.0,::", AddressState.Known)]
    public void A_wildcard_binding_covers_only_its_own_address_family(string upstream, string bindings, AddressState expected)
    {
        var app = Container("app", ports: [.. bindings.Split(',').Select(ip => Port(ip, 8080, 80))]);
        var host = Host("h1", Snapshot(app), ["192.168.0.10", "fd00::10", "nas.local"]);

        Assert.Equal(expected, Compute(HomePort(Gate("a.example.com", upstream)), host).App("container:app").Address.State);
    }

    [Fact]
    public void Udp_publications_are_not_evidence_for_an_http_upstream()
    {
        var host = Host("h1", Snapshot(
            Container("app", ports: [Port("0.0.0.0", 8080, 3000, "udp")], networks: [Net("edge")]),
            Edge("edge")), Lan, edge: true);

        var byAddress = Compute(HomePort(Gate("a.example.com", "192.168.0.10:8080")), host).App("container:app");
        var byName = Compute(HomePort(Gate("a.example.com", "http://app:3000")), host).App("container:app");

        Assert.Equal(AddressState.None, byAddress.Address.State);
        Assert.Equal(AddressState.Unknown, byName.Address.State);
        Assert.Contains("can't confirm the port", byName.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_index_port_is_a_hint_not_a_match()
    {
        var host = Host("h1", Snapshot(
            Container("immich_server", "ghcr.io/immich-app/immich-server:v2", networks: [Net("edge")]),
            Edge("edge")), edge: true);

        var immich = Compute(HomePort(Gate("photos.example.com", "http://immich_server:2283")), host).App("container:immich_server");

        Assert.Equal(AddressState.Unknown, immich.Address.State);
        Assert.Contains("port 2283 is its usual one, but the inventory doesn't confirm the port", immich.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_container_name_or_alias_on_a_network_shared_with_the_edge_is_an_exact_match()
    {
        // Docker reports the Compose service name as an alias on the project's networks; here it's listed explicitly.
        var host = Host("h1", Snapshot(
            Container("immich_server", "ghcr.io/immich-app/immich-server:v2", "immich", "immich-server",
                ports: [Port("127.0.0.1", 2283, 2283)], networks: [Net("edge", "immich-server", "photos-backend")]),
            Container("immich_db", "postgres:16", "immich", "database", networks: [Net("immich_default")]),
            Edge("edge")), edge: true);

        foreach (var upstream in new[] { "http://immich_server:2283", "http://immich-server:2283", "photos-backend:2283" })
        {
            var immich = Compute(HomePort(Gate("photos.example.com", upstream)), host).App("compose:immich");
            Assert.Equal(AddressState.Known, immich.Address.State);
            Assert.Equal("immich", immich.Known?.Id);
        }
    }

    [Fact]
    public void A_compose_service_name_counts_only_where_docker_reports_it_as_an_alias()
    {
        var host = Host("h1", Snapshot(
            Container("wiki_app", project: "wiki", service: "app", ports: [Port("127.0.0.1", 3001, 3000)], networks: [Net("edge")]),
            Edge("edge")), edge: true);

        Assert.Equal(AddressState.None, Compute(HomePort(Gate("wiki.example.com", "http://app:3000")), host).App("compose:wiki").Address.State);
    }

    [Theory]
    [InlineData("localhost")]
    [InlineData("wiki.localhost")]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.7")]
    [InlineData("::1")]
    public void Local_names_and_ip_literals_are_never_matched_as_names(string alias)
    {
        var host = Host("h1", Snapshot(
            Container("wiki", ports: [Port("127.0.0.1", 9000, 3000)], networks: [Net("edge", alias)]),
            Edge("edge")), edge: true);
        var upstream = alias.Contains(':', StringComparison.Ordinal) ? $"http://[{alias}]:3000" : $"http://{alias}:3000";

        var wiki = Compute(HomePort(Gate("wiki.example.com", upstream)), host).App("container:wiki");

        Assert.Equal(AddressState.None, wiki.Address.State);
    }

    [Fact]
    public void Host_docker_internal_is_unknown_without_a_known_edge_container()
    {
        var app = Container("immich", ports: [Port("0.0.0.0", 2283, 2283), Port("::", 2283, 2283)]);
        var gate = HomePort(Gate("photos.example.com", "http://host.docker.internal:2283"));

        var noEdge = Compute(gate, Host("h1", Snapshot(app), Lan, edge: true)).App("container:immich");
        var twoEdges = Compute(gate, Host("h1", Snapshot(app, Edge("a"), Edge("b") with { Name = "homeport-2" }), Lan, edge: true)).App("container:immich");

        Assert.Equal(AddressState.Unknown, noEdge.Address.State);
        Assert.Contains("doesn't know HomePort's edge container", noEdge.Address.Text, StringComparison.Ordinal);
        Assert.Equal(AddressState.Unknown, twoEdges.Address.State);
    }

    [Fact]
    public void The_edge_container_can_be_named_instead_of_recognised()
    {
        var host = Host("h1", Snapshot(
            Container("wiki", ports: [Port("127.0.0.1", 3001, 3000)], networks: [Net("proxy")]),
            Container("my-proxy", "example/proxy:1", networks: [Net("proxy")])), edgeContainer: "my-proxy");

        Assert.Equal(AddressState.Known, Compute(HomePort(Gate("wiki.example.com", "http://wiki:3000")), host).App("container:wiki").Address.State);
    }

    [Theory]
    [InlineData(false, "doesn't know which host HomePort's edge runs on")]
    [InlineData(true, "not on a network HomePort's edge is on")]
    public void A_name_match_that_the_edge_may_not_resolve_is_unknown(bool edgeHost, string reason)
    {
        var host = Host("h1", Snapshot(
            Container("wiki", ports: [Port("127.0.0.1", 3001, 3000)], networks: [Net("wiki_default")]),
            Edge("edge")), edge: edgeHost);

        var wiki = Compute(HomePort(Gate("wiki.example.com", "http://wiki:3000")), host).App("container:wiki");

        Assert.Equal(AddressState.Unknown, wiki.Address.State);
        Assert.Contains(reason, wiki.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_name_match_on_a_host_without_the_edge_is_unknown()
    {
        var edgeHost = Host("h1", Snapshot(Edge("edge")), edge: true);
        var other = Host("h2", Snapshot(Container("wiki", ports: [Port("127.0.0.1", 3001, 3000)], networks: [Net("edge")])));

        var wiki = Compute(HomePort(Gate("wiki.example.com", "http://wiki:3000")), edgeHost, other).App("container:wiki", "h2");

        Assert.Equal(AddressState.Unknown, wiki.Address.State);
        Assert.Contains("isn't on the host HomePort's edge runs on", wiki.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void Names_on_the_default_bridge_only_do_not_match()
    {
        var host = Host("h1", Snapshot(Container("app", ports: [Port("127.0.0.1", 9000, 80)], networks: [Net("bridge")]), Edge("edge")), edge: true);

        Assert.Equal(AddressState.None, Compute(HomePort(Gate("a.example.com", "http://app:80")), host).App("container:app").Address.State);
    }

    [Fact]
    public void The_same_alias_on_two_networks_is_unknown_for_both_apps()
    {
        var host = Host("h1", Snapshot(
            Container("api-one", project: "one", service: "api", ports: [Port("127.0.0.1", 3001, 3000)], networks: [Net("front", "api")]),
            Container("api-two", project: "two", service: "api", ports: [Port("127.0.0.1", 3002, 3000)], networks: [Net("back", "api")]),
            Edge("front", "back")), edge: true);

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
        var host = Host("h1", Snapshot(Container("wiki", "example/wiki:1", networks: [Net("edge")]), Edge("edge")), edge: true);

        var wiki = Compute(HomePort(Gate("wiki.example.com", "http://wiki:3000")), host).App("container:wiki");

        Assert.Equal(AddressState.Unknown, wiki.Address.State);
        Assert.Contains("can't confirm the port", wiki.Address.Text, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("tcp", AddressState.Known)]
    [InlineData("udp", AddressState.Unknown)]
    public void A_name_match_on_an_exposed_but_unpublished_port_is_exact_over_tcp(string protocol, AddressState expected)
    {
        // HomePort's gate reaching sonarr by name on a shared network, with 8989 exposed by the image but not published.
        var host = Host("h1", Snapshot(
            Container("sonarr", "lscr.io/linuxserver/sonarr", networks: [Net("proxy")], exposed: [new ExposedPort(8989, protocol)]),
            Edge("proxy")), edge: true);

        var sonarr = Compute(HomePort(Gate("sonarr.example.com", "http://sonarr:8989")), host).App("container:sonarr");

        Assert.Equal(expected, sonarr.Address.State);
    }

    [Fact]
    public void A_container_address_on_a_network_shared_with_the_edge_is_an_exact_match()
    {
        // Rigging's own container on HomePort's network, reached by its address there rather than its name.
        var host = Host("h1", Snapshot(
            Container("rigging", "ghcr.io/joshlove007/rigging:0", exposed: [new ExposedPort(8080, "tcp")],
                networks: [Net("homeport") with { IpAddress = "10.250.80.11", Ipv6Address = "fd00:80::11" }]),
            Edge("homeport")), Lan, edge: true);

        foreach (var upstream in new[] { "http://10.250.80.11:8080", "http://[::ffff:10.250.80.11]:8080", "http://[fd00:80::11]:8080" })
        {
            var rigging = Compute(HomePort(Gate("rigging.example.com", upstream)), host).App("container:rigging");
            Assert.Equal(AddressState.Known, rigging.Address.State);
            Assert.Equal(["rigging.example.com"], rigging.Address.Hosts);
        }
    }

    [Theory]
    [InlineData("other", 8080, "on a Docker network HomePort's edge isn't on")]
    [InlineData("homeport", 9000, "can't confirm the port")]
    [InlineData("bridge", 8080, "default bridge")]
    public void A_container_address_the_edge_may_not_reach_is_unknown(string network, int port, string reason)
    {
        var host = Host("h1", Snapshot(
            Container("app", exposed: [new ExposedPort(8080, "tcp")], networks: [Net(network) with { IpAddress = "10.250.80.11" }]),
            Edge("homeport", "bridge")), edge: true);

        var app = Compute(HomePort(Gate("a.example.com", $"http://10.250.80.11:{port}")), host).App("container:app");

        Assert.Equal(AddressState.Unknown, app.Address.State);
        Assert.Contains(reason, app.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_same_container_address_on_a_host_without_the_edge_is_not_a_match()
    {
        // Docker hands out the same private addresses on every host; only the edge's host can be the one behind it.
        static ContainerInfo App(string name) =>
            Container(name, exposed: [new ExposedPort(80, "tcp")], networks: [Net("web") with { IpAddress = "172.18.0.2" }]);
        var edgeHost = Host("h1", Snapshot(App("web-a"), Edge("web")), edge: true);
        var other = Host("h2", Snapshot(App("web-b")));

        var statuses = Compute(HomePort(Gate("web.example.com", "http://172.18.0.2:80")), edgeHost, other);

        Assert.Equal(AddressState.Known, statuses.App("container:web-a", "h1").Address.State);
        Assert.Equal(AddressState.None, statuses.App("container:web-b", "h2").Address.State);
    }

    [Fact]
    public void Route_upstreams_never_carry_credentials()
    {
        var host = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), Lan);
        var gate = Gate("sonarr.example.com", "http://admin:hunter2@192.168.0.10:8989/sonarr?apikey=k3y#top");

        var sonarr = Compute(HomePort(gate), host).App("container:sonarr");

        Assert.Equal("http://192.168.0.10:8989/sonarr", Assert.Single(sonarr.Route.Routes).Upstream);
        var json = System.Text.Json.JsonSerializer.Serialize(sonarr, Rigging.Contracts.RiggingJson.Options);
        Assert.DoesNotContain("hunter2", json, StringComparison.Ordinal);
        Assert.DoesNotContain("k3y", json, StringComparison.Ordinal);
    }

    [Fact]
    public void A_route_the_gate_isnt_serving_is_not_routed_and_not_a_gate()
    {
        var host = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), Lan);
        var gate = Gate("sonarr.example.com", "192.168.0.10:8989", health: GateHealth.Healthy) with { Served = false, HealthStatusCode = 200 };

        var sonarr = Compute(HomePort(gate), host).App("container:sonarr");

        Assert.Equal(AddressState.Known, sonarr.Address.State);
        Assert.Equal(RouteState.NotServed, sonarr.Route.State);
        Assert.Equal("sonarr.example.com: set up in HomePort, but the gate isn't serving it", sonarr.Route.Text);
        Assert.Null(sonarr.Health.Gate);
        Assert.Equal(HealthVerdict.NoCheck, sonarr.Health.Overall);
        Assert.Equal("sonarr is published on 0.0.0.0:8989", Assert.Single(sonarr.Exposure).Text);
    }

    [Fact]
    public void A_served_route_wins_over_one_that_isnt()
    {
        var host = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), Lan);
        var served = Gate("sonarr.example.com", "192.168.0.10:8989", "Admins only", GateHealth.Healthy);
        var notServed = Gate("tv.example.com", "192.168.0.10:8989", "Admins only") with { Served = false };

        var sonarr = Compute(HomePort(served, notServed), host).App("container:sonarr");

        Assert.Equal(RouteState.Routed, sonarr.Route.State);
        Assert.Equal(GateHealth.Healthy, sonarr.Health.Gate);
        Assert.True(Assert.Single(sonarr.Exposure).BypassesGate);
    }

    [Fact]
    public void A_disabled_route_is_not_routed()
    {
        var host = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), Lan);
        var gate = Gate("sonarr.example.com", "192.168.0.10:8989", health: GateHealth.Unhealthy) with { Enabled = false };

        var sonarr = Compute(HomePort(gate), host).App("container:sonarr");

        Assert.Equal(AddressState.Known, sonarr.Address.State);
        Assert.Equal(RouteState.Disabled, sonarr.Route.State);
        Assert.Equal("sonarr.example.com: route turned off in HomePort", sonarr.Route.Text);
        Assert.Null(sonarr.Health.Gate);
        Assert.Equal("sonarr is published on 0.0.0.0:8989", Assert.Single(sonarr.Exposure).Text);
    }

    [Fact]
    public void A_route_in_maintenance_says_so()
    {
        var host = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), Lan);

        var sonarr = Compute(HomePort(Gate("sonarr.example.com", "192.168.0.10:8989") with { Maintenance = true }), host).App("container:sonarr");

        Assert.Equal(RouteState.Maintenance, sonarr.Route.State);
        Assert.Equal("sonarr.example.com: in maintenance", sonarr.Route.Text);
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
    public void A_tab_linked_to_the_route_is_found_through_the_engine()
    {
        var host = Host("h1", Snapshot(Container("immich", "ghcr.io/immich-app/immich-server", ports: [Port("0.0.0.0", 2283, 2283)])), Lan);
        var homePort = new HomePortSnapshot(
            [Gate("photos.example.com", "192.168.0.10:2283", "Everyone signed in") with { Id = 7 }],
            [new Tab("Photos", "https://pics.example.net", null, GatedAppId: 7)],
            Now,
            null);

        var immich = AppStatusEngine.Compute([host], homePort, new Dictionary<string, IReadOnlyList<System.Net.IPAddress>>(),
            new Dictionary<string, Rigging.Contracts.CertificateStatus>(), Options).Single();

        Assert.Equal(TabState.Found, immich.Tab.State);
        Assert.Equal("Photos", immich.Tab.Text);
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

        Assert.Equal(DnsState.Resolves, Assert.Single(app.Dns).State);
        Assert.Equal("Valid, expires in 61 days", Assert.Single(app.Certificates).Text);
        Assert.Equal(TabState.Found, app.Tab.State);
        Assert.Equal("Photos (Media)", app.Tab.Text);
        Assert.Equal(GateHealth.Healthy, app.Health.Gate);
        Assert.Equal("Supports OIDC; configured: unknown", app.SignIn.Text);
        Assert.Equal(BackupState.Unknown, app.Backups.State);
        Assert.Contains(app.Exposure, e => e.Text == "immich is reachable on 0.0.0.0:2283, bypassing the gate");
    }
}
