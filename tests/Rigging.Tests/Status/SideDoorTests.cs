using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Contracts;
using Rigging.Web.Components.Parts;
using Rigging.Web.HomePort;
using Rigging.Web.Status;

namespace Rigging.Tests.Status;

public sealed class SideDoorTests
{
    [Fact]
    public void A_published_port_is_an_open_side_door_and_the_plan_says_what_goes()
    {
        var server = Inv.Container("immich", project: "immich", service: "server",
            ports: [Inv.Port("0.0.0.0", 2283, 2283), Inv.Port("::", 2283, 2283)], networks: [Inv.Net("immich_default"), Inv.Net("proxy")]);
        var database = Inv.Container("immich-db", project: "immich", service: "db", networks: [Inv.Net("immich_default")]);
        var immich = Row("immich", server, database);
        var other = Row("uptime", Inv.Container("uptime-kuma", networks: [Inv.Net("proxy")]));
        var gate = Row("homeport", Inv.Edge("proxy"));

        var preview = SideDoor.Preview(immich, [immich, other, gate], Bridges("immich_default", "proxy"));

        Assert.Equal(SideDoorState.Open, preview.State);
        Assert.Contains("port 2283", preview.Text, StringComparison.Ordinal);
        Assert.Single(preview.Ports);
        var shared = Assert.Single(preview.Shared);
        Assert.Equal("proxy", shared.Name);
        // Its own database network isn't listed, and neither is the gate, which gets a network of its own.
        Assert.Equal(["uptime"], shared.Apps);
        Assert.True(preview.Compose);
    }

    [Fact]
    public void No_published_port_is_never_called_isolated()
    {
        var app = Row("whoami", Inv.Container("whoami", networks: [Inv.Net("proxy")]));
        var other = Row("other", Inv.Container("other", networks: [Inv.Net("proxy")]));

        var preview = SideDoor.Preview(app, [app, other], Bridges("proxy"));

        Assert.Equal(SideDoorState.NoOpenPorts, preview.State);
        Assert.Contains("can still reach it", preview.Text, StringComparison.Ordinal);
        Assert.False(preview.Compose);
    }

    [Fact]
    public void A_port_on_loopback_only_is_not_open_to_the_network()
    {
        var app = Row("db", Inv.Container("db", ports: [Inv.Port("127.0.0.1", 5432, 5432)]));

        var preview = SideDoor.Preview(app, [app], []);

        Assert.Equal(SideDoorState.NoOpenPorts, preview.State);
        Assert.True(Assert.Single(preview.Ports).HostOnly);
    }

    [Theory]
    [InlineData("ghcr.io/joshlove007/rigging:1")]
    [InlineData("ghcr.io/joshlove007/rigging-agent:1")]
    [InlineData("joshlove007/homeport")]
    [InlineData("ghcr.io/getarcaneapp/arcane:latest")]
    public void What_Rigging_needs_is_never_closed(string image)
    {
        var app = Row("x", Inv.Container("x", image, ports: [Inv.Port("0.0.0.0", 8080, 8080)]));

        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(app, [app], []).State);
    }

    [Fact]
    public void The_container_an_admin_named_as_HomePort_is_never_closed()
    {
        var app = Row("portal", Inv.Container("portal", "example/mirror:1", ports: [Inv.Port("0.0.0.0", 80, 80)]));

        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(app, [app], [], "portal").State);
    }

    [Fact]
    public void Host_and_LAN_networks_cannot_be_closed()
    {
        var host = Row("ha", Inv.Container("ha", risk: Inv.NoRisk with { HostNetwork = true }, networks: [Inv.Net("host")]));
        var macvlan = Row("pi", Inv.Container("pi", networks: [Inv.Net("lan")]));
        NetworkInfo[] networks = [new("lan", ["192.168.1.0/24"], "macvlan")];

        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(host, [host], []).State);
        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(macvlan, [macvlan], networks).State);
    }

    [Fact]
    public void A_shared_network_namespace_blocks_both_sides()
    {
        var vpn = Row("gluetun", Inv.Container("gluetun", ports: [Inv.Port("0.0.0.0", 8081, 8081)]));
        var torrent = Row("torrent", Inv.Container("torrent", risk: Inv.NoRisk with { NetworkContainer = "id-gluetun" }));

        var owner = SideDoor.Preview(vpn, [vpn, torrent], []);
        var user = SideDoor.Preview(torrent, [vpn, torrent], []);

        Assert.Equal(SideDoorState.CantClose, owner.State);
        Assert.Contains("torrent", owner.Text, StringComparison.Ordinal);
        Assert.Equal(SideDoorState.CantClose, user.State);
    }

    [Fact]
    public void An_uninspected_container_means_unknown_not_safe()
    {
        var app = Row("x", Inv.Container("x") with { Inspected = false });

        Assert.Equal(SideDoorState.Unknown, SideDoor.Preview(app, [app], []).State);
    }

    [Fact]
    public void A_shared_network_is_listed_without_guessing_who_made_it()
    {
        // Compose would name its own network immich_default, but so could anyone else: the inventory doesn't say.
        var immich = Row("immich", Inv.Container("immich", project: "immich", service: "server",
            ports: [Inv.Port("0.0.0.0", 2283, 2283)], networks: [Inv.Net("immich_default")]));
        var backup = Row("backup", Inv.Container("backup", project: "backup", service: "backup", networks: [Inv.Net("immich_default")]));

        var shared = Assert.Single(SideDoor.Preview(immich, [immich, backup], Bridges("immich_default")).Shared);

        Assert.Equal("immich_default", shared.Name);
        Assert.Equal(["backup"], shared.Apps);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("weave")]
    public void A_network_of_unknown_kind_is_never_called_closed(string? driver)
    {
        var app = Row("pi", Inv.Container("pi", networks: [Inv.Net("lan")]));
        var open = Row("web", Inv.Container("web", ports: [Inv.Port("0.0.0.0", 80, 80)], networks: [Inv.Net("lan")]));
        NetworkInfo[]? networks = driver is null ? null : [new("lan", [], driver)];

        Assert.Equal(SideDoorState.Unknown, SideDoor.Preview(app, [app], networks).State);
        // A published port is open whatever the network is, and the preview says what isn't known.
        var preview = SideDoor.Preview(open, [open], networks);
        Assert.Equal(SideDoorState.Open, preview.State);
        Assert.Equal("lan", preview.UnclearNetwork);
    }

    [Fact]
    public void No_open_port_warns_about_older_Docker_and_a_port_Docker_picks_is_not_port_0()
    {
        var quiet = Row("db", Inv.Container("db", ports: [Inv.Port("127.0.0.1", 5432, 5432)]));
        var stopped = Row("web", Inv.Container("web", ports: [Inv.Port("0.0.0.0", 0, 80)], state: ContainerState.Exited));

        Assert.Contains("older than version 28", SideDoor.Preview(quiet, [quiet], []).Text, StringComparison.Ordinal);
        var text = SideDoor.Preview(stopped, [stopped], []).Text;
        Assert.Contains("a port that Docker picks", text, StringComparison.Ordinal);
        Assert.DoesNotContain("port 0", text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_stacks_own_socket_proxy_does_not_stop_it_being_closed_but_Riggings_does()
    {
        var dash = Row("dash", Inv.Container("dash", project: "dash", ports: [Inv.Port("0.0.0.0", 3000, 3000)]),
            Inv.Container("dash-proxy", "tecnativa/docker-socket-proxy", project: "dash", service: "proxy"));
        var riggings = Row("rigging-docker-proxy", Inv.Container("rigging-docker-proxy", "wollomatic/socket-proxy:1"));

        Assert.Equal(SideDoorState.Open, SideDoor.Preview(dash, [dash], []).State);
        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(riggings, [riggings], []).State);
    }

    [Fact]
    public void Ids_are_matched_only_by_twelve_characters_or_more()
    {
        const string id = "0123456789abcdef";
        var vpn = Row("gluetun", Inv.Container("gluetun") with { Id = id });
        var rider = Row("torrent", Inv.Container("torrent", risk: Inv.NoRisk with { NetworkContainer = id[..12] }));

        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(vpn, [vpn, rider], []).State);
        Assert.Equal(SideDoorState.NoOpenPorts, SideDoor.Preview(vpn, [vpn], [], id[..1]).State);
        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(vpn, [vpn], [], id[..12]).State);
    }

    [Theory]
    // By the name of a container on a network, by a published port on the host's address, and by loopback.
    [InlineData("http://panel:3552")]
    [InlineData("http://192.168.1.10:8443")]
    [InlineData("http://localhost:8443")]
    // By its address on a Docker network (Inv.Net gives 172.20.0.2).
    [InlineData("http://172.20.0.2:3552")]
    public void Whatever_serves_an_address_Rigging_uses_is_never_closed(string address)
    {
        var app = Row("panel", Inv.Container("panel", "example/renamed",
            ports: [Inv.Port("0.0.0.0", 8443, 3552)], networks: [Inv.Net("apps")]));
        var needed = new SideDoorNeeded([new Uri(address)], ["192.168.1.10"]);

        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(app, [app], [], needed: needed).State);
        var elsewhere = new SideDoorNeeded([new Uri("http://192.168.1.20:8443"), new Uri("http://other:3552")], ["192.168.1.10"]);
        Assert.Equal(SideDoorState.Open, SideDoor.Preview(app, [app], [], needed: elsewhere).State);
    }

    [Fact]
    public void A_port_published_elsewhere_or_over_UDP_does_not_serve_the_address()
    {
        var needed = new SideDoorNeeded([new Uri("http://192.168.1.10:8443")], ["192.168.1.10", "192.168.1.11"]);
        var elsewhere = Row("a", Inv.Container("a", ports: [Inv.Port("192.168.1.11", 8443, 80)]));
        var udp = Row("b", Inv.Container("b",
            ports: [new PortBinding("0.0.0.0", 8443, 80, "udp"), Inv.Port("0.0.0.0", 9000, 80)]));
        // IPv6 only: it may or may not answer on a name.
        var maybe = Row("c", Inv.Container("c", ports: [Inv.Port("::", 8443, 80)]));

        Assert.Equal(SideDoorState.Open, SideDoor.Preview(elsewhere, [elsewhere], [], needed: needed).State);
        Assert.Equal(SideDoorState.Open, SideDoor.Preview(udp, [udp], [], needed: needed).State);
        var preview = SideDoor.Preview(maybe, [maybe], [], needed: new([new Uri("http://nas:8443")], ["nas"]));
        Assert.Equal(SideDoorState.CantClose, preview.State);
        Assert.Contains("may lead here", preview.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void The_app_behind_the_route_for_Riggings_own_address_is_never_closed()
    {
        var app = Row("panel", Inv.Container("panel", "example/renamed", ports: [Inv.Port("0.0.0.0", 8443, 3552)]));
        var routed = app with
        {
            Status = app.Status with
            {
                Route = new(RouteState.Routed, [new GateApp("rigging.example.com", "http://192.168.1.10:8443", null, null, GateHealth.Healthy)], ""),
            },
        };
        var needed = new SideDoorNeeded([new Uri("https://Rigging.example.com/")], []);

        Assert.Equal(SideDoorState.CantClose, SideDoor.Preview(routed, [routed], [], needed: needed).State);
    }

    [Fact]
    public void A_stopped_apps_configured_ports_are_not_called_open()
    {
        var app = Row("web", Inv.Container("web", ports: [Inv.Port("0.0.0.0", 8080, 80)], state: ContainerState.Exited));

        var preview = SideDoor.Preview(app, [app], []);

        Assert.Equal(SideDoorState.NoOpenPorts, preview.State);
        Assert.Contains("Once it starts, anyone on your network can open port 8080", preview.Text, StringComparison.Ordinal);
        Assert.Single(preview.Ports);
    }

    [Fact]
    public void Only_the_gate_itself_is_left_out_of_who_loses_a_network()
    {
        var app = Row("web", Inv.Container("web", ports: [Inv.Port("0.0.0.0", 80, 80)], networks: [Inv.Net("proxy")]));
        var portal = Row("portal",
            Inv.Container("homeport", "ghcr.io/joshlove007/homeport:1", project: "portal", service: "homeport", networks: [Inv.Net("proxy")]),
            Inv.Container("portal-helper", project: "portal", service: "helper", networks: [Inv.Net("proxy")]));
        var gateOnly = Row("gate", Inv.Container("gate", "ghcr.io/joshlove007/homeport:1", networks: [Inv.Net("proxy")]));

        Assert.Equal(["portal"], Assert.Single(SideDoor.Preview(app, [app, portal], Bridges("proxy")).Shared).Apps);
        Assert.Empty(SideDoor.Preview(app, [app, gateOnly], Bridges("proxy")).Shared);
    }

    private static NetworkInfo[] Bridges(params string[] names) => [.. names.Select(n => new NetworkInfo(n, [], "bridge"))];

    [Fact]
    public async Task The_panel_shows_what_would_change_with_names_as_text_only()
    {
        var app = Row("x", Inv.Container("<b>web</b>", project: "x", service: "web", ports: [Inv.Port("0.0.0.0", 80, 80)]));
        await using var services = new ServiceCollection().AddLogging().BuildServiceProvider();
        await using var renderer = new HtmlRenderer(services, services.GetRequiredService<ILoggerFactory>());

        var html = await renderer.Dispatcher.InvokeAsync(async () => (await renderer.RenderComponentAsync<SideDoorPanel>(
            ParameterView.FromDictionary(new Dictionary<string, object?>
            {
                [nameof(SideDoorPanel.Preview)] = SideDoor.Preview(app, [app], []),
            }))).ToHtmlString());

        Assert.Contains("Side door open", html, StringComparison.Ordinal);
        Assert.Contains("stops being published", html, StringComparison.Ordinal);
        Assert.Contains("&lt;b&gt;web&lt;/b&gt;", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<b>web</b>", html, StringComparison.Ordinal);
        // Nothing to press: it changes nothing.
        Assert.DoesNotContain("<button", html, StringComparison.Ordinal);
    }

    private static AppRow Row(string name, params ContainerInfo[] containers)
    {
        var status = Inv.Compute(null, Inv.Host("h1", Inv.Snapshot(containers)))[0];
        return new AppRow(status with { Name = name }, "nas", containers);
    }
}
