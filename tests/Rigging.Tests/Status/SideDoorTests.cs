using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Contracts;
using Rigging.Web.Components.Parts;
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

        var preview = SideDoor.Preview(immich, [immich, other, gate], []);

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

        var preview = SideDoor.Preview(app, [app, other], []);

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
    [InlineData("wollomatic/socket-proxy:1")]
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
