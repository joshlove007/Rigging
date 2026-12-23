using System.Text.Json;
using Rigging.Agent;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Tests.AgentInventory;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.OpsDocs;

/// <summary>A container Docker couldn't inspect has unknown ports, networks and risk, and must never read as "safe".</summary>
public sealed class NotInspectedTests
{
    private static readonly string[] Lan = ["192.168.0.10"];

    [Fact]
    public async Task The_agent_marks_a_container_it_could_not_inspect_and_keeps_its_compose_project()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var snapshot = await operations.InventoryListAsync(TestContext.Current.CancellationToken);

            var broken = snapshot.Containers.Single(c => c.Id == Samples.HalfBrokenId);
            Assert.False(broken.Inspected);
            Assert.Equal(("paperless", "broker"), (broken.Compose?.Project, broken.Compose?.Service));
            Assert.True(snapshot.Containers.Single(c => c.Id == Samples.SonarrId).Inspected);
            // Its "flaky" local volume can't be inspected, so its risk can't be told either.
            Assert.False(snapshot.Containers.Single(c => c.Id == Samples.UsesFlakyId).Inspected);
        }
    }

    [Fact]
    public async Task The_cli_shows_its_ports_and_risk_as_unknown()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            using var output = new StringWriter();

            await ReadCommands.InventoryAsync(operations, json: false, output, TestContext.Current.CancellationToken);

            var line = output.ToString().Split('\n').Single(l => l.StartsWith("half-broken", StringComparison.Ordinal));
            Assert.EndsWith("unknown (not inspected)", line.TrimEnd(), StringComparison.Ordinal);
            // Both its PORTS and RISK cells say so, not "-".
            Assert.Equal(2, System.Text.RegularExpressions.Regex.Count(line, @"unknown \(not inspected\)"));
        }
    }

    [Fact]
    public void Not_inspected_survives_the_wire()
    {
        var json = JsonSerializer.Serialize(Uninspected("half-broken"), RiggingJson.Options);

        Assert.Contains("\"inspected\":false", json, StringComparison.Ordinal);
        Assert.False(JsonSerializer.Deserialize<ContainerInfo>(json, RiggingJson.Options)!.Inspected);
    }

    [Fact]
    public void An_uninspected_container_stays_in_its_compose_app_and_gets_a_warning()
    {
        var web = Container("paperless-web", project: "paperless", service: "web");
        var broker = Uninspected("paperless-broker", project: "paperless", service: "broker");

        var paperless = Compute(null, Host("h1", Snapshot(web, broker))).App("compose:paperless");

        Assert.Equal(["paperless-broker", "paperless-web"], paperless.Containers);
        var warning = Assert.Single(paperless.Exposure);
        Assert.Equal(ExposureKind.NotInspected, warning.Kind);
        Assert.Equal("Couldn't inspect paperless-broker; its ports, mounts and risk aren't known", warning.Text);
        Assert.Equal(new StatusChip("not inspected", ChipTone.Warning, warning.Text), Assert.Single(StatusChips.Exposure(paperless)));
        Assert.True(StatusChips.HasProblem(paperless));
    }

    [Fact]
    public void An_uninspected_container_stops_another_app_being_the_exact_match()
    {
        var host = Host("h1", Snapshot(
            Container("sonarr", "lscr.io/linuxserver/sonarr", ports: [Port("0.0.0.0", 8989, 8989)]),
            Uninspected("mystery")), Lan);

        var statuses = Compute(HomePort(Gate("sonarr.example.com", "http://192.168.0.10:8989")), host);

        var sonarr = statuses.App("container:sonarr");
        Assert.Equal(AddressState.Unknown, sonarr.Address.State);
        Assert.Empty(sonarr.Address.Hosts);
        Assert.Contains("may match more than one app (mystery, sonarr)", sonarr.Address.Text, StringComparison.Ordinal);
        Assert.Contains("Rigging couldn't inspect mystery, so it can't tell whether this route points at it", sonarr.Address.Text, StringComparison.Ordinal);
        Assert.Equal(RouteState.Unknown, sonarr.Route.State);
    }

    [Fact]
    public void An_app_with_an_uninspected_container_has_an_unknown_address_and_route_not_none()
    {
        var mystery = Compute(HomePort(), Host("h1", Snapshot(Uninspected("mystery")), Lan)).App("container:mystery");

        Assert.Equal(AddressState.Unknown, mystery.Address.State);
        Assert.Equal("Rigging couldn't inspect mystery, so it can't tell which routes point at this app", mystery.Address.Text);
        Assert.Equal(RouteState.Unknown, mystery.Route.State);
    }

    [Fact]
    public void A_host_name_listed_for_another_host_is_still_doubted()
    {
        // "nas.lan" is h1's name, but on h2 it could also be a Docker alias of the container Rigging couldn't inspect.
        var one = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), ["nas.lan"]);
        var two = Host("h2", Snapshot(Uninspected("mystery")), ["10.0.0.6"]);

        var sonarr = Compute(HomePort(Gate("sonarr.example.com", "http://nas.lan:8989")), one, two).App("container:sonarr", "h1");

        Assert.Equal(AddressState.Unknown, sonarr.Address.State);
        Assert.Contains("Rigging couldn't inspect mystery", sonarr.Address.Text, StringComparison.Ordinal);
    }

    [Fact]
    public void A_route_to_another_host_is_not_doubted()
    {
        var one = Host("h1", Snapshot(Container("sonarr", ports: [Port("0.0.0.0", 8989, 8989)])), ["10.0.0.5"]);
        var two = Host("h2", Snapshot(Uninspected("mystery")), ["10.0.0.6"]);

        var statuses = Compute(HomePort(Gate("sonarr.example.com", "http://10.0.0.5:8989")), one, two);

        Assert.Equal(AddressState.Known, statuses.App("container:sonarr", "h1").Address.State);
        Assert.Equal(AddressState.Unknown, statuses.App("container:mystery", "h2").Address.State);
    }

    [Fact]
    public void A_localhost_route_on_the_edge_host_is_not_doubted_by_a_container_on_another_host()
    {
        // Bound to both loopback addresses, so "localhost" is certainly covered whichever one it resolves to.
        var immich = Container("immich", ports: [Port("127.0.0.1", 2283, 2283), Port("::1", 2283, 2283)]);
        var edgeHost = Host("h1", Snapshot(immich, EdgeOnHostNetwork()), ["10.0.0.5"], edge: true);
        var other = Host("h2", Snapshot(Uninspected("mystery")), ["10.0.0.6"]);

        var statuses = Compute(HomePort(Gate("photos.example.com", "http://localhost:2283")), edgeHost, other);

        var app = statuses.App("container:immich", "h1");
        Assert.Equal(AddressState.Known, app.Address.State);
        Assert.Equal(["photos.example.com"], app.Address.Hosts);
        Assert.Equal(AddressState.Unknown, statuses.App("container:mystery", "h2").Address.State);
    }

    [Fact]
    public void A_container_address_on_the_edge_host_is_doubted_by_a_container_there_rigging_could_not_inspect()
    {
        // The uninspected container's addresses are unknown, so a container address on the edge's host may be its.
        var app = Container("app", exposed: [new ExposedPort(8080, "tcp")], networks: [Net("proxy") with { IpAddress = "172.18.0.5" }]);
        var edgeHost = Host("h1", Snapshot(app, Edge("proxy"), Uninspected("mystery")), ["10.0.0.5"], edge: true);
        var other = Host("h2", Snapshot(Uninspected("elsewhere")), ["10.0.0.6"]);

        var statuses = Compute(HomePort(Gate("app.example.com", "http://172.18.0.5:8080")), edgeHost, other);

        Assert.Equal(AddressState.Unknown, statuses.App("container:app", "h1").Address.State);
        Assert.Contains("Rigging couldn't inspect mystery", statuses.App("container:app", "h1").Address.Text, StringComparison.Ordinal);
        Assert.DoesNotContain("elsewhere", statuses.App("container:app", "h1").Address.Text, StringComparison.Ordinal);
    }

    /// <summary>A container as the agent reports it when Docker lists it but won't inspect it.</summary>
    private static ContainerInfo Uninspected(string name, string? project = null, string? service = null)
    {
        var labels = project is null
            ? "{}"
            : $$"""{"com.docker.compose.project":"{{project}}","com.docker.compose.service":"{{service}}"}""";
        var json = $$"""[{"Id":"{{new string('a', 64)}}","Names":["/{{name}}"],"Image":"example/{{name}}:1","State":"running","Labels":{{labels}}}]""";
        var summary = JsonSerializer.Deserialize(json, DockerJson.Default.IReadOnlyListDockerContainerSummary)!.Single();
        return ContainerMapper.FromSummary(summary);
    }
}
