using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Tests.AgentInventory;
using Rigging.Web.Data;
using Rigging.Web.HomePort;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.OpsDocs;

/// <summary>What's shown for a container Rigging couldn't inspect: "unknown", never "none" or "no check".</summary>
public sealed class NotInspectedDisplayTests
{
    [Fact]
    public void A_listed_only_container_has_unknown_health_not_no_check()
    {
        var mystery = ListedOnly("mystery");
        var app = Assert.Single(Compute(null, Host("h1", Snapshot(mystery))));
        var chip = StatusChips.Health(app.Health);

        Assert.Equal(HealthState.Unknown, mystery.Health);
        Assert.Equal("running, health unknown", StatusChips.ContainerState(mystery));
        Assert.Equal((HealthVerdict.Unknown, ContainerHealth.Unknown), (app.Health.Overall, app.Health.Containers));
        Assert.Equal(("unknown", ChipTone.Neutral), (chip.Label, chip.Tone));
        Assert.StartsWith("Health unknown: mystery couldn't be inspected", chip.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void An_unknown_container_health_stops_the_app_reading_healthy()
    {
        var app = Assert.Single(Compute(null, Host("h1", Snapshot(
            Container("web", project: "paperless", health: HealthState.Healthy),
            ListedOnly("broker", project: "paperless")))));

        Assert.Equal(HealthVerdict.Unknown, app.Health.Overall);
    }

    [Fact]
    public void A_healthy_gate_does_not_vouch_for_a_container_whose_health_is_unknown()
    {
        var host = Host("h1", Snapshot(
            Container("paperless-web", project: "paperless", service: "web", ports: [Port("0.0.0.0", 8000, 8000)]),
            ListedOnly("broker", project: "paperless")), ["192.168.0.10"]);

        var up = Compute(HomePort(Gate("docs.example.com", "http://192.168.0.10:8000", health: GateHealth.Healthy)), host)
            .App("compose:paperless");
        var down = Compute(HomePort(Gate("docs.example.com", "http://192.168.0.10:8000", health: GateHealth.Unhealthy)), host)
            .App("compose:paperless");

        Assert.Equal((GateHealth.Healthy, HealthVerdict.Unknown), (up.Health.Gate, up.Health.Overall));
        Assert.Equal("unknown", StatusChips.Health(up.Health).Label);
        // A gate that says the app is down still wins.
        Assert.Equal(HealthVerdict.Unhealthy, down.Health.Overall);
    }

    [Fact]
    public void The_volume_failure_path_keeps_what_the_container_inspect_said()
    {
        var container = JsonSerializer.Deserialize(Samples.Read("container-sonarr.json"), DockerJson.Default.DockerContainer)!;

        var info = ContainerMapper.Uninspected(container);

        Assert.False(info.Inspected);
        Assert.Equal((HealthState.Healthy, "unknown"), (info.Health, info.RestartPolicy));
        Assert.Empty(info.Ports);
        Assert.Equal("running, healthy", StatusChips.ContainerState(info));
    }

    [Fact]
    public async Task The_apps_page_shows_the_not_inspected_warning()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "display");
        var token = await AddSessionAsync(factory, admin.Id);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            db.Hosts.Add(new AgentHost
            {
                Id = "h1",
                Name = "nas",
                AgentSigningKey = "key",
                Fingerprint = "otter maple comet lunar pilot ember",
                PairedAt = DateTimeOffset.UtcNow,
                AgentVersion = "0.1.0",
            });
            db.Inventories.Add(new InventoryRecord
            {
                HostId = "h1",
                TakenAt = DateTimeOffset.UtcNow,
                SnapshotJson = JsonSerializer.Serialize(Snapshot(Container("plain"), ListedOnly("mystery")), RiggingJson.Options),
            });
            await db.SaveChangesAsync(Ct);
        }

        using var client = Client(factory, cookies: false);
        using var apps = await GetWithSessionAsync(client, "/apps", token);
        var body = await apps.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, apps.StatusCode);
        Assert.Contains(">not inspected</", body, StringComparison.Ordinal);
    }

    [Fact]
    public void The_details_say_unknown_for_an_uninspected_containers_ports()
    {
        Assert.Equal("unknown (not inspected)", StatusChips.NoPortsText(ListedOnly("mystery")));
        Assert.Equal("none published", StatusChips.NoPortsText(Container("plain")));
        Assert.Null(StatusChips.NoPortsText(Container("web", ports: [Port("0.0.0.0", 8080, 80)])));
    }

    /// <summary>A container as the agent reports it when Docker lists it but won't inspect it.</summary>
    private static ContainerInfo ListedOnly(string name, string? project = null)
    {
        var labels = project is null ? "{}" : $$"""{"com.docker.compose.project":"{{project}}","com.docker.compose.service":"{{name}}"}""";
        var json = $$"""[{"Id":"{{new string('b', 64)}}","Names":["/{{name}}"],"Image":"example/{{name}}:1","State":"running","Labels":{{labels}}}]""";
        return ContainerMapper.FromSummary(JsonSerializer.Deserialize(json, DockerJson.Default.IReadOnlyListDockerContainerSummary)!.Single());
    }
}
