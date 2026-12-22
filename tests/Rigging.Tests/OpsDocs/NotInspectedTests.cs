using System.Text.Json;
using Rigging.Agent;
using Rigging.Contracts;
using Rigging.Tests.AgentInventory;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.OpsDocs;

/// <summary>A container Docker couldn't inspect has unknown risk, and must never read as "safe".</summary>
public sealed class NotInspectedTests
{
    [Fact]
    public async Task The_agent_marks_a_container_it_could_not_inspect()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var snapshot = await operations.InventoryListAsync(TestContext.Current.CancellationToken);

            Assert.False(snapshot.Containers.Single(c => c.Id == Samples.HalfBrokenId).Inspected);
            Assert.All(snapshot.Containers.Where(c => c.Id != Samples.HalfBrokenId), c => Assert.True(c.Inspected));
        }
    }

    [Fact]
    public async Task The_cli_shows_its_risk_as_unknown()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            using var output = new StringWriter();

            await ReadCommands.InventoryAsync(operations, json: false, output, TestContext.Current.CancellationToken);

            var line = output.ToString().Split('\n').Single(l => l.StartsWith("half-broken", StringComparison.Ordinal));
            Assert.EndsWith("unknown (not inspected)", line.TrimEnd(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Not_inspected_survives_the_wire()
    {
        var container = Container("half-broken") with { Inspected = false };

        var json = JsonSerializer.Serialize(container, RiggingJson.Options);

        Assert.Contains("\"inspected\":false", json, StringComparison.Ordinal);
        Assert.False(JsonSerializer.Deserialize<ContainerInfo>(json, RiggingJson.Options)!.Inspected);
    }

    [Fact]
    public void An_app_with_an_uninspected_container_always_has_a_warning()
    {
        var web = Container("paperless-web", project: "paperless", service: "web");
        var broker = Container("paperless-broker", project: "paperless", service: "broker") with { Inspected = false };
        var alone = Container("half-broken") with { Inspected = false };

        var statuses = Compute(null, Host("h1", Snapshot(web, broker, alone)));

        var paperless = Assert.Single(statuses.App("compose:paperless").Exposure);
        Assert.Equal(ExposureKind.NotInspected, paperless.Kind);
        Assert.Equal("paperless-broker", paperless.Container);
        Assert.Equal("Couldn't inspect paperless-broker; its ports, mounts and risk aren't known", paperless.Text);
        Assert.Equal(ExposureKind.NotInspected, Assert.Single(statuses.App("container:half-broken").Exposure).Kind);
    }
}
