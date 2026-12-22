using System.Text.Json;
using System.Text.Json.Nodes;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Tests.AgentInventory;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.UiPages;

public sealed class StoppedContainerTests
{
    // As Docker Desktop reported them: stopped containers keep their last health status, which is stale.
    [Theory]
    [InlineData(137, "unhealthy")]
    [InlineData(137, "healthy")]
    [InlineData(0, "unhealthy")]
    [InlineData(0, null)]
    public void A_stopped_container_shows_not_running_from_dockers_answer_to_the_apps_page(int exitCode, string? lastHealth)
    {
        var inspect = JsonNode.Parse(Samples.Read("container-sonarr.json"))!;
        var state = inspect["State"]!;
        state["Status"] = "exited";
        state["Running"] = false;
        state["Pid"] = 0;
        state["ExitCode"] = exitCode;
        state["Health"] = lastHealth is null ? null : new JsonObject { ["Status"] = lastHealth, ["FailingStreak"] = 3 };
        var container = JsonSerializer.Deserialize(inspect.ToJsonString(), DockerJson.Default.DockerContainer)!;

        var info = ContainerMapper.Map(container, new Dictionary<string, DockerVolume>(), null);
        var app = Assert.Single(Compute(null, Host("h1", Snapshot(info))));
        var chip = StatusChips.Health(app.Health);

        Assert.Equal(HealthVerdict.NotRunning, app.Health.Overall);
        Assert.Equal(("not running", ChipTone.Bad), (chip.Label, chip.Tone));
        Assert.DoesNotContain("nhealthy", chip.Explanation, StringComparison.Ordinal);
    }

    [Fact]
    public void A_compose_app_with_a_stopped_container_is_partly_running()
    {
        var app = Assert.Single(Compute(null, Host("h1", Snapshot(
            Container("app", project: "media", health: HealthState.Healthy),
            Container("db", project: "media", state: ContainerState.Exited, health: HealthState.Unhealthy)))));
        var chip = StatusChips.Health(app.Health);

        Assert.Equal(("partly running", ChipTone.Bad, "Partly running (1 of 2 running)"), (chip.Label, chip.Tone, chip.Explanation));
        Assert.True(StatusChips.HasProblem(app));
    }
}
