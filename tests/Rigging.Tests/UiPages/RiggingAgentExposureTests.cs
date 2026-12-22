using Rigging.Contracts;
using Rigging.Web.Status;
using Rigging.Web.Status.Catalog;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.UiPages;

public sealed class RiggingAgentExposureTests
{
    private static readonly MountInfo SocketReadOnly = new(MountKind.Bind, "/var/run/docker.sock", "/var/run/docker.sock", null, null, null, true);
    private static readonly MountInfo SocketWritable = SocketReadOnly with { ReadOnly = false };
    private static readonly MountInfo State = new(MountKind.Bind, "/state", "/var/lib/rigging-agent", null, null, null, false);
    private static readonly RiskFlags SocketRisk = NoRisk with { DockerSocketMounted = true };

    private static ContainerInfo Agent(string image = "joshlove007/rigging-agent:latest", RiskFlags? risk = null, params MountInfo[] mounts) =>
        Container("rigging-agent", image, risk: risk ?? SocketRisk) with { Mounts = mounts };

    private static IReadOnlyList<ExposureWarning> Exposure(ContainerInfo container) => [.. StatusColumns.Exposure(container, hasRoute: false)];

    [Fact]
    public void Riggings_agent_with_the_socket_read_only_is_a_note_that_still_names_the_socket()
    {
        var warning = Assert.Single(Exposure(Agent(mounts: [SocketReadOnly, State])));
        var app = Compute(null, Host("h1", Snapshot(Agent(mounts: [SocketReadOnly, State])))).App("container:rigging-agent");
        var chip = Assert.Single(StatusChips.Exposure(app));

        Assert.Equal(ExposureKind.RiggingAgentSocket, warning.Kind);
        Assert.Contains("Docker socket mounted read-only", warning.Text, StringComparison.Ordinal);
        Assert.Equal(("Rigging agent (reads Docker)", ChipTone.Neutral), (chip.Label, chip.Tone));
        Assert.False(StatusChips.HasProblem(app));
    }

    [Fact]
    public void Anything_but_the_documented_setup_keeps_the_red_socket_warning()
    {
        var root = new MountInfo(MountKind.Bind, "/host", "/", null, null, null, false);

        Assert.Contains(Exposure(Agent(mounts: [SocketWritable, State])), w => w.Kind == ExposureKind.DockerSocket);
        Assert.Contains(Exposure(Agent(risk: SocketRisk with { Privileged = true }, mounts: [SocketReadOnly])), w => w.Kind == ExposureKind.DockerSocket);
        Assert.Contains(Exposure(Agent(mounts: [SocketReadOnly, root])), w => w.Kind == ExposureKind.DockerSocket);
        Assert.Contains(Exposure(Agent(image: "example/rigging-agent:latest", mounts: [SocketReadOnly])), w => w.Kind == ExposureKind.DockerSocket);
        Assert.Contains(Exposure(Agent(image: "joshlove007/rigging:latest", mounts: [SocketReadOnly])), w => w.Kind == ExposureKind.DockerSocket);
        Assert.All(
            [Exposure(Agent(mounts: [SocketWritable])), Exposure(Agent(risk: SocketRisk with { Privileged = true }, mounts: [SocketReadOnly]))],
            ws => Assert.DoesNotContain(ws, w => w.Kind == ExposureKind.RiggingAgentSocket));
    }

    [Fact]
    public void The_index_knows_both_rigging_images_apart()
    {
        Assert.Equal("rigging-agent", KnownAppIndex.Default.Match("joshlove007/rigging-agent:latest")?.Id);
        Assert.Equal("rigging", KnownAppIndex.Default.Match("joshlove007/rigging:latest")?.Id);
    }
}
