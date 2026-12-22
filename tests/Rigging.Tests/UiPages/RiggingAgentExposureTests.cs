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

    [Theory]
    [InlineData("/srv/docker.sock", "/alternate/docker.sock")]
    [InlineData("/srv/./run//Docker.sock", "/data")]
    [InlineData("/srv/data", "/srv/docker.sock")]
    [InlineData(@"\\.\pipe\docker_engine", @"\\.\pipe\docker_engine")]
    public void A_writable_mount_of_any_docker_socket_next_to_the_documented_one_keeps_the_red_warning(string source, string destination)
    {
        var other = new MountInfo(MountKind.Bind, destination, source, null, null, null, false);

        var warnings = Exposure(Agent(mounts: [SocketReadOnly, State, other]));

        Assert.Contains(warnings, w => w.Kind == ExposureKind.DockerSocket);
        Assert.DoesNotContain(warnings, w => w.Kind == ExposureKind.RiggingAgentSocket);
        Assert.Contains(Exposure(Agent(mounts: [SocketReadOnly, State, other with { ReadOnly = true }])),
            w => w.Kind == ExposureKind.RiggingAgentSocket);
    }

    [Fact]
    public void Only_a_single_writable_mount_at_state_is_allowed_next_to_the_socket()
    {
        static bool Note(params MountInfo[] mounts) =>
            Exposure(Agent(mounts: mounts)).Any(w => w.Kind == ExposureKind.RiggingAgentSocket);
        var custom = new MountInfo(MountKind.Bind, "/x", "/custom", null, null, null, false);
        var cache = new MountInfo(MountKind.Volume, "/cache", null, "agent-cache", "local", null, false);
        var rootAsState = State with { Source = "/" };
        var scratch = new MountInfo(MountKind.Tmpfs, "/tmp", null, null, null, null, false);

        Assert.True(Note(SocketReadOnly, State));
        Assert.True(Note(SocketReadOnly));
        Assert.True(Note(SocketReadOnly, State, scratch, custom with { ReadOnly = true }));
        Assert.False(Note(SocketReadOnly, custom));
        Assert.False(Note(SocketReadOnly, State, cache));
        Assert.False(Note(SocketReadOnly, State, State with { Source = "/srv/other-state" }));
        Assert.False(Note(SocketReadOnly, rootAsState));
        Assert.Contains(Exposure(Agent(mounts: [SocketReadOnly, custom])), w => w.Kind == ExposureKind.DockerSocket);
    }

    [Fact]
    public void The_index_knows_both_rigging_images_apart()
    {
        Assert.Equal("rigging-agent", KnownAppIndex.Default.Match("joshlove007/rigging-agent:latest")?.Id);
        Assert.Equal("rigging", KnownAppIndex.Default.Match("joshlove007/rigging:latest")?.Id);
    }
}
