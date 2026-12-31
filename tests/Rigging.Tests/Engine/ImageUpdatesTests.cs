using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Web.Images;

namespace Rigging.Tests.Engine;

public sealed class ImageUpdatesTests
{
    private static readonly string Old = "sha256:" + new string('a', 64);

    [Fact]
    public async Task Check_now_asks_the_agent_about_its_own_images_and_keeps_the_answer_across_a_restart()
    {
        await using var h = await EngineHarness.StartAsync();
        var app = FakeDocker.Container("app", "example.com/team/app:1", project: "app");
        h.Docker.Containers = () => [app with { Image = new ImageInfo("example.com/team/app:1", Old) }, FakeDocker.Container("built", "built-here:1")];
        var updates = h.Get<ImageUpdates>();

        Assert.Null(await updates.CheckNowAsync(h.HostId, h.Ct));

        var checks = updates.For(h.HostId)!;
        var found = checks.For(new ImageInfo("example.com/team/app:1", Old))!;
        Assert.True(found.Available);
        Assert.Equal(h.Registry.Digest, found.Update.Remote);
        Assert.NotNull(found.Since);
        Assert.Equal(ImageUpdateStates.Unknown, checks.For(new ImageInfo("built-here:1", null))!.Update.State);
        // Only the agent's own image with a registry digest was asked about, and over HTTPS.
        Assert.Equal(["https://example.com/v2/team/app/manifests/1"], h.Registry.Requests.Select(u => u.ToString()));

        // Asked again straight away: the agent answers from what it just learned, and the update keeps its first-seen time.
        Assert.Null(await updates.CheckNowAsync(h.HostId, h.Ct));
        Assert.Single(h.Registry.Requests);
        Assert.Equal(found.Since, updates.For(h.HostId)!.For(app.Image with { Digest = Old })!.Since);

        // A restarted Rigging reads the last answer back from its database.
        var restarted = ActivatorUtilities.CreateInstance<ImageUpdates>(h.App.Services);
        await restarted.LoadAsync(h.Ct);
        Assert.True(restarted.For(h.HostId)!.For(new ImageInfo("example.com/team/app:1", Old))!.Available);
    }

    [Fact]
    public async Task A_host_that_isnt_connected_says_so()
    {
        await using var h = await EngineHarness.StartAsync();

        Assert.Equal("The host's agent isn't connected.", await h.Get<ImageUpdates>().CheckNowAsync("no-such-host", h.Ct));
    }

    [Fact]
    public void Update_detection_is_a_read_only_operation() =>
        Assert.Contains(AgentOps.ImageUpdates, AgentOps.ReadOnly);
}
