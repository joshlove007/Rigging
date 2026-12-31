using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

public sealed class WritableLayerTests
{
    [Theory]
    [InlineData("/tmp/upload.part")]
    [InlineData("/var/tmp/x")]
    [InlineData("/run/nginx.pid")]
    [InlineData("/var/run/docker.sock")]
    [InlineData("/var/cache/apk/index")]
    [InlineData("/var/log/app/today.log")]
    [InlineData("/root/.cache/pip/http/a")]
    [InlineData("/app/__pycache__/main.cpython-312.pyc")]
    [InlineData("/etc/resolv.conf")]
    [InlineData("/srv/app/server.pid")]
    [InlineData("/srv/app/agent.sock")]
    public void Expected_noise_is_left_out(string path) => Assert.True(WritableLayers.IsNoise(path));

    [Theory]
    [InlineData("/config/app.db")]
    [InlineData("/etc/nginx/conf.d/site.conf")]
    [InlineData("/tmpdata/file")]
    [InlineData("/var/lib/app/state.json")]
    [InlineData("/home/app/.config/settings.json")]
    public void Data_counts(string path) => Assert.False(WritableLayers.IsNoise(path));

    [Fact]
    public void Folders_listed_only_because_something_under_them_changed_and_deletions_dont_count()
    {
        var layer = WritableLayers.Summarize("photos", 1234,
        [
            ("/config", 0), ("/config/z.db", 1), ("/config/a.db", 0), ("/config/sub", 1), ("/config/sub/b", 1),
            ("/data/c", 1), ("/data/d", 1), ("/data/e", 1), ("/usr/share/doc/readme", 2), ("/tmp", 0), ("/tmp/x", 1),
            ("/empty", 0), ("/weird\u001b[2Jname", 1),
        ]);

        // /config, /config/sub and /tmp are only parents; /empty changed by itself (its mode, say), so it counts.
        Assert.Equal(8, layer.Changed);
        Assert.Equal(2, layer.Ignored);
        Assert.Equal(WritableLayer.SampleSize, layer.Sample.Count);
        Assert.Equal(["/config/a.db", "/config/sub/b", "/config/z.db", "/data/c", "/data/d"], layer.Sample);
        Assert.Equal(1234, layer.SizeRw);
    }

    [Fact]
    public void Paths_are_shown_without_control_characters()
    {
        var layer = WritableLayers.Summarize("photos", null, [("/weird\u001b[2Jname", 1)]);

        Assert.DoesNotContain('\u001b', Assert.Single(layer.Sample));
    }

    [Fact]
    public async Task The_agent_reads_the_layer_with_two_GETs()
    {
        var (operations, docker) = Samples.Operations();
        using var _ = operations;

        var layer = (await operations.WritableLayerAsync("sonarr", TestContext.Current.CancellationToken))!;

        Assert.Equal(("sonarr", 5_242_880L, 1, 2), (layer.Container, layer.SizeRw!.Value, layer.Changed, layer.Ignored));
        Assert.Equal(["/config/sonarr.db"], layer.Sample);
        Assert.All(docker.Requests, r => Assert.Equal((HttpMethod.Get, false), (r.Method, r.HasContent)));
        Assert.Contains(docker.Requests, r => r.PathAndQuery.EndsWith("/containers/sonarr/json?size=true", StringComparison.Ordinal));
        Assert.Null(await operations.WritableLayerAsync("nothing-here", TestContext.Current.CancellationToken));
        Assert.Equal("sonarr keeps 1 file in its writable layer (5 MB), such as /config/sonarr.db",
            new WritableReport([layer]).Describe());
    }
}
