using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

/// <summary>
/// The redaction canary (docs/design.md §12): the samples carry marker strings in every place the agent must never
/// report (environment, command, entrypoint, arguments, health check, label values off the allow list, volume options,
/// image config) and credential- or token-like values under allowed keys. None may appear in what the agent reports.
/// </summary>
public sealed class RedactionCanaryTests
{
    private static readonly string[] Markers = ["CANARY", "tok3n", "ghp_", "github.com/x", "hunter2", "password"];

    [Fact]
    public void The_samples_really_carry_the_markers()
    {
        var samples = string.Concat(Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "AgentInventory", "Samples"), "*.json")
            .Select(File.ReadAllText));

        foreach (var marker in new[] { "CANARY-ENV-", "CANARY-CMD-", "CANARY-ENTRY-", "CANARY-ARGS-", "CANARY-LABEL-", "CANARY-OPT-", "CANARY-IMGENV-", "user:tok3n@github.com/x" })
            Assert.Contains(marker, samples, StringComparison.Ordinal);
    }

    [Fact]
    public async Task No_marker_reaches_the_inventory()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var ct = TestContext.Current.CancellationToken;
            var snapshot = await operations.InventoryListAsync(ct);
            var sonarr = await operations.InventoryGetAsync("sonarr", ct);
            var monitor = await operations.InventoryGetAsync(Samples.MonitorId, ct);

            Assert.Equal(2, snapshot.Containers.Count);
            Assert.NotNull(sonarr);
            Assert.NotNull(monitor);
            Assert.Equal("sha256:5c7e1f0a9b8d7c6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e", sonarr.Image.Digest);
            Assert.Contains(sonarr.Mounts, m => m is { VolumeName: "arr_media", VolumeType: "nfs", Source: ":/volume1/media" });
            foreach (var json in new[]
            {
                JsonSerializer.Serialize(snapshot, RiggingJson.Options),
                JsonSerializer.Serialize(sonarr, RiggingJson.Options),
                JsonSerializer.Serialize(monitor, RiggingJson.Options),
            })
            {
                foreach (var marker in Markers)
                    Assert.DoesNotContain(marker, json, StringComparison.OrdinalIgnoreCase);
            }
        }
    }

    [Theory]
    [InlineData("../images/json")]
    [InlineData("sonarr/../../version")]
    [InlineData("sonarr?all=1")]
    [InlineData("")]
    [InlineData("nope")]
    public async Task Unknown_or_malformed_containers_are_null(string idOrName)
    {
        var (operations, docker) = Samples.Operations();
        using (operations)
        {
            Assert.Null(await operations.InventoryGetAsync(idOrName, TestContext.Current.CancellationToken));
        }

        Assert.DoesNotContain(docker.Requests, r => r.PathAndQuery.Contains("images", StringComparison.Ordinal) || r.PathAndQuery.Contains("version", StringComparison.Ordinal));
    }
}
