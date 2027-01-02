using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;

namespace Rigging.Tests.AgentInventory;

/// <summary>The canned Docker answers under Samples/.</summary>
internal static class Samples
{
    public const string SonarrId = "4f1c2b9a8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c5b4a3928170f6e5d4c";
    public const string MonitorId = "b7e6d5c4b3a291807f6e5d4c3b2a19087f6e5d4c3b2a19087f6e5d4c3b2a1908";
    public const string AppV2Id = "a1a2a3a4a5a6a7a8a9a0b1b2b3b4b5b6b7b8b9b0c1c2c3c4c5c6c7c8c9c0d1d2";
    public const string UsesFlakyId = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
    public const string HalfBrokenId = "c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00";
    public const string SonarrImageId = "sha256:a3b1c5d7e9f00112233445566778899aabbccddeeff001122334455667788990";
    public const string AppV2ImageId = "sha256:dededededededededededededededededededededededededededededededede";

    public static string Read(string file) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "AgentInventory", "Samples", file));

    public static DockerContainer Container(string file) =>
        JsonSerializer.Deserialize(Read(file), DockerJson.Default.DockerContainer)!;

    public static DockerVolume Volume(string file) =>
        JsonSerializer.Deserialize(Read(file), DockerJson.Default.DockerVolume)!;

    /// <summary>A Docker daemon that answers from the samples and records every request it gets.</summary>
    public static (AgentOperations Operations, FakeDocker Docker) Operations(string apiVersion = "1.52")
    {
        var fake = new FakeDocker(apiVersion);
        return (new AgentOperations(new DockerClient(fake, "fake"), TimeProvider.System), fake);
    }
}

internal sealed class FakeDocker(string apiVersion) : HttpMessageHandler
{
    public List<(HttpMethod Method, string PathAndQuery, bool HasContent)> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.PathAndQuery;
        Requests.Add((request.Method, path, request.Content is not null));
        if (path == "/_ping")
        {
            var ping = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("OK") };
            ping.Headers.Add("Api-Version", apiVersion);
            return Task.FromResult(ping);
        }

        var versioned = Regex.Match(path, @"^/v\d+\.\d+(/.*)$");
        var file = versioned.Success ? Route(versioned.Groups[1].Value) : null;
        if (file is null)
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound) { Content = new StringContent("{\"message\":\"not found\"}") });
        if (file == "500")
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError) { Content = new StringContent("{\"message\":\"boom\"}") });
        var body = file[0] is '{' or '[' ? file : Samples.Read(file);
        return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") });
    }

    private static string? Route(string path) => path switch
    {
        "/version" => """{"Version":"27.4.0","ApiVersion":"1.47"}""",
        "/info" => "info.json",
        "/containers/json?all=1" => "containers.json",
        "/networks" => "networks.json",
        _ when path.EndsWith("/stats?stream=false", StringComparison.Ordinal) => "{}",
        "/system/df?type=image&type=volume&type=build-cache" => "{}",
        $"/containers/{Samples.SonarrId}/json" or "/containers/sonarr/json" => "container-sonarr.json",
        $"/containers/{Samples.MonitorId}/json" or "/containers/monitor/json" => "container-risky.json",
        "/volumes/arr_media" => "volume-arr_media.json",
        "/volumes/arr_cache" => "volume-arr_cache.json",
        $"/images/{Samples.SonarrImageId}/json" => "image-sonarr.json",
        $"/containers/{Samples.AppV2Id}/json" or "/containers/app..v2/json" => "container-app-v2.json",
        $"/images/{Samples.AppV2ImageId}/json" => "image-app-v2.json",
        "/volumes/media..old" => "volume-media..old.json",
        "/volumes/flaky" => "500",
        "/containers/sonarr/changes" => """
            [{"Path":"/data","Kind":1},{"Path":"/opt","Kind":0},{"Path":"/opt/sonarr.db","Kind":1},{"Path":"/tmp","Kind":0},
             {"Path":"/tmp/upload.part","Kind":1},{"Path":"/usr/share/doc","Kind":2}]
            """,
        $"/containers/{Samples.UsesFlakyId}/json" or "/containers/uses-flaky/json" => "container-uses-flaky.json",
        $"/containers/{Samples.HalfBrokenId}/json" => "500",
        _ => null,
    };
}
