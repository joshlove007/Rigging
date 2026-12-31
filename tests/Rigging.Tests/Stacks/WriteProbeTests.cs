using System.Net;
using Rigging.Agent.Docker;
using Rigging.Contracts;

namespace Rigging.Tests.Stacks;

public sealed class WriteProbeTests
{
    // Answers as a proxy that lets everything through: reads as Docker would, writes with "no such container".
    private sealed class Proxy(HttpStatusCode inspect, string networks) : HttpMessageHandler
    {
        public List<string> Writes { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.AbsolutePath;
            if (request.Method != HttpMethod.Get)
            {
                Writes.Add($"{request.Method} {path}{request.RequestUri.Query}");
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            }

            if (path == "/_ping")
            {
                var pong = new HttpResponseMessage(HttpStatusCode.OK);
                pong.Headers.Add("Api-Version", "1.45");
                return Task.FromResult(pong);
            }

            var name = path.Split('/') is [_, _, "containers", var n, "json"] ? n : "";
            return Task.FromResult(path == "/v1.45/networks"
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(networks.Replace("NAME", Last, StringComparison.Ordinal)) }
                : new HttpResponseMessage(Remember(name, inspect)));
        }

        private string Last = "";

        private HttpStatusCode Remember(string name, HttpStatusCode status)
        {
            Last = name;
            return status;
        }
    }

    [Fact]
    public async Task A_change_is_a_POST_to_its_own_path_for_one_full_id()
    {
        var id = new string('a', 64);
        using var proxy = new Proxy(HttpStatusCode.NotFound, "[]");
        using var client = new DockerWriteClient(proxy);
        foreach (var write in Enum.GetValues<ContainerWrite>())
        {
            Assert.Equal(WriteOutcome.Gone, (await client.WriteAsync(write, id, TestContext.Current.CancellationToken)).Outcome);
        }

        Assert.Equal(
        [
            $"POST /v1.45/containers/{id}/start", $"POST /v1.45/containers/{id}/stop", $"POST /v1.45/containers/{id}/restart",
            $"DELETE /v1.45/containers/{id}", $"DELETE /v1.45/networks/{id}",
        ], proxy.Writes);
        foreach (var bad in new[] { "sonarr", id + "/exec", id[..12], new string('A', 64) })
        {
            await Assert.ThrowsAsync<ArgumentException>(() => client.WriteAsync(ContainerWrite.Stop, bad, TestContext.Current.CancellationToken));
        }

        Assert.Equal(5, proxy.Writes.Count);
    }

    [Fact]
    public async Task A_free_name_is_probed_with_every_write_call()
    {
        using var proxy = new Proxy(HttpStatusCode.NotFound, "[]");
        using var client = new DockerWriteClient(proxy);
        var calls = await client.ProbeAsync(TestContext.Current.CancellationToken);
        Assert.All(calls, c => Assert.Equal(ProbeStates.Allowed, c.State));
        Assert.Equal(DockerWriteClient.Calls.Count, proxy.Writes.Count);
        // At the daemon's API version, as every other call: an allow-list may only take versioned paths.
        Assert.All(proxy.Writes, w => Assert.Contains(" /v1.45/", w, StringComparison.Ordinal));
        // Never a query: the proxy can't check one, and force or v on a delete would take volumes with it.
        Assert.All(proxy.Writes, w => Assert.DoesNotContain("?", w, StringComparison.Ordinal));
    }

    [Fact]
    public async Task No_write_is_sent_for_a_name_Docker_does_not_say_is_unused()
    {
        foreach (var status in new[] { HttpStatusCode.OK, HttpStatusCode.Forbidden, HttpStatusCode.InternalServerError })
        {
            using var taken = new Proxy(status, "[{\"Name\":\"NAME\"}]");
            using var client = new DockerWriteClient(taken);
            var calls = await client.ProbeAsync(TestContext.Current.CancellationToken);
            Assert.All(calls, c => Assert.Equal(ProbeStates.Unknown, c.State));
            Assert.Empty(taken.Writes);
        }
    }
}
