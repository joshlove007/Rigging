using System.Net;
using System.Text;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Tests.Engine;

namespace Rigging.Tests.Library;

/// <summary><c>disk.cleanup</c>: what Arcane is asked to remove, and what it never is.</summary>
public sealed class DiskCleanupTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ContainerInfo Web => FakeDocker.Container("app-web-1", "nginx:1.27", "app");

    [Theory]
    [InlineData(DiskCleanups.DanglingImages, "/api/agents/0/images/prune?dangling=true", """{"mode":"dangling"}""")]
    [InlineData(DiskCleanups.UnusedImages, "/api/agents/0/images/prune", """{"mode":"all"}""")]
    [InlineData(DiskCleanups.BuildCache, "/api/agents/0/system/prune", """{"buildCache":{"mode":"unused"}}""")]
    public async Task Only_what_was_asked_for_is_pruned_and_never_a_volume(string what, string path, string body)
    {
        var arcane = new Arcane();
        var web = Web;

        var result = await RunAsync(arcane, what, [web]);

        Assert.Equal(JobStates.Succeeded, result.State);
        Assert.Equal(
        [
            ("GET", $"/api/agents/0/containers/{web.Id}", ""),
            ("POST", path, body),
        ], arcane.Requests);
        Assert.DoesNotContain(arcane.Requests, r => (r.Path + r.Body).Contains("volume", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task The_freed_space_is_said_when_Arcane_says_it()
    {
        var result = await RunAsync(new Arcane { Answer = """{"data":{"spaceReclaimed":1610612736}}""" }, DiskCleanups.UnusedImages, [Web]);

        Assert.Equal("Arcane removed the unused images and freed 1.5 GB.", result.Message);
    }

    [Theory]
    // Another host's Arcane environment doesn't have this host's container.
    [InlineData(HttpStatusCode.NotFound, "doesn't have this host's containers")]
    [InlineData(HttpStatusCode.Forbidden, "containers:read")]
    public async Task Nothing_is_removed_unless_Arcane_shows_it_has_this_hosts_containers(HttpStatusCode status, string says)
    {
        var arcane = new Arcane { Container = status };

        var result = await RunAsync(arcane, DiskCleanups.UnusedImages, [Web]);

        Assert.Equal(JobStates.Failed, result.State);
        Assert.Contains(says, result.Message, StringComparison.Ordinal);
        Assert.Equal("GET", Assert.Single(arcane.Requests).Method);
    }

    [Fact]
    public async Task Nothing_is_removed_when_there_is_no_container_to_check_against_or_the_environment_is_a_list()
    {
        var arcane = new Arcane();

        Assert.Equal(JobStates.Failed, (await RunAsync(arcane, DiskCleanups.UnusedImages, [])).State);
        Assert.Equal(JobStates.Failed, (await RunAsync(arcane, DiskCleanups.UnusedImages, [Web], "0,1")).State);
        Assert.Empty(arcane.Requests);
    }

    [Fact]
    public async Task Without_system_prune_only_the_build_cache_is_out_of_reach_and_the_message_says_it_is_optional()
    {
        var arcane = new Arcane { SystemPrune = HttpStatusCode.Forbidden };

        var cache = await RunAsync(arcane, DiskCleanups.BuildCache, [Web]);
        var images = await RunAsync(arcane, DiskCleanups.UnusedImages, [Web]);

        Assert.Equal(JobStates.Failed, cache.State);
        Assert.Contains("system:prune", cache.Message, StringComparison.Ordinal);
        Assert.Contains("optional", cache.Message, StringComparison.Ordinal);
        Assert.Contains("remove volumes", cache.Message, StringComparison.Ordinal);
        Assert.Equal(JobStates.Succeeded, images.State);
        Assert.DoesNotContain("system:prune", Rigging.Web.Apps.AppsService.ArcanePermissions);
    }

    [Theory]
    [InlineData(DiskCleanups.UnusedImages, HttpStatusCode.OK, false)]
    // Arcane answers at once and clears afterwards, so what's measured next isn't the last word.
    [InlineData(DiskCleanups.BuildCache, HttpStatusCode.OK, true)]
    [InlineData(DiskCleanups.BuildCache, HttpStatusCode.Forbidden, false)]
    public async Task The_kept_figures_are_dropped_and_a_build_cache_clear_is_marked_as_going_on(
        string what, HttpStatusCode prune, bool stillClearing)
    {
        var docker = new FakeDocker { Containers = () => [Web] };
        using var jobs = new AgentJobs(TextWriter.Null, TimeProvider.System);
        using var cleanup = new DiskCleanup(() => Settings("0"), () => docker, new Arcane { SystemPrune = prune }, jobs, TextWriter.Null);

        await jobs.WaitAsync(cleanup.Request(new(what))!.Id!, TimeSpan.FromSeconds(10), Ct);

        Assert.Equal([stillClearing], docker.DiskForgotten);
    }

    [Theory]
    // Arcane said no, or was never reached: nothing was removed.
    [InlineData("403", JobStates.Failed)]
    [InlineData("409", JobStates.Failed)]
    [InlineData("never connected", JobStates.Failed)]
    [InlineData("no such name", JobStates.Failed)]
    // The request went out, and how it ended isn't known.
    [InlineData("500", JobStates.Unknown)]
    [InlineData("dropped", JobStates.Unknown)]
    [InlineData("reset", JobStates.Unknown)]
    [InlineData("timed out", JobStates.Unknown)]
    [InlineData("nonsense", JobStates.Unknown)]
    public async Task Only_a_refusal_or_no_connection_at_all_counts_as_failed(string how, string state)
    {
        var arcane = new Arcane
        {
            Answer = how == "nonsense" ? "<html>" : """{"data":{}}""",
            Prune = how switch
            {
                "never connected" => new HttpRequestException(HttpRequestError.ConnectionError),
                "no such name" => new HttpRequestException(HttpRequestError.NameResolutionError),
                "dropped" => new HttpRequestException(HttpRequestError.ResponseEnded),
                "reset" => new HttpRequestException(HttpRequestError.Unknown),
                "timed out" => new OperationCanceledException(),
                _ => null,
            },
            PruneStatus = int.TryParse(how, out var code) ? (HttpStatusCode)code : HttpStatusCode.OK,
        };

        var result = await RunAsync(arcane, DiskCleanups.UnusedImages, [Web]);

        Assert.Equal(state, result.State);
        Assert.Equal(state == JobStates.Unknown, result.Message!.Contains("may be gone", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_connection_that_fails_before_anything_is_asked_to_go_is_a_failure()
    {
        var result = await RunAsync(new Arcane { Lookup = new HttpRequestException(HttpRequestError.ResponseEnded) },
            DiskCleanups.UnusedImages, [Web]);

        Assert.Equal(JobStates.Failed, result.State);
    }

    [Theory]
    [InlineData("volumes")]
    [InlineData("containers")]
    [InlineData("")]
    public void Anything_else_isnt_a_clean_up(string what)
    {
        using var jobs = new AgentJobs(TextWriter.Null, TimeProvider.System);
        using var cleanup = new DiskCleanup(() => Settings("0"), () => new FakeDocker(), new Arcane(), jobs, TextWriter.Null);

        Assert.Null(cleanup.Request(new(what)));
    }

    private static ArcaneSettings Settings(string environment) => new("http://arcane.test:3552", null, environment, "key");

    private static async Task<JobResult> RunAsync(
        Arcane arcane, string what, IReadOnlyList<ContainerInfo> containers, string environment = "0")
    {
        using var jobs = new AgentJobs(TextWriter.Null, TimeProvider.System);
        var docker = new FakeDocker { Containers = () => containers };
        using var cleanup = new DiskCleanup(() => Settings(environment), () => docker, arcane, jobs, TextWriter.Null);

        var started = cleanup.Request(new(what))!;
        return await jobs.WaitAsync(started.Id!, TimeSpan.FromSeconds(10), Ct);
    }

    private sealed class Arcane : HttpMessageHandler
    {
        public HttpStatusCode Container { get; init; } = HttpStatusCode.OK;

        public string Answer { get; init; } = """{"data":{}}""";

        public HttpStatusCode SystemPrune { get; init; } = HttpStatusCode.OK;

        public HttpStatusCode PruneStatus { get; init; } = HttpStatusCode.OK;

        /// <summary>What asking about the container, or asking to prune, throws instead of answering.</summary>
        public Exception? Lookup { get; init; }

        public Exception? Prune { get; init; }

        public List<(string Method, string Path, string Body)> Requests { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is { } content ? await content.ReadAsStringAsync(cancellationToken) : "";
            Requests.Add((request.Method.Method, request.RequestUri!.PathAndQuery, body));
            if ((request.Method == HttpMethod.Get ? Lookup : Prune) is { } thrown)
            {
                throw thrown;
            }

            var status = request.Method == HttpMethod.Get ? Container
                : request.RequestUri.AbsolutePath.EndsWith("/system/prune", StringComparison.Ordinal) ? SystemPrune
                : PruneStatus;
            return new HttpResponseMessage(status)
            {
                Content = new StringContent(Answer, Encoding.UTF8, "application/json"),
            };
        }
    }
}
