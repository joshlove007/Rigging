using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Components.Parts;

namespace Rigging.Tests.AgentInventory;

/// <summary><c>stats.app</c> (FEAT-002): the sums <c>docker stats</c> makes, and what a host that can't answer says.</summary>
public sealed class AppStatsTests
{
    private static readonly string Web = new('a', 64);
    private static readonly string Db = new('b', 64);
    private static readonly string Stopped = new('c', 64);
    private static readonly string Other = new('d', 64);

    private static readonly string List = $$$"""
        [{"Id":"{{{Web}}}","Names":["/arr-web"],"State":"running","Labels":{"com.docker.compose.project":"arr"}},
         {"Id":"{{{Db}}}","Names":["/arr-db"],"State":"running","Labels":{"com.docker.compose.project":"arr"}},
         {"Id":"{{{Stopped}}}","Names":["/arr-once"],"State":"exited","Labels":{"com.docker.compose.project":"arr"}},
         {"Id":"{{{Other}}}","Names":["/solo"],"State":"running","Labels":{}}]
        """;

    // A quarter of one second's CPU time on the whole host, and 300 MB of which 100 MB is file cache, limit 1 GB.
    private const string Sample = """
        {"cpu_stats":{"cpu_usage":{"total_usage":3000000000},"system_cpu_usage":14000000000,"online_cpus":4},
         "precpu_stats":{"cpu_usage":{"total_usage":2000000000},"system_cpu_usage":10000000000},
         "memory_stats":{"usage":314572800,"limit":1073741824,"stats":{"inactive_file":104857600}}}
        """;

    [Fact]
    public async Task An_app_is_asked_about_its_running_containers_only()
    {
        var docker = new Daemon(_ => (HttpStatusCode.OK, Sample));
        using var operations = docker.Operations();

        var report = await operations.AppStatsAsync(new AppStatsArgs(Project: "arr"), TestContext.Current.CancellationToken);

        Assert.False(report.Blocked);
        Assert.Equal(["arr-db", "arr-web"], report.Containers.Select(c => c.Name));
        Assert.Equal(new ContainerStats("arr-db", 25, 209715200, 1073741824), report.Containers[0]);
        Assert.Equal(2, docker.Asked.Count(p => p.Contains("/stats?stream=false", StringComparison.Ordinal)));
        Assert.DoesNotContain(docker.Asked, p => p.Contains(Stopped, StringComparison.Ordinal) || p.Contains(Other, StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_container_outside_compose_is_found_by_name()
    {
        var docker = new Daemon(_ => (HttpStatusCode.OK, Sample));
        using var operations = docker.Operations();

        var report = await operations.AppStatsAsync(new AppStatsArgs(Container: "solo"), TestContext.Current.CancellationToken);

        Assert.Equal("solo", Assert.Single(report.Containers).Name);
    }

    [Fact]
    public async Task An_app_with_more_containers_than_are_asked_about_says_how_many_are_missing()
    {
        var list = "[" + string.Join(',', Enumerable.Range(0, 53).Select(i =>
            $$$"""{"Id":"{{{i.ToString("x64", CultureInfo.InvariantCulture)}}}","Names":["/c{{{i:00}}}"],"State":"running","Labels":{"com.docker.compose.project":"big"}}""")) + "]";
        var docker = new Daemon(_ => (HttpStatusCode.OK, Sample)) { Containers = list };
        using var operations = docker.Operations();

        var report = await operations.AppStatsAsync(new AppStatsArgs(Project: "big"), TestContext.Current.CancellationToken);

        Assert.Equal(50, report.Containers.Count);
        Assert.Equal(3, report.Omitted);
        Assert.Equal(50, docker.Asked.Count(p => p.Contains("/stats?", StringComparison.Ordinal)));
        Assert.Equal("Only the first 50 by name are shown. 3 more running containers aren't.", AppUsagePanel.Omitted(report));
    }

    [Fact]
    public async Task The_deadline_counts_the_time_the_list_takes()
    {
        var docker = new Daemon(_ => (HttpStatusCode.OK, Sample)) { ListHangs = true };
        using var operations = docker.Operations(TimeSpan.FromMilliseconds(50));

        // Docker's own request timeout is 30 s: only the deadline can end this sooner.
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            operations.AppStatsAsync(new AppStatsArgs(Project: "arr"), TestContext.Current.CancellationToken)
                .WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task A_proxy_without_the_rule_says_so_rather_than_failing()
    {
        var docker = new Daemon(_ => (HttpStatusCode.Forbidden, ""));
        using var operations = docker.Operations();

        var report = await operations.AppStatsAsync(new AppStatsArgs(Project: "arr"), TestContext.Current.CancellationToken);

        Assert.True(report.Blocked);
        Assert.Empty(report.Containers);
    }

    [Fact]
    public async Task A_container_Docker_wont_answer_for_reads_as_unknown_not_zero()
    {
        var docker = new Daemon(path => path.Contains(Db, StringComparison.Ordinal)
            ? (HttpStatusCode.InternalServerError, "") : (HttpStatusCode.OK, Sample));
        using var operations = docker.Operations();

        var report = await operations.AppStatsAsync(new AppStatsArgs(Project: "arr"), TestContext.Current.CancellationToken);

        Assert.Equal(new ContainerStats("arr-db", null, null, null), report.Containers[0]);
        Assert.Equal(25, report.Containers[1].CpuPercent);
    }

    [Theory]
    // No sample before (one-shot, or a container that just started), so no CPU figure.
    [InlineData("""{"cpu_stats":{"cpu_usage":{"total_usage":5},"system_cpu_usage":10},"precpu_stats":{}}""", null, null)]
    // Windows: no system total, and no usage.
    [InlineData("""{"cpu_stats":{"cpu_usage":{"total_usage":5}},"precpu_stats":{"cpu_usage":{"total_usage":1}},"memory_stats":{}}""", null, null)]
    // cgroup 1 names the file cache differently.
    [InlineData("""{"memory_stats":{"usage":300,"limit":1000,"stats":{"total_inactive_file":100}}}""", null, 200L)]
    // A cache figure larger than the usage is ignored, as docker stats does.
    [InlineData("""{"memory_stats":{"usage":300,"limit":1000,"stats":{"inactive_file":400}}}""", null, 300L)]
    // The counters going backwards (a container restarted between the samples) is no reading.
    [InlineData("""{"cpu_stats":{"cpu_usage":{"total_usage":1},"system_cpu_usage":20},"precpu_stats":{"cpu_usage":{"total_usage":5},"system_cpu_usage":10}}""", null, null)]
    public void What_Docker_doesnt_give_stays_unknown(string json, double? cpu, long? memory)
    {
        var read = AgentOperations.Usage("x", JsonSerializer.Deserialize(json, DockerJson.Default.DockerStats)!);

        Assert.Equal(cpu, read.CpuPercent);
        Assert.Equal(memory, read.MemoryBytes);
    }

    [Fact]
    public void The_page_says_it_in_plain_words()
    {
        Assert.Equal("unknown", AppUsagePanel.Cpu(null));
        Assert.Equal("0%", AppUsagePanel.Cpu(0));
        Assert.Equal("under 0.1%", AppUsagePanel.Cpu(0.02));
        Assert.Equal("2.5%", AppUsagePanel.Cpu(2.5));
        Assert.Equal("200 MB of 1.0 GB", AppUsagePanel.Memory(new("a", 1, 209715200, 1073741824)));
        Assert.Equal("unknown", AppUsagePanel.Memory(new("a", null, null, null)));
        Assert.True(AppUsagePanel.NearLimit(new("a", 1, 950, 1000)));
        Assert.False(AppUsagePanel.NearLimit(new("a", 1, 500, 1000)));
        Assert.Equal(new AppStatsArgs(Project: "arr"), AppUsagePanel.Args("compose:arr"));
        Assert.Equal(new AppStatsArgs(Container: "solo"), AppUsagePanel.Args("container:solo"));
        Assert.Contains("too old", AppUsagePanel.Problem(ChannelErrors.OpNotAllowed), StringComparison.Ordinal);
    }

    private sealed class Daemon(Func<string, (HttpStatusCode Status, string Body)> stats) : HttpMessageHandler
    {
        private readonly Lock _lock = new();

        public List<string> Asked { get; } = [];

        public string Containers { get; init; } = List;

        public bool ListHangs { get; init; }

        public AgentOperations Operations(TimeSpan? deadline = null) =>
            new(new DockerClient(this, "fake"), TimeProvider.System) { StatsDeadline = deadline ?? TimeSpan.FromSeconds(20) };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.PathAndQuery;
            lock (_lock)
            {
                Asked.Add(path);
            }

            if (ListHangs && path.EndsWith("/containers/json?all=1", StringComparison.Ordinal))
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }

            var (status, body) = path == "/_ping" ? (HttpStatusCode.OK, "OK")
                : path.EndsWith("/containers/json?all=1", StringComparison.Ordinal) ? (HttpStatusCode.OK, Containers)
                : stats(path);
            var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            response.Headers.Add("Api-Version", "1.47");
            return response;
        }
    }
}
