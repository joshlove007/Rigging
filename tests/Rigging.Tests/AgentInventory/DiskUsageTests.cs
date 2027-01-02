using System.Net;
using System.Text;
using Rigging.Tests.Channel;
using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Components.Parts;

namespace Rigging.Tests.AgentInventory;

/// <summary><c>disk.usage</c> (FEAT-005): what Docker says takes the room, measured once and kept.</summary>
public sealed class DiskUsageTests
{
    // "app" and "leftover" share 100 bytes of layers; "unknown" wasn't counted, and "odd" has no shared size.
    private const string Usage = """
        {"LayersSize":5000,
         "Images":[
           {"Id":"sha256:1111111111111111111111111111","RepoTags":["app:1"],"Size":1000,"SharedSize":100,"Containers":2},
           {"Id":"sha256:2222222222222222222222222222","RepoTags":["<none>:<none>"],"RepoDigests":["example.com/app@sha256:ab"],"Size":900,"SharedSize":100,"Containers":0},
           {"Id":"sha256:3333333333333333333333333333","RepoTags":["spare:latest"],"Size":2000,"SharedSize":0,"Containers":0},
           {"Id":"sha256:4444444444444444444444444444","RepoTags":["unknown:1"],"Size":700,"SharedSize":0,"Containers":-1},
           {"Id":"sha256:5555555555555555555555555555","RepoTags":["odd:1"],"Size":600,"SharedSize":-1,"Containers":0}],
         "Volumes":[
           {"Name":"data","Labels":{"com.docker.compose.project":"app","secret":"hunter2"},"Options":{"o":"password=hunter2"},"UsageData":{"Size":300,"RefCount":1}},
           {"Name":"left-over","UsageData":{"Size":50,"RefCount":0}},
           {"Name":"remote","UsageData":{"Size":-1,"RefCount":-1}}],
         "BuildCache":[
           {"Size":10,"InUse":false,"Shared":false,"Description":"RUN echo hunter2"},
           {"Size":20,"InUse":true,"Shared":false},
           {"Size":40,"InUse":false,"Shared":true}]}
        """;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_totals_count_only_what_is_known_to_be_unused()
    {
        var docker = new Daemon();
        using var operations = docker.Operations();

        var report = await operations.DiskUsageAsync(false, Ct);

        Assert.Equal(new DiskTotal(5, 5000, 3, 800 + 2000), report.Images);
        Assert.Equal(new DiskTotal(3, 350, 1, 50), report.Volumes);
        Assert.Equal(new DiskTotal(3, 30, 2, 10), report.BuildCache);
        Assert.Equal(["spare:latest", "example.com/app (sha256:222222222222)", "odd:1"], report.UnusedImages.Select(i => i.Name));
        Assert.Equal([true, false, true], report.UnusedImages.Select(i => i.Tagged));
        Assert.Equal(new DiskVolume("data", 300, 1, "app"), report.LargestVolumes[0]);
        Assert.Equal(new DiskVolume("remote", null, null, null), report.LargestVolumes[2]);
        Assert.NotNull(report.MeasuredAt);
        Assert.False(report.Blocked || report.Measuring);
        Assert.Null(report.Problem);
        // Nothing from volume options, other labels or build commands.
        Assert.DoesNotContain("hunter2", System.Text.Json.JsonSerializer.Serialize(report), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_measurement_is_kept_until_asked_again_or_something_is_removed()
    {
        var docker = new Daemon();
        using var operations = docker.Operations();

        await operations.DiskUsageAsync(false, Ct);
        await operations.DiskUsageAsync(false, Ct);
        Assert.Equal(1, docker.Asked);
        await operations.DiskUsageAsync(true, Ct);
        Assert.Equal(2, docker.Asked);
        operations.ForgetDiskUsage();
        await operations.DiskUsageAsync(false, Ct);
        Assert.Equal(3, docker.Asked);
    }

    [Fact]
    public async Task A_slow_measurement_is_made_once_and_asked_about_again()
    {
        var gate = new TaskCompletionSource();
        var docker = new Daemon { Hold = gate.Task };
        using var operations = docker.Operations(TimeSpan.FromMilliseconds(20));

        var first = await operations.DiskUsageAsync(false, Ct);
        var second = await operations.DiskUsageAsync(true, Ct);
        Assert.True(first.Measuring && second.Measuring);
        Assert.Null(first.MeasuredAt);

        gate.SetResult();
        var done = await operations.DiskUsageAsync(false, Ct);
        while (done.Measuring)
        {
            done = await operations.DiskUsageAsync(false, Ct);
        }

        Assert.Equal(5000, done.Images.Bytes);
        Assert.Equal(1, docker.Asked);
    }

    [Fact]
    public async Task Measuring_again_is_followed_to_its_end_and_a_failure_keeps_the_figures_from_before()
    {
        var docker = new Daemon();
        using var operations = docker.Operations(TimeSpan.FromMilliseconds(20));
        var first = await operations.DiskUsageAsync(false, Ct);
        while (first.Measuring)
        {
            first = await operations.DiskUsageAsync(false, Ct);
        }

        var gate = new TaskCompletionSource();
        (docker.Hold, docker.Status) = (gate.Task, HttpStatusCode.InternalServerError);
        Assert.True((await operations.DiskUsageAsync(true, Ct)).Measuring);
        var asked = await operations.DiskUsageAsync(false, Ct);
        Assert.True(asked.Measuring);
        Assert.Equal(5000, asked.Images.Bytes);

        gate.SetResult();
        var done = await operations.DiskUsageAsync(false, Ct);
        while (done.Measuring)
        {
            done = await operations.DiskUsageAsync(false, Ct);
        }

        Assert.NotNull(done.Problem);
        Assert.Equal(5000, done.Images.Bytes);
        Assert.Equal(2, docker.Asked);
    }

    [Fact]
    public async Task A_clean_up_during_a_measurement_waits_for_it_and_reads_again_rather_than_asking_twice_at_once()
    {
        var gate = new TaskCompletionSource();
        var docker = new Daemon { Hold = gate.Task };
        using var operations = docker.Operations(TimeSpan.FromMilliseconds(20));
        Assert.True((await operations.DiskUsageAsync(false, Ct)).Measuring);

        operations.ForgetDiskUsage();
        Assert.True((await operations.DiskUsageAsync(false, Ct)).Measuring);
        Assert.True((await operations.DiskUsageAsync(true, Ct)).Measuring);
        Assert.Equal(1, docker.Asked);

        gate.SetResult();
        var done = await operations.DiskUsageAsync(false, Ct);
        while (done.Measuring)
        {
            done = await operations.DiskUsageAsync(false, Ct);
        }

        // The first answer may have counted what was removed, so it's read once more, after it.
        Assert.Equal(2, docker.Asked);
        Assert.Equal(1, docker.MostAtOnce);
        Assert.NotNull(done.MeasuredAt);
    }

    [Fact]
    public async Task Figures_taken_while_a_removal_went_on_are_marked_and_measured_again_afterwards()
    {
        var docker = new Daemon();
        var time = new ManualTime();
        using var operations = docker.Operations(time: time);
        operations.ForgetDiskUsage(stillClearing: true);

        Assert.True((await operations.DiskUsageAsync(false, Ct)).Stale);
        time.Advance(TimeSpan.FromMinutes(5));
        Assert.True((await operations.DiskUsageAsync(false, Ct)).Stale);
        Assert.Equal(1, docker.Asked);

        time.Advance(TimeSpan.FromMinutes(6));
        Assert.False((await operations.DiskUsageAsync(false, Ct)).Stale);
        Assert.Equal(2, docker.Asked);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, true)]
    [InlineData(HttpStatusCode.MethodNotAllowed, true)]
    [InlineData(HttpStatusCode.InternalServerError, false)]
    public async Task A_host_that_cant_answer_says_why(HttpStatusCode status, bool blocked)
    {
        var docker = new Daemon { Status = status };
        using var operations = docker.Operations();

        var report = await operations.DiskUsageAsync(false, Ct);
        var again = await operations.DiskUsageAsync(false, Ct);

        Assert.Equal(blocked, report.Blocked);
        Assert.Equal(blocked, report.Problem is null);
        Assert.Equal(report.Problem, again.Problem);
        Assert.Null(report.MeasuredAt);
        // A proxy that may just have been fixed is asked again; a failure is kept, until someone asks for a new one.
        Assert.Equal(blocked ? 2 : 1, docker.Asked);
        await operations.DiskUsageAsync(true, Ct);
        Assert.Equal(blocked ? 3 : 2, docker.Asked);
    }

    [Fact]
    public async Task A_measurement_that_fails_late_is_told_to_whoever_asks_next_not_started_over()
    {
        var gate = new TaskCompletionSource();
        var docker = new Daemon { Hold = gate.Task, Status = HttpStatusCode.InternalServerError };
        using var operations = docker.Operations(TimeSpan.FromMilliseconds(20));
        Assert.True((await operations.DiskUsageAsync(false, Ct)).Measuring);

        gate.SetResult();
        var done = await operations.DiskUsageAsync(false, Ct);
        while (done.Measuring)
        {
            done = await operations.DiskUsageAsync(false, Ct);
        }

        Assert.NotNull(done.Problem);
        Assert.Equal(1, docker.Asked);
    }

    [Fact]
    public void Big_unused_images_are_a_health_warning()
    {
        static HostFacts With(long? unused) => new("1", "Linux", "x64", "29.0.0", null, 0, DateTimeOffset.UnixEpoch,
            new HostHealth([], null, null, null, null, unused));
        static IReadOnlyList<HostHealthItem> Images(long? unused) =>
            [.. HostHealthCheck.Problems(With(unused), null, true).Where(i => i.Key == "images")];

        Assert.Empty(Images(null));
        Assert.Empty(Images(HostHealthCheck.UnusedImagesWarnBytes - 1));
        Assert.Equal("Unused images hold at least 12 GB", Assert.Single(Images(12L << 30)).Title);
    }

    [Fact]
    public void The_page_says_it_in_plain_words()
    {
        Assert.Equal("5 MB", HostDiskPanel.Bytes(5 << 20));
        Assert.Equal("1.5 GB", HostDiskPanel.Bytes(3L << 29));
        Assert.Equal("not in use", HostDiskPanel.Used(0));
        Assert.Equal("use unknown", HostDiskPanel.Used(null));
        Assert.Equal("Volumes, biggest first", HostDiskPanel.Listed("Volumes", 3, 3));
        Assert.Equal("Volumes: the biggest 100 of 130", HostDiskPanel.Listed("Volumes", 100, 130));
        Assert.Contains("too old", HostDiskPanel.Problem(ChannelErrors.OpNotAllowed), StringComparison.Ordinal);
        Assert.Contains("can't be pulled again", HostDiskPanel.Question(DiskCleanups.UnusedImages, "nas").Message, StringComparison.Ordinal);
    }

    private sealed class Daemon : HttpMessageHandler
    {
        private int _asked;

        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;

        public Task Hold { get; set; } = Task.CompletedTask;

        public int Asked => Volatile.Read(ref _asked);

        private int _now;

        public int MostAtOnce { get; private set; }

        public AgentOperations Operations(TimeSpan? wait = null, TimeProvider? time = null) =>
            new(new DockerClient(this, "fake"), time ?? TimeProvider.System) { DiskWait = wait ?? TimeSpan.FromSeconds(10) };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var path = request.RequestUri!.PathAndQuery;
            var status = HttpStatusCode.OK;
            var body = "OK";
            if (path != "/_ping")
            {
                Assert.EndsWith("/system/df?type=image&type=volume&type=build-cache", path, StringComparison.Ordinal);
                Assert.Equal(HttpMethod.Get, request.Method);
                Interlocked.Increment(ref _asked);
                MostAtOnce = Math.Max(MostAtOnce, Interlocked.Increment(ref _now));
                await Hold;
                Interlocked.Decrement(ref _now);
                (status, body) = (Status, Status == HttpStatusCode.OK ? Usage : "");
            }

            var response = new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
            response.Headers.Add("Api-Version", "1.47");
            return response;
        }
    }
}
