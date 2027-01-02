using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Data;
using Rigging.Web.Disk;
using Rigging.Web.Framing;

namespace Rigging.Tests.Engine;

/// <summary>What the audit says about a clean-up, from the page's side, through the real agent.</summary>
public sealed class DiskActionsTests
{
    [Fact]
    public async Task A_clean_up_is_audited_when_asked_and_when_it_ends()
    {
        await using var h = await StartAsync();

        var result = await Actions(h).CleanUpAsync(h.HostId, "nas", DiskCleanups.UnusedImages, EngineHarness.Admin, h.Ct);

        Assert.True(result.Ok, result.Message);
        var entries = await EntriesAsync(h);
        Assert.Equal(["disk.cleanup", "disk.cleanup.result"], entries.Select(e => e.Action));
        Assert.Contains(": succeeded. ", entries[1].Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task One_still_running_when_Rigging_stops_watching_is_not_confirmed_rather_than_failed_or_running()
    {
        await using var h = await StartAsync();
        using var gate = new ManualResetEventSlim();
        var answers = h.Arcane.Backups!;
        h.Arcane.Backups = (method, path, body) =>
        {
            if (method == "POST")
            {
                gate.Wait(TimeSpan.FromSeconds(30));
            }

            return answers(method, path, body);
        };
        var actions = Actions(h);
        actions.Limit = TimeSpan.FromMilliseconds(100);

        var result = await actions.CleanUpAsync(h.HostId, "nas", DiskCleanups.UnusedImages, EngineHarness.Admin, h.Ct);
        gate.Set();

        Assert.False(result.Ok);
        Assert.Contains(": not confirmed. ", (await EntriesAsync(h))[1].Details, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(HttpStatusCode.InternalServerError, ": not confirmed. ")]
    [InlineData(HttpStatusCode.Forbidden, ": failed. ")]
    public async Task What_Arcane_answers_to_the_prune_decides_what_the_audit_says(HttpStatusCode status, string said)
    {
        await using var h = await StartAsync();
        h.Arcane.Backups = (method, _, _) => (method == "POST" ? status : HttpStatusCode.OK, """{"success":true,"data":{}}""");

        var result = await Actions(h).CleanUpAsync(h.HostId, "nas", DiskCleanups.UnusedImages, EngineHarness.Admin, h.Ct);

        Assert.False(result.Ok);
        Assert.Contains(said, (await EntriesAsync(h))[1].Details, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_host_that_isnt_connected_is_a_failure()
    {
        await using var h = await StartAsync();

        var result = await Actions(h).CleanUpAsync("no-such-host", "nas", DiskCleanups.BuildCache, EngineHarness.Admin, h.Ct);

        Assert.False(result.Ok);
        Assert.Contains(": failed. ", (await EntriesAsync(h))[1].Details, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(ChannelErrors.NotConnected, true)]
    [InlineData(ChannelErrors.OpNotAllowed, true)]
    [InlineData(ChannelErrors.BadArgs, true)]
    [InlineData(ChannelErrors.Busy, true)]
    [InlineData(ChannelErrors.Timeout, false)]
    [InlineData(ChannelErrors.Disconnected, false)]
    [InlineData(ChannelErrors.OpFailed, false)]
    [InlineData(ChannelErrors.BadResult, false)]
    public void Only_an_answer_that_means_nothing_started_counts_as_failed(string code, bool never) =>
        Assert.Equal(never, DiskActions.CannotHaveStarted(code));

    [Fact]
    public async Task A_refused_framed_click_leaves_no_audit_entry()
    {
        await using var h = await StartAsync();
        var actions = Actions(h);

        FramedSubmit.Enter(new FramedSubmits(null!, TimeProvider.System));
        try
        {
            await Assert.ThrowsAsync<FramedSubmitRefusedException>(
                () => actions.CleanUpAsync(h.HostId, "nas", DiskCleanups.UnusedImages, EngineHarness.Admin, h.Ct));
        }
        finally
        {
            FramedSubmit.Leave();
        }

        Assert.Empty(await EntriesAsync(h));
        Assert.Empty(h.Arcane.Requests);
    }

    private static DiskActions Actions(EngineHarness h)
    {
        var actions = h.Get<DiskActions>();
        actions.PollEvery = TimeSpan.FromMilliseconds(20);
        return actions;
    }

    private static async Task<List<AuditEntry>> EntriesAsync(EngineHarness h)
    {
        await using var scope = h.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        return await db.Audit.AsNoTracking().Where(a => a.Action.StartsWith("disk.")).OrderBy(a => a.Id).ToListAsync(h.Ct);
    }

    private static async Task<EngineHarness> StartAsync()
    {
        var h = await EngineHarness.StartAsync();
        var key = Path.GetTempFileName();
        File.WriteAllText(key, h.Arcane.ApiKey);
        h.AgentEnvironment["RIGGING_ARCANE_URL"] = "http://192.168.1.10:3552";
        h.AgentEnvironment["RIGGING_ARCANE_API_KEY_FILE"] = key;
        h.Docker.Containers = () => [FakeDocker.Container("app-web-1", "nginx:1.27", "app")];
        h.Arcane.Backups = (_, _, _) => (HttpStatusCode.OK, """{"success":true,"data":{}}""");
        return h;
    }
}
