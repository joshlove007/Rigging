using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Agent.Secrets;
using Rigging.Agent.Stacks;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Apps;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>
/// Settings > Container managers shows a host's updates switch and can only turn it off (or drop a waiting request).
/// An agent without the switch reports it as off, so its host looks as before.
/// </summary>
public sealed class HostUpdatesSwitchTests
{
    private const string TurnOff = "Turn off updating apps";
    private const string IsOn = "Updating apps is on for";
    private const string Waiting = "Turn on updating apps at ";

    [Fact]
    public async Task Off_shows_nothing_about_updates()
    {
        await using var h = await StartAsync(new([], [], [], WritesOn: true));

        var page = await PageAsync(h);

        Assert.Contains("start and stop apps on", page, StringComparison.Ordinal);
        Assert.DoesNotContain("updating apps", page, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task On_says_so_and_turns_off_at_once_without_asking_to_confirm()
    {
        await using var h = await StartAsync(new([], [], [], WritesOn: true, UpdatesOn: true));
        var page = await PageAsync(h);
        Assert.Contains(IsOn, page, StringComparison.Ordinal);
        Assert.Contains(TurnOff, page, StringComparison.Ordinal);

        // No session has confirmed anything: narrowing needs none.
        var reply = await h.Get<StacksService>().SettingsAsync(h.HostId, new(StackSettingKinds.UpdatesOff), EngineHarness.Admin, null, h.Ct);

        Assert.True(reply.Ok, reply.Message);
        page = await PageAsync(h);
        Assert.DoesNotContain(TurnOff, page, StringComparison.Ordinal);
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            var entry = await db.Audit.AsNoTracking().SingleAsync(a => a.Action == AgentOps.StackSettings, h.Ct);
            Assert.EndsWith(": updates-off : done", entry.Details, StringComparison.Ordinal);
            return 0;
        });
    }

    [Fact]
    public async Task A_waiting_request_shows_with_its_time_and_can_be_cancelled()
    {
        var asked = new HostControlSettings.Change(StackSettingKinds.UpdatesOn, "", DateTimeOffset.UtcNow, AgentAlertWarnings.Delivered);
        await using var h = await StartAsync(new([], [], [asked], WritesOn: true));
        var page = await PageAsync(h);
        Assert.Contains(Waiting, page, StringComparison.Ordinal);
        Assert.DoesNotContain(TurnOff, page, StringComparison.Ordinal);

        var reply = await h.Get<StacksService>().SettingsAsync(
            h.HostId, new(StackSettingKinds.UpdatesOn, Cancel: true), EngineHarness.Admin, null, h.Ct);

        Assert.True(reply.Ok, reply.Message);
        Assert.DoesNotContain(Waiting, await PageAsync(h), StringComparison.Ordinal);
    }

    // The agent's settings as it keeps them: turning them on for real waits 15 minutes.
    private static async Task<EngineHarness> StartAsync(HostControlSettings.State state)
    {
        var h = await EngineHarness.StartAsync(stacks: true);
        h.AgentSecrets!.ChangeReserved(new Dictionary<string, SecretPut?>
        {
            [HostControlSettings.EntryName] = new(
                SecretKinds.Other, JsonSerializer.Serialize(state, JsonSerializerOptions.Web), [new("agent", "host-control", "Container settings")]),
        });
        return h;
    }

    private static async Task<string> PageAsync(EngineHarness h)
    {
        var name = "updates-" + Guid.NewGuid().ToString("N")[..8];
        var (admin, _) = await CreateAdminAsync(h.App, name);
        var token = await AddSessionAsync(h.App, admin.Id);
        using var client = h.App.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false });
        using var response = await GetWithSessionAsync(client, "/settings/containers", token);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(h.Ct));
    }
}
