using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Rigging.Contracts;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Expiry;
using Rigging.Tests.Channel;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Expiry;

public sealed class ManualDateTests
{
    private static readonly Actor Alex = new("admin alex", "192.168.1.20");

    [Fact]
    public void Each_secret_of_a_connection_takes_a_date_and_no_value_is_read()
    {
        var connections = new[]
        {
            new ConnectionInfo("h1/c1", ConnectionKind.Router, ProviderCatalog.Unifi, "Dream Machine", "h1", "nas", true, null,
                new Dictionary<string, SettingValue>
                {
                    ["url"] = new("https://192.168.1.1", SettingSource.Ui),
                    ["apiKey"] = new(SettingValue.Masked, SettingSource.Ui),
                }),
            // A secret that isn't set has nothing to date.
            new ConnectionInfo("h1/c2", ConnectionKind.Dns, ProviderCatalog.DuckDns, "DuckDNS", "h1", "nas", false, "Enter the token.",
                new Dictionary<string, SettingValue> { ["names"] = new("myhome", SettingSource.Ui) }),
            new ConnectionInfo("cp/1", ConnectionKind.Portal, ProviderCatalog.HomePort, "HomePort", null, null, true, null,
                new Dictionary<string, SettingValue> { ["token"] = new(SettingValue.Masked, SettingSource.Ui) }),
            new ConnectionInfo("cp/1/gate", ConnectionKind.ReverseProxy, ProviderCatalog.HomePortGate, "HomePort gate", null, null, true, null,
                new Dictionary<string, SettingValue>()),
        };

        var items = ConnectionsExpirySource.Items(connections);

        Assert.Equal(["connections:h1/c1:apiKey", "connections:cp/1:token"], items.Select(i => i.Key));
        var unifi = items[0];
        Assert.Equal(("Dream Machine", "API key", "UniFi on nas"), (unifi.Name, unifi.Kind, unifi.UsedBy.Single().Text));
        Assert.True(unifi.ManualDate);
        Assert.Null(unifi.ExpiresAt);
        Assert.Equal("/settings/routers", unifi.Action!.Href);
        Assert.Equal(("HomePort", "Service token", "HomePort"), (items[1].Name, items[1].Kind, items[1].UsedBy.Single().Text));
        Assert.DoesNotContain(items, i => $"{i.Name} {i.Note} {string.Join(' ', i.StepList)}".Contains(SettingValue.Masked, StringComparison.Ordinal));
    }

    [Fact]
    public void A_date_fills_in_its_item_and_one_whose_item_is_gone_still_shows()
    {
        var dates = new Dictionary<string, ManualDate>
        {
            ["connections:h1/c1:apiKey"] = new(new DateOnly(2027, 3, 1), ExpiryDateKind.RotateBy, "Dream Machine", "API key", ["UniFi on nas"]),
            ["connections:h2/c9:token"] = new(new DateOnly(2027, 2, 1), ExpiryDateKind.Expires, "DuckDNS", "Token", ["DuckDNS on pi"]),
        };
        var found = new ExpiryItem("connections:h1/c1:apiKey", "Dream Machine", "API key", [new ExpiryUse("UniFi on nas")], null,
            ManualDate: true, Note: "Its provider doesn't say when it runs out.");
        var known = new ExpiryItem("rigging:api-token:1", "ci (rg_abc…)", "API token", [], DateTimeOffset.UnixEpoch);

        var items = ExpiryService.ApplyDates([found, known], dates);

        Assert.Equal(3, items.Count);
        Assert.Equal(ManualDate.EndOf(new DateOnly(2027, 3, 1)), items[0].ExpiresAt);
        Assert.Equal(ExpiryDateKind.RotateBy, items[0].DateKind);
        Assert.Null(items[0].Note);
        Assert.Same(known, items[1]);
        var orphan = items[2];
        Assert.Equal(("DuckDNS", "Token", "DuckDNS on pi"), (orphan.Name, orphan.Kind, orphan.UsedBy.Single().Text));
        Assert.True(orphan.ManualDate);
        Assert.StartsWith("Rigging can't see this one right now", orphan.Note, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Setting_and_clearing_a_date_is_audited_and_warns_like_any_other_expiry()
    {
        await using var factory = new RiggingFactory();
        var time = new ManualTime();
        var item = new ExpiryItem("fake:unifi", "Dream Machine", "API key", [new ExpiryUse("UniFi on nas")], null, ManualDate: true);
        var service = Service(factory, time, new FakeSource(item), new FakeSource(new ExpiryItem("other:cert", "a.example.com", "TLS certificate", [], null), "other"));
        await service.RefreshAsync(Ct);
        var soon = DateOnly.FromDateTime(time.GetUtcNow().UtcDateTime.AddDays(10));

        var refused = await service.SetDateAsync("other:cert", soon, ExpiryDateKind.Expires, Alex, Ct);
        var saved = await service.SetDateAsync("fake:unifi", soon, ExpiryDateKind.RotateBy, Alex, Ct);

        Assert.False(refused.Ok);
        Assert.True(saved.Ok);
        var dated = Assert.Single(service.Latest!.Items, i => i.Key == "fake:unifi");
        Assert.Equal(ManualDate.EndOf(soon), dated.ExpiresAt);
        Assert.Equal(ExpiryStatus.Urgent, ExpiryRules.Status(dated, time.GetUtcNow()));
        var audit = await WithDbAsync(factory, db => db.Audit.AsNoTracking().OrderBy(a => a.Id).Select(a => new { a.Actor, a.Action, a.Details, a.Address }).ToListAsync(Ct));
        Assert.Equal(new { Actor = "admin alex", Action = "expiry.date.set", Details = (string?)$"API key Dream Machine: rotate by {soon:yyyy-MM-dd}", Address = (string?)"192.168.1.20" }, audit[0]);
        Assert.Equal(("system", "expiry.warning"), (audit[1].Actor, audit[1].Action));
        Assert.StartsWith("API key Dream Machine is due to be replaced in 10 days", audit[1].Details, StringComparison.Ordinal);

        Assert.True((await service.ClearDateAsync("fake:unifi", Alex, Ct)).Ok);
        Assert.Null(Assert.Single(service.Latest!.Items, i => i.Key == "fake:unifi").ExpiresAt);
        Assert.Contains(await WithDbAsync(factory, db => db.Audit.AsNoTracking().Select(a => a.Action).ToListAsync(Ct)), a => a == "expiry.date.cleared");
    }

    [Fact]
    public async Task Saving_a_date_doesnt_ask_the_sources_again_or_wait_for_a_slow_check()
    {
        await using var factory = new RiggingFactory();
        var stuck = new TaskCompletionSource();
        var item = new ExpiryItem("fake:unifi", "Dream Machine", "API key", [], null, ManualDate: true);
        var slow = new FakeSource(item);
        var service = Service(factory, new ManualTime(), slow);
        await service.RefreshAsync(Ct);

        // A check is under way and one agent doesn't answer.
        var reading = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        slow.Before = () =>
        {
            reading.TrySetResult();
            return stuck.Task;
        };
        var running = service.RefreshAsync(Ct);

        // The check must have reached the source before the save, or the count below races it.
        await reading.Task.WaitAsync(TimeSpan.FromSeconds(10), Ct);
        var saved = await service.SetDateAsync("fake:unifi", new DateOnly(2027, 6, 1), ExpiryDateKind.Expires, Alex, Ct)
            .WaitAsync(TimeSpan.FromSeconds(10), Ct);

        Assert.True(saved.Ok);
        Assert.Equal(2, slow.Reads);
        Assert.Equal(ManualDate.EndOf(new DateOnly(2027, 6, 1)), Assert.Single(service.Latest!.Items).ExpiresAt);

        // Once the check finishes, the date is still there.
        stuck.SetResult();
        await running;
        Assert.Equal(ManualDate.EndOf(new DateOnly(2027, 6, 1)), Assert.Single(service.Latest!.Items).ExpiresAt);
    }

    [Fact]
    public async Task Saving_a_date_keeps_the_note_that_a_source_couldnt_be_read()
    {
        await using var factory = new RiggingFactory();
        var flaky = new FakeSource(new ExpiryItem("fake:unifi", "Dream Machine", "API key", [], null, ManualDate: true));
        var service = Service(factory, new ManualTime(), flaky);
        await service.RefreshAsync(Ct);
        flaky.Fail = true;
        await service.RefreshAsync(Ct);

        Assert.True((await service.SetDateAsync("fake:unifi", new DateOnly(2027, 6, 1), ExpiryDateKind.Expires, Alex, Ct)).Ok);

        Assert.Contains(service.Latest!.Notes, n => n.Contains("Showing what it found last", StringComparison.Ordinal));
        Assert.Equal(ManualDate.EndOf(new DateOnly(2027, 6, 1)), Assert.Single(service.Latest.Items).ExpiresAt);
    }

    [Fact]
    public async Task A_source_that_fails_keeps_its_last_items_and_says_so()
    {
        await using var factory = new RiggingFactory();
        var flaky = new FakeSource(new ExpiryItem("fake:a", "a", "API key", [], null));
        var service = Service(factory, new ManualTime(), flaky);
        await service.RefreshAsync(Ct);

        flaky.Fail = true;
        var report = await service.RefreshAsync(Ct);

        Assert.Equal("fake:a", Assert.Single(report.Items).Key);
        Assert.Contains(report.Notes, n => n.Contains("Showing what it found last", StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_page_lists_items_with_their_status_and_one_click_date()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "expiry");
        var token = await AddSessionAsync(factory, admin.Id);
        await WithDbAsync(factory, db => Rigging.Web.Api.ApiTokens.CreateAsync(
            db, admin.Id, "admin expiry", null, "Claude Code on pc1", 30, null, TimeProvider.System, Ct));

        await factory.Services.GetRequiredService<ExpiryService>().RefreshAsync(Ct);
        using var client = Client(factory, cookies: false);
        using var response = await GetWithSessionAsync(client, "/settings/expiring", token);
        var body = WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Ct));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Claude Code on pc1", body, StringComparison.Ordinal);
        Assert.Contains("API token", body, StringComparison.Ordinal);
        Assert.Contains("Rigging's API, for expiry", body, StringComparison.Ordinal);
        Assert.Contains("Open API tokens", body, StringComparison.Ordinal);
        Assert.Contains("href=\"/settings/expiring\"", body, StringComparison.Ordinal);
    }

    private static ExpiryService Service(RiggingFactory factory, TimeProvider time, params IExpirySource[] sources) =>
        new(sources, factory.Services.GetRequiredService<IServiceScopeFactory>(), time, NullLogger<ExpiryService>.Instance);

    private sealed class FakeSource(ExpiryItem item, string id = "fake") : IExpirySource
    {
        public string Id => id;

        public bool Fail { get; set; }

        public int Reads { get; private set; }

        public Func<Task>? Before { get; set; }

        public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
        {
            Reads++;
            if (Before is { } before)
            {
                await before();
            }

            return Fail ? throw new InvalidOperationException("down") : new ExpirySourceResult([item], []);
        }
    }
}
