using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Agents;

public sealed class OfflineAfterTests
{
    [Fact]
    public async Task It_comes_from_Compose_until_one_is_saved_and_stays_between_5_minutes_and_7_days()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting("Rigging:Agents:ReconnectingFor", "00:01:00"));
        var offline = app.Services.GetRequiredService<OfflineAfter>();

        // Compose asked for one minute: the floor is clamped into range.
        Assert.Equal((TimeSpan.FromMinutes(5), false), await offline.GetAsync(Ct));

        Assert.Equal(OfflineAfter.Rule, await offline.SetAsync(TimeSpan.FromMinutes(4), "admin alex", null, Ct));
        Assert.Equal(OfflineAfter.Rule, await offline.SetAsync(TimeSpan.FromDays(8), "admin alex", null, Ct));
        Assert.Null(await offline.SetAsync(TimeSpan.FromDays(7), "admin alex", null, Ct));
        Assert.Equal((TimeSpan.FromDays(7), true), await offline.GetAsync(Ct));

        Assert.Null(await offline.SetAsync(null, "admin alex", null, Ct));
        Assert.Equal((TimeSpan.FromMinutes(5), false), await offline.GetAsync(Ct));

        await using var scope = app.Services.CreateAsyncScope();
        var audit = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking()
            .Where(a => a.Action == OfflineAfter.SavedAction).Select(a => a.Details).ToListAsync(Ct);
        Assert.Equal(["set to 7 days", "back to the server's setting (5 minutes)"], audit);
    }

    [Fact]
    public async Task Without_Compose_it_is_an_hour()
    {
        await using var factory = new RiggingFactory();
        Assert.Equal((TimeSpan.FromHours(1), false), await factory.Services.GetRequiredService<OfflineAfter>().GetAsync(Ct));
        Assert.Equal("1 hour", OfflineAfter.Describe(TimeSpan.FromHours(1)));
        Assert.Equal("90 minutes", OfflineAfter.Describe(TimeSpan.FromMinutes(90)));
    }

    [Fact]
    public async Task A_host_gone_for_hours_is_still_reconnecting_when_offline_means_a_day()
    {
        await using var factory = new RiggingFactory();
        WebApplicationFactory<Program> app = factory;
        await AddHostAsync(app, "slow-host", "slow.example.com");
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var host = await db.Hosts.AsTracking().SingleAsync(h => h.Id == "slow-host", Ct);
            host.LastSeenAt = DateTimeOffset.UtcNow.AddHours(-3);
            await db.SaveChangesAsync(Ct);
        }

        var session = await SessionAsync(app, await AddAdminAsync(app, "offline-after"));
        using var client = Client(app);
        string Badge(string html) => html[html.IndexOf("slow.example.com", StringComparison.Ordinal)..];

        using (var page = await GetWithSessionAsync(client, "/hosts", session))
        {
            Assert.Matches("^[^§]*?>Offline</span>", Badge(await page.Content.ReadAsStringAsync(Ct)));
        }

        Assert.Null(await app.Services.GetRequiredService<OfflineAfter>().SetAsync(TimeSpan.FromDays(1), "admin alex", null, Ct));
        using (var page = await GetWithSessionAsync(client, "/hosts", session))
        {
            var html = await page.Content.ReadAsStringAsync(Ct);
            Assert.Matches("^[^§]*?>Reconnecting</span>", Badge(html));
            Assert.Matches(@"offline after\s+1 day", html);
        }
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
}
