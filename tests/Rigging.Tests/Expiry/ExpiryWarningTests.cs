using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Data;
using Rigging.Web.Expiry;
using static Rigging.Tests.Expiry.ExpiryRulesTests;

namespace Rigging.Tests.Expiry;

public sealed class ExpiryWarningTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public void Each_threshold_warns_once()
    {
        var item = Item(40);
        WarningState? state = null;
        var raised = new List<int>();
        // Every 6 hours for 45 days, as the schedule would look.
        for (var at = Now; at < Now.AddDays(45); at = at.AddHours(6))
        {
            (state, var raise) = ExpiryWarnings.Decide(item, state, at);
            if (raise is { } threshold)
            {
                raised.Add(threshold);
            }
        }

        Assert.Equal([30, 14, 3, 0], raised);
    }

    [Fact]
    public void Several_thresholds_at_once_warn_once_for_the_worst()
    {
        var (state, raise) = ExpiryWarnings.Decide(Item(2), null, Now);
        var (_, again) = ExpiryWarnings.Decide(Item(2), state, Now.AddHours(1));

        Assert.Equal(3, raise);
        Assert.Null(again);
    }

    [Fact]
    public void Nothing_is_kept_or_raised_for_an_item_far_from_expiry_or_without_a_date()
    {
        Assert.Equal((null, null), ExpiryWarnings.Decide(Item(200), null, Now));
        Assert.Equal((null, null), ExpiryWarnings.Decide(Item(null), null, Now));
        Assert.Equal((null, null), ExpiryWarnings.Decide(Item(1, warns: false), null, Now));
    }

    [Fact]
    public void A_later_date_starts_over_and_an_earlier_one_never_does()
    {
        var (warned, _) = ExpiryWarnings.Decide(Item(10), null, Now);

        // Renewed: far off, so nothing now, and the thresholds can warn again later.
        var (renewed, quiet) = ExpiryWarnings.Decide(Item(90), warned, Now);
        Assert.Null(quiet);
        Assert.Equal(new WarningState(Now.AddDays(90), null), renewed);
        Assert.Equal(30, ExpiryWarnings.Decide(Item(90), renewed, Now.AddDays(61)).Raise);

        // Two certificates taking turns on one name: the earlier one again doesn't repeat its warning.
        var (back, repeat) = ExpiryWarnings.Decide(Item(10), new WarningState(Now.AddDays(90), 14), Now);
        Assert.Null(repeat);
        Assert.Equal(Now.AddDays(90), back!.ExpiresAt);
    }

    [Fact]
    public async Task Warnings_are_saved_audited_once_and_survive_a_restart()
    {
        await using var factory = new RiggingFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        IReadOnlyList<ExpiryItem> items = [Item(10, key: "test:soon"), Item(100, key: "test:fine"), Item(-1, key: "test:gone")];

        var first = await ExpiryWarnings.RaiseAsync(db, items, Now, Ct);
        var second = await ExpiryWarnings.RaiseAsync(db, items, Now.AddHours(1), Ct);

        Assert.Equal(["test:soon", "test:gone"], first.Select(w => w.Item.Key));
        Assert.Equal([14, 0], first.Select(w => w.Threshold));
        Assert.Empty(second);
        var audit = await db.Audit.AsNoTracking().Where(a => a.Action == ExpiryWarnings.Action).OrderBy(a => a.Id).ToListAsync(Ct);
        Assert.Equal(2, audit.Count);
        Assert.All(audit, a => Assert.Equal("system", a.Actor));
        Assert.Equal("TLS certificate a.example.com expires in 10 days (11 Jan 2027). Used by Photos on nas.", audit[0].Details);
        // Only items with something to remember are kept.
        Assert.Equal(2, await db.Settings.CountAsync(s => s.Key.StartsWith(ExpiryWarnings.Prefix), Ct));

        // A new context, as after a restart: still nothing new to say until the next threshold.
        await using var other = factory.Services.CreateAsyncScope();
        var fresh = other.ServiceProvider.GetRequiredService<RiggingDb>();
        Assert.Empty(await ExpiryWarnings.RaiseAsync(fresh, items, Now.AddDays(1), Ct));
        Assert.Equal([3], (await ExpiryWarnings.RaiseAsync(fresh, items, Now.AddDays(7.5), Ct)).Select(w => w.Threshold));
    }

    [Fact]
    public async Task What_was_warned_about_a_gone_item_is_dropped_once_its_date_is_well_past()
    {
        await using var factory = new RiggingFactory();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await ExpiryWarnings.RaiseAsync(db, [Item(-1, key: "test:old")], Now, Ct);

        await ExpiryWarnings.RaiseAsync(db, [], Now.AddDays(30), Ct);
        Assert.Equal(1, await db.Settings.CountAsync(s => s.Key.StartsWith(ExpiryWarnings.Prefix), Ct));

        await ExpiryWarnings.RaiseAsync(db, [], Now.Add(ExpiryWarnings.KeepAfterExpiry).AddDays(1), Ct);
        Assert.Equal(0, await db.Settings.CountAsync(s => s.Key.StartsWith(ExpiryWarnings.Prefix), Ct));
    }
}
