using Rigging.Web.Expiry;

namespace Rigging.Tests.Expiry;

public sealed class ExpiryRulesTests
{
    internal static readonly DateTimeOffset Now = new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);

    internal static ExpiryItem Item(double? daysLeft, TimeSpan? lifetime = null, bool warns = true, string key = "test:a") =>
        new(key, "a.example.com", "TLS certificate", [new ExpiryUse("Photos on nas", "h1", "compose:photos")],
            daysLeft is { } d ? Now.AddDays(d) : null, Lifetime: lifetime, Warns: warns);

    [Theory]
    [InlineData(200.0, ExpiryStatus.Ok, null)]
    [InlineData(31.0, ExpiryStatus.Ok, null)]
    [InlineData(30.5, ExpiryStatus.Soon, 30)]
    [InlineData(30.0, ExpiryStatus.Soon, 30)]
    [InlineData(15.0, ExpiryStatus.Soon, 30)]
    [InlineData(14.0, ExpiryStatus.Urgent, 14)]
    [InlineData(4.0, ExpiryStatus.Urgent, 14)]
    [InlineData(3.0, ExpiryStatus.Urgent, 3)]
    [InlineData(0.25, ExpiryStatus.Urgent, 3)]
    [InlineData(0.0, ExpiryStatus.Expired, 0)]
    [InlineData(-40.0, ExpiryStatus.Expired, 0)]
    public void Thresholds_set_the_status(double daysLeft, ExpiryStatus status, int? reached)
    {
        var item = Item(daysLeft);

        Assert.Equal(status, ExpiryRules.Status(item, Now));
        Assert.Equal(reached, ExpiryRules.Reached(item, Now));
    }

    [Fact]
    public void No_date_is_unknown_and_reaches_nothing()
    {
        var item = Item(null);

        Assert.Equal(ExpiryStatus.Unknown, ExpiryRules.Status(item, Now));
        Assert.Null(ExpiryRules.Reached(item, Now));
    }

    [Fact]
    public void A_threshold_longer_than_the_whole_lifetime_is_skipped()
    {
        // A 7-day API token isn't "30 days left" the moment it's made, only from 3 days.
        var week = TimeSpan.FromDays(7);

        Assert.Equal(ExpiryStatus.Ok, ExpiryRules.Status(Item(6.9, week), Now));
        Assert.Null(ExpiryRules.Reached(Item(6.9, week), Now));
        Assert.Equal(3, ExpiryRules.Reached(Item(2.5, week), Now));
        Assert.Equal(0, ExpiryRules.Reached(Item(-1, week), Now));
        // A 90-day one gets them all.
        Assert.Equal(30, ExpiryRules.Reached(Item(29, TimeSpan.FromDays(90)), Now));
    }

    [Fact]
    public void Certificates_warn_first_at_21_days_since_they_renew_themselves_at_about_30()
    {
        var certificate = Item(25) with { SoonDays = ExpiryRules.CertificateSoonDays };

        Assert.Equal([21, 14, 3, 0], ExpiryRules.ThresholdsOf(certificate));
        Assert.Equal(ExpiryStatus.Ok, ExpiryRules.Status(certificate, Now));
        Assert.Equal(ExpiryStatus.Soon, ExpiryRules.Status(certificate, Now.AddDays(4)));
        Assert.Equal(21, ExpiryRules.Reached(certificate, Now.AddDays(4)));
        Assert.Equal([30, 14, 3, 0], ExpiryRules.ThresholdsOf(Item(25)));
    }

    [Theory]
    [InlineData(90.0, 21)]
    [InlineData(365.0, 21)]
    [InlineData(47.0, 11)]
    [InlineData(6.0, 1)]
    [InlineData(2.0, 1)]
    [InlineData(null, 21)]
    public void A_certificate_s_first_warning_is_at_a_quarter_of_its_life(double? days, int soon) =>
        Assert.Equal(soon, ExpiryRules.CertificateSoonDaysFor(days is { } d ? TimeSpan.FromDays(d) : null));

    [Fact]
    public void A_healthy_short_lived_certificate_never_warns()
    {
        // Let's Encrypt's 6-day certificates, renewed at a third of their life left (2 days), checked every hour for a month.
        var life = TimeSpan.FromDays(6);
        var soon = ExpiryRules.CertificateSoonDaysFor(life);
        var issued = Now;
        WarningState? state = null;
        var raised = new List<int>();
        for (var at = Now; at < Now.AddDays(30); at = at.AddHours(1))
        {
            if (issued + life - at <= TimeSpan.FromDays(2))
            {
                issued = at;
            }

            var certificate = new ExpiryItem($"tls:{issued.Ticks}", "*.example.com", "TLS certificate", [], issued + life, Lifetime: life, SoonDays: soon);
            (state, var raise) = ExpiryWarnings.Decide(certificate, state, at);
            if (raise is { } threshold)
            {
                raised.Add(threshold);
            }

            Assert.Equal(ExpiryStatus.Ok, ExpiryRules.Status(certificate, at));
        }

        Assert.Empty(raised);
        // A stuck renewal still warns, a day before it runs out.
        var stuck = new ExpiryItem("tls:stuck", "*.example.com", "TLS certificate", [], Now.AddDays(1), Lifetime: life, SoonDays: soon);
        Assert.Equal(1, ExpiryWarnings.Decide(stuck, null, Now).Raise);
    }

    [Fact]
    public void Worse_means_a_smaller_threshold()
    {
        Assert.True(ExpiryRules.IsWorse(30, null));
        Assert.True(ExpiryRules.IsWorse(0, 3));
        Assert.False(ExpiryRules.IsWorse(14, 14));
        Assert.False(ExpiryRules.IsWorse(30, 14));
        Assert.False(ExpiryRules.IsWorse(null, null));
    }

    [Fact]
    public void Words_for_dates_and_kinds()
    {
        Assert.Equal("in 12 days", ExpiryRules.When(Now.AddDays(12.5), Now));
        Assert.Equal("in 1 day", ExpiryRules.When(Now.AddDays(1.2), Now));
        Assert.Equal("in 5 hours", ExpiryRules.When(Now.AddHours(5), Now));
        Assert.Equal("within the hour", ExpiryRules.When(Now.AddMinutes(20), Now));
        Assert.Equal("3 hours ago", ExpiryRules.When(Now.AddHours(-3.5), Now));
        Assert.Equal("2 days ago", ExpiryRules.When(Now.AddDays(-2.5), Now));
        Assert.Equal("Overdue", ExpiryRules.Label(ExpiryStatus.Expired, ExpiryDateKind.RotateBy));
        Assert.Equal("Expired", ExpiryRules.Label(ExpiryStatus.Expired, ExpiryDateKind.Expires));
        Assert.Equal("TLS certificate a.example.com expires in 14 days (15 Jan 2027).", ExpiryRules.Sentence(Item(14), Now));
        Assert.Equal("API key UniFi is due to be replaced in 3 days (4 Jan 2027).",
            ExpiryRules.Sentence(new ExpiryItem("x", "UniFi", "API key", [], Now.AddDays(3), ExpiryDateKind.RotateBy), Now));
    }

    [Fact]
    public void A_date_set_by_hand_lasts_to_the_end_of_its_day()
    {
        var at = ManualDate.EndOf(new DateOnly(2027, 1, 13));

        Assert.Equal(new DateTimeOffset(2027, 1, 13, 23, 59, 59, TimeSpan.Zero), at);
        Assert.Equal("in 1 day", ExpiryRules.When(at, new DateTimeOffset(2027, 1, 12, 8, 0, 0, TimeSpan.Zero)));
        Assert.Equal("in 16 hours", ExpiryRules.When(at, new DateTimeOffset(2027, 1, 13, 8, 0, 0, TimeSpan.Zero)));
    }

    [Fact]
    public void The_list_is_worst_first_then_soonest()
    {
        var ordered = ExpiryRules.Order(
            [Item(100, key: "ok"), Item(null, key: "unknown"), Item(20, key: "soon"), Item(-1, key: "expired"), Item(2, key: "urgent")], Now);

        Assert.Equal(["expired", "urgent", "soon", "unknown", "ok"], ordered.Select(i => i.Key));
    }
}
