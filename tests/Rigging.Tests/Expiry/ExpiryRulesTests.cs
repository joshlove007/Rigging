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
    // Thresholds compare the exact time left: 30.5 days is more than 30, though it rounds down to "30 days".
    [InlineData(30.5, ExpiryStatus.Ok, null)]
    [InlineData(30.0, ExpiryStatus.Soon, 30)]
    [InlineData(29.9, ExpiryStatus.Soon, 30)]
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
        // Let's Encrypt's 6-day certificates (160 hours), renewed by a client that looks only twice a day once a third of
        // the life is left (about 53 hours), so as late as about 41 hours left. Checked every hour for a month.
        var life = TimeSpan.FromHours(160);
        var issued = Now;
        WarningState? state = null;
        var raised = new List<int>();
        for (var at = Now; at < Now.AddDays(30); at = at.AddHours(1))
        {
            if ((at - Now).TotalHours % 12 == 0 && issued + life - at <= life / 3)
            {
                issued = at;
            }

            var certificate = Certificate(issued + life, life);
            (state, var raise) = ExpiryWarnings.Decide(certificate, state, at);
            if (raise is { } threshold)
            {
                raised.Add(threshold);
            }

            Assert.Equal(ExpiryStatus.Ok, ExpiryRules.Status(certificate, at));
        }

        Assert.Empty(raised);
        // A stuck renewal still warns, a day before it runs out.
        Assert.Equal(1, ExpiryWarnings.Decide(Certificate(Now.AddDays(1), life), null, Now).Raise);
    }

    [Fact]
    public void A_short_certificate_warns_at_a_quarter_of_its_life_exactly()
    {
        var life = TimeSpan.FromHours(160);

        // 47 hours rounds down to "1 day", but it's more than the 40 hours that a quarter of the life is.
        Assert.Null(ExpiryRules.Reached(Certificate(Now.AddHours(47), life), Now));
        Assert.Null(ExpiryRules.Reached(Certificate(Now.AddHours(41), life), Now));
        Assert.Equal(1, ExpiryRules.Reached(Certificate(Now.AddHours(40), life), Now));
        Assert.Equal(ExpiryStatus.Urgent, ExpiryRules.Status(Certificate(Now.AddHours(40), life), Now));
        // A 90-day certificate's first threshold is still 21 days; without a lifetime there's no exact one.
        Assert.Equal(TimeSpan.FromDays(21), ExpiryRules.CertificateSoonWithin(TimeSpan.FromDays(90)));
        Assert.Null(ExpiryRules.CertificateSoonWithin(null));
    }

    [Fact]
    public void A_stuck_short_certificate_warns_once_then_once_more_when_it_expires()
    {
        // Issued once and never renewed: the 40-hour warning, then "expired", and nothing in between or twice.
        var life = TimeSpan.FromHours(160);
        var certificate = Certificate(Now + life, life);
        WarningState? state = null;
        var raised = new List<(int Threshold, double HoursLeft)>();
        for (var at = Now; at < Now + life + TimeSpan.FromDays(2); at = at.AddMinutes(30))
        {
            (state, var raise) = ExpiryWarnings.Decide(certificate, state, at);
            if (raise is { } threshold)
            {
                raised.Add((threshold, (Now + life - at).TotalHours));
            }
        }

        Assert.Equal([(1, 40.0), (0, 0.0)], raised);
    }

    [Theory]
    // Between 2.5 and 3.25 days the first threshold is 2 or 3 whole days, but the exact quarter decides.
    [InlineData(10.0, 61.0, null)]
    [InlineData(10.0, 60.0, 2)]
    [InlineData(13.0, 79.0, null)]
    [InlineData(13.0, 78.0, 3)]
    [InlineData(13.0, 77.5, 3)]
    public void The_first_threshold_is_the_exact_quarter(double lifeDays, double hoursLeft, int? reached)
    {
        var life = TimeSpan.FromDays(lifeDays);

        Assert.Equal(reached, ExpiryRules.Reached(Certificate(Now.AddHours(hoursLeft), life), Now));
    }

    private static ExpiryItem Certificate(DateTimeOffset notAfter, TimeSpan life) =>
        new($"tls:{notAfter.Ticks}", "*.example.com", "TLS certificate", [], notAfter, Lifetime: life,
            SoonDays: ExpiryRules.CertificateSoonDaysFor(life), SoonWithin: ExpiryRules.CertificateSoonWithin(life));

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
