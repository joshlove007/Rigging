using System.Net;
using Rigging.Web.Auth;
using Rigging.Web.Hosting;

namespace Rigging.Tests.WebAuth;

public sealed class ThrottleBoundsTests
{
    [Fact]
    public void Rotating_through_one_ipv6_64_counts_as_one_address()
    {
        var throttle = new SignInThrottle();
        for (var i = 1; i <= SignInThrottle.AddressAndUserLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword(Key($"2001:db8:1:2::{i:x}"), "josh", true));
        }

        Assert.Null(throttle.StartPassword(Key("2001:db8:1:2:ffff:ffff:ffff:ffff"), "josh", true));
        Assert.NotNull(throttle.StartPassword(Key("2001:db8:1:3::1"), "josh", true));

        // And across names: the per-address limit holds for the whole /64.
        for (var i = 0; i < SignInThrottle.AddressLimit; i++)
        {
            throttle.StartPassword(Key($"2001:db8:9:9::{i + 1:x}"), "name" + i, true);
        }

        Assert.Null(throttle.StartPassword(Key("2001:db8:9:9::beef"), "fresh-name", true));
    }

    [Fact]
    public void Refused_and_successful_attempts_leave_nothing_behind()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < SignInThrottle.AddressLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "name" + i, true));
        }

        var afterFailures = throttle.KeyCount;
        for (var i = 0; i < 1000; i++)
        {
            Assert.Null(throttle.StartPassword("203.0.113.9", "another" + i, true));
        }

        Assert.Equal(afterFailures, throttle.KeyCount);

        var clean = new SignInThrottle();
        for (var i = 0; i < 1000; i++)
        {
            clean.StartPassword("198.51.100." + (i % 250), "josh" + i, true)!.Succeeded();
            clean.StartCode("josh" + i)!.Succeeded();
        }

        Assert.Equal(0, clean.KeyCount);
    }

    [Fact]
    public void Expired_keys_are_pruned_at_most_once_a_minute()
    {
        var time = new ManualTime();
        var throttle = new SignInThrottle(time);
        for (var i = 0; i < 100; i++)
        {
            throttle.StartPassword("198.51.100." + i, "josh", true);
        }

        Assert.Equal(201, throttle.KeyCount);

        time.Now += TimeSpan.FromMinutes(16);
        throttle.StartPassword("203.0.113.1", "other", true);

        Assert.Equal(3, throttle.KeyCount);
    }

    [Fact]
    public void A_full_table_refuses_new_keys_but_not_existing_ones()
    {
        var throttle = new SignInThrottle(capacity: 10);
        for (var i = 0; i < 10; i++)
        {
            Assert.NotNull(throttle.StartPassword("198.51.100." + i, "user" + i, true));
        }

        Assert.Null(throttle.StartPassword("203.0.113.1", "newcomer", false));
        Assert.NotNull(throttle.StartPassword("198.51.100.3", "user3", true));
        Assert.True(throttle.KeyCount <= 30);
    }

    [Fact]
    public void A_name_at_its_limit_still_lets_a_clean_address_try_every_30_seconds()
    {
        var time = new ManualTime();
        var throttle = new SignInThrottle(time);
        for (var i = 0; i < SignInThrottle.UserLimit / SignInThrottle.AddressAndUserLimit; i++)
        {
            for (var j = 0; j < SignInThrottle.AddressAndUserLimit; j++)
            {
                Assert.NotNull(throttle.StartPassword("10.0.0." + i, "josh", true));
            }
        }

        // An attacker's address with failures gets nothing more; the owner's clean one gets one try per 30 s.
        Assert.Null(throttle.StartPassword("10.0.0.1", "josh", true));
        var owner = "198.51.100.4";
        throttle.StartPassword(owner, "josh", true)!.Succeeded();
        Assert.Null(throttle.StartPassword(owner, "josh", true));

        time.Now += TimeSpan.FromSeconds(31);
        Assert.NotNull(throttle.StartPassword(owner, "josh", true));

        // That try failed, so this address now has a failure for the name and waits like the others.
        time.Now += TimeSpan.FromSeconds(31);
        Assert.Null(throttle.StartPassword(owner, "josh", true));
    }

    [Fact]
    public void A_flood_of_made_up_names_stays_bounded_and_lets_the_admin_in()
    {
        var throttle = new SignInThrottle();
        for (var a = 0; a < 2000; a++)
        {
            var address = $"10.{a / 250}.{a % 250}.1";
            for (var n = 0; n < SignInThrottle.AddressLimit; n++)
            {
                throttle.StartPassword(address, Guid.NewGuid().ToString("N"), accountExists: false);
            }
        }

        Assert.True(throttle.KeyCount <= 2000 + SignInThrottle.UnknownPairCapacity, $"{throttle.KeyCount} keys");
        Assert.NotNull(throttle.StartPassword("198.51.100.4", "josh", accountExists: true));
    }

    [Fact]
    public void Made_up_names_count_against_the_address()
    {
        var throttle = new SignInThrottle();
        for (var n = 0; n < SignInThrottle.AddressLimit; n++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "ghost" + n, accountExists: false));
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "ghost-more", accountExists: false));
        Assert.Null(throttle.StartPassword("203.0.113.9", "josh", accountExists: true));
    }

    [Fact]
    public void Made_up_and_real_names_get_the_same_answers()
    {
        var throttle = new SignInThrottle();

        var real = Enumerable.Range(0, 8).Select(_ => throttle.StartPassword("203.0.113.9", "josh", accountExists: true) is not null).ToList();
        var madeUp = Enumerable.Range(0, 8).Select(_ => throttle.StartPassword("203.0.113.10", "ghost", accountExists: false) is not null).ToList();

        Assert.Equal(real, madeUp);
        Assert.Equal(SignInThrottle.AddressAndUserLimit, real.Count(allowed => allowed));
    }

    [Fact]
    public void A_late_success_gives_back_only_to_the_window_it_counted_in()
    {
        var time = new ManualTime();
        var throttle = new SignInThrottle(time);
        var early = throttle.StartPassword("203.0.113.9", "josh", true)!;
        var earlyCode = throttle.StartCode("josh")!;

        time.Now += TimeSpan.FromMinutes(16);
        for (var i = 0; i < SignInThrottle.AddressAndUserLimit - 1; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh", true));
        }

        for (var i = 0; i < SignInThrottle.CodeLimit - 1; i++)
        {
            Assert.NotNull(throttle.StartCode("josh"));
        }

        early.Succeeded();
        earlyCode.Succeeded();

        // The new window still holds all its failures: one more each, then refused.
        Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh", true));
        Assert.Null(throttle.StartPassword("203.0.113.9", "josh", true));
        Assert.NotNull(throttle.StartCode("josh"));
        Assert.Null(throttle.StartCode("josh"));
    }

    [Fact]
    public void A_clean_address_still_gets_its_grace_try_when_the_tables_are_full()
    {
        var throttle = new SignInThrottle(new ManualTime(), capacity: SignInThrottle.UserLimit / SignInThrottle.AddressAndUserLimit);
        for (var i = 0; i < SignInThrottle.UserLimit / SignInThrottle.AddressAndUserLimit; i++)
        {
            for (var j = 0; j < SignInThrottle.AddressAndUserLimit; j++)
            {
                Assert.NotNull(throttle.StartPassword("10.0.0." + i, "josh", true));
            }
        }

        // The address and (address, name) tables are full: an ordinary attempt from a new address waits...
        Assert.Null(throttle.StartPassword("198.51.100.4", "someone", false));

        // ...but josh, whose name is at its limit, can still try from a clean address.
        Assert.NotNull(throttle.StartPassword("198.51.100.5", "josh", true));
    }

    [Fact]
    public void An_at_limit_made_up_name_survives_an_overflow_and_the_table_stays_bounded()
    {
        var throttle = new SignInThrottle(new ManualTime(), unknownPairCapacity: 3);
        for (var i = 0; i < SignInThrottle.AddressAndUserLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "ghost", false));
        }

        // A flood of other made-up names pushes out entries under the limit, never the one at it.
        for (var i = 0; i < 100; i++)
        {
            Assert.NotNull(throttle.StartPassword("198.51.100." + (i % 200), "flood" + i, false));
            Assert.True(throttle.UnknownPairCount <= 3);
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "ghost", false));
    }

    [Fact]
    public void When_every_made_up_entry_is_at_its_limit_new_ones_count_only_against_the_address()
    {
        var throttle = new SignInThrottle(new ManualTime(), unknownPairCapacity: 2);
        foreach (var (address, name) in new[] { ("203.0.113.1", "ghost1"), ("203.0.113.2", "ghost2") })
        {
            for (var i = 0; i < SignInThrottle.AddressAndUserLimit; i++)
            {
                Assert.NotNull(throttle.StartPassword(address, name, false));
            }
        }

        // Not recorded per name, so it isn't stopped at 5; the address limit of 50 still holds.
        for (var i = 0; i < SignInThrottle.AddressLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.3", "ghost3", false));
        }

        Assert.Null(throttle.StartPassword("203.0.113.3", "ghost3", false));
        Assert.Equal(2, throttle.UnknownPairCount);
        Assert.Null(throttle.StartPassword("203.0.113.1", "ghost1", false));
        Assert.Null(throttle.StartPassword("203.0.113.2", "ghost2", false));
    }

    [Fact]
    public void A_real_admin_from_a_fresh_address_gets_in_when_other_names_have_filled_the_address_table()
    {
        const int capacity = 5;
        var throttle = new SignInThrottle(new ManualTime(), capacity: capacity);
        for (var i = 0; i < capacity; i++)
        {
            Assert.NotNull(throttle.StartPassword("10.0.0." + i, "flood" + i, false));
        }

        // josh is nowhere near his limit; the address table is simply full of other names' failures.
        Assert.Null(throttle.StartPassword("198.51.100.1", "made-up", false));
        Assert.NotNull(throttle.StartPassword("198.51.100.2", "josh", true));

        // The reserve is bounded too.
        var allowed = Enumerable.Range(0, SignInThrottle.CleanAddressReserve + 10)
            .Count(i => throttle.StartPassword($"172.{16 + i / 250}.{i % 250}.1", "admin" + i, true) is not null);
        Assert.Equal(SignInThrottle.CleanAddressReserve - 1, allowed);
    }

    [Fact]
    public void Windows_are_fixed_from_the_first_failure_so_about_10_fit_in_15_minutes()
    {
        var time = new ManualTime();
        var start = time.Now;
        var throttle = new SignInThrottle(time);

        // The window starts at the first failure...
        Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh", true));
        time.Now = start + TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(59);
        for (var i = 0; i < 4; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh", true));
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "josh", true));

        // ...and a new one begins 15 minutes later, whatever happened just before.
        time.Now = start + TimeSpan.FromMinutes(15);
        for (var i = 0; i < SignInThrottle.AddressAndUserLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh", true));
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "josh", true));
    }

    private static string Key(string ip) => ClientAddress.Key(IPAddress.Parse(ip));

    private sealed class ManualTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
