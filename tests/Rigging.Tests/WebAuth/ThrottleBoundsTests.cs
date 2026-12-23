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
            Assert.NotNull(throttle.StartPassword(Key($"2001:db8:1:2::{i:x}"), "josh"));
        }

        Assert.Null(throttle.StartPassword(Key("2001:db8:1:2:ffff:ffff:ffff:ffff"), "josh"));
        Assert.NotNull(throttle.StartPassword(Key("2001:db8:1:3::1"), "josh"));

        // And across names: the per-address limit holds for the whole /64.
        for (var i = 0; i < SignInThrottle.AddressLimit; i++)
        {
            throttle.StartPassword(Key($"2001:db8:9:9::{i + 1:x}"), "name" + i);
        }

        Assert.Null(throttle.StartPassword(Key("2001:db8:9:9::beef"), "fresh-name"));
    }

    [Fact]
    public void Refused_and_successful_attempts_leave_nothing_behind()
    {
        var throttle = new SignInThrottle();
        for (var i = 0; i < SignInThrottle.AddressLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "name" + i));
        }

        var afterFailures = throttle.KeyCount;
        for (var i = 0; i < 1000; i++)
        {
            Assert.Null(throttle.StartPassword("203.0.113.9", "another" + i));
        }

        Assert.Equal(afterFailures, throttle.KeyCount);

        var clean = new SignInThrottle();
        for (var i = 0; i < 1000; i++)
        {
            clean.StartPassword("198.51.100." + (i % 250), "josh" + i)!.Succeeded();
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
            throttle.StartPassword("198.51.100." + i, "josh");
        }

        // An address, an (address, name) count and its failure record each; the per-name count is in fixed slots.
        Assert.Equal(300, throttle.KeyCount);

        time.Now += TimeSpan.FromMinutes(16);
        throttle.StartPassword("203.0.113.1", "other");

        Assert.Equal(3, throttle.KeyCount);
    }

    [Fact]
    public void A_full_address_table_drops_the_oldest_address_under_the_limit_but_keeps_those_at_it()
    {
        var throttle = new SignInThrottle(new ManualTime(), capacity: 2);
        FailAcrossNames(throttle, "198.51.100.1", SignInThrottle.AddressLimit);
        FailAcrossNames(throttle, "198.51.100.2", 1);

        // A new address takes the place of the one under the limit; the one at the limit stays refused.
        FailAcrossNames(throttle, "203.0.113.1", SignInThrottle.AddressLimit);
        Assert.Equal(2, throttle.AddressCount);
        Assert.Null(throttle.StartPassword("198.51.100.1", "someone-else"));

        // With every address at the limit there's no one left to drop, so a new address only gets the 30-second tries.
        Assert.NotNull(throttle.StartPassword("203.0.113.2", "newcomer"));
        Assert.Null(throttle.StartPassword("203.0.113.2", "newcomer"));
        Assert.Equal(3, throttle.AddressCount);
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
                Assert.NotNull(throttle.StartPassword("10.0.0." + i, "josh"));
            }
        }

        // An attacker's address with failures gets nothing more; the owner's clean one gets one try per 30 s.
        Assert.Null(throttle.StartPassword("10.0.0.1", "josh"));
        var owner = "198.51.100.4";
        throttle.StartPassword(owner, "josh")!.Succeeded();
        Assert.Null(throttle.StartPassword(owner, "josh"));

        time.Now += TimeSpan.FromSeconds(31);
        Assert.NotNull(throttle.StartPassword(owner, "josh"));

        // That try failed, so this address now has a failure for the name and waits like the others.
        time.Now += TimeSpan.FromSeconds(31);
        Assert.Null(throttle.StartPassword(owner, "josh"));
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
                throttle.StartPassword(address, Guid.NewGuid().ToString("N"));
            }
        }

        // The addresses, the (address, name) counts, and the record of which pairs failed, at most one per address entry.
        Assert.True(throttle.KeyCount <= 2000 + SignInThrottle.PairCapacity + SignInThrottle.DefaultCapacity, $"{throttle.KeyCount} keys");
        Assert.NotNull(throttle.StartPassword("198.51.100.4", "josh"));
    }

    [Fact]
    public void Made_up_names_count_against_the_address()
    {
        var throttle = new SignInThrottle();
        for (var n = 0; n < SignInThrottle.AddressLimit; n++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "ghost" + n));
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "ghost-more"));
        Assert.Null(throttle.StartPassword("203.0.113.9", "josh"));
    }

    [Fact]
    public void Dropping_pairs_never_lifts_the_limit_on_a_real_name()
    {
        // The (address, name) table holds one entry, so a failure for another name pushes josh's out while it's under 5.
        // That gets an address 40 tries at josh instead of 5, but the per-name limit still stops them at 200, plus one
        // 30-second try per fresh address.
        var throttle = new SignInThrottle(new ManualTime(), pairCapacity: 1);
        const int addresses = 10;
        const int joshPerAddress = (SignInThrottle.AddressAndUserLimit - 1) * (SignInThrottle.AddressLimit / SignInThrottle.AddressAndUserLimit);
        var allowed = 0;
        for (var i = 0; i < addresses; i++)
        {
            var address = "10.0.0." + i;
            for (var round = 0; round < SignInThrottle.AddressLimit / SignInThrottle.AddressAndUserLimit; round++)
            {
                for (var k = 0; k < SignInThrottle.AddressAndUserLimit - 1; k++)
                {
                    allowed += throttle.StartPassword(address, "josh") is null ? 0 : 1;
                }

                throttle.StartPassword(address, "filler");
            }
        }

        Assert.Equal(40, joshPerAddress);
        Assert.Equal(SignInThrottle.UserLimit + addresses - (SignInThrottle.UserLimit / joshPerAddress), allowed);
    }

    [Fact]
    public void A_full_pair_table_still_holds_a_real_name_to_its_address_and_name_limits()
    {
        var throttle = new SignInThrottle(new ManualTime(), pairCapacity: 1);
        Fail(throttle, "203.0.113.1", "filler", SignInThrottle.AddressAndUserLimit);

        // Every pair entry is at its limit, so josh's pairs aren't kept: one address gets 50 tries, not 5.
        var perAddress = new List<int>();
        for (var i = 0; i < 6; i++)
        {
            var allowed = 0;
            while (throttle.StartPassword("10.0.0." + i, "josh") is not null)
            {
                allowed++;
            }

            perAddress.Add(allowed);
        }

        // Four addresses use up josh's 200; the rest get only their 30-second try.
        Assert.Equal([50, 50, 50, 50, 1, 1], perAddress);
        Assert.Equal(1, throttle.PairCount);
        Assert.Null(throttle.StartPassword("203.0.113.1", "filler"));
    }

    [Fact]
    public void An_address_whose_pair_count_was_dropped_gets_no_30_second_try_at_that_name()
    {
        var time = new ManualTime();
        var throttle = new SignInThrottle(time, pairCapacity: 41);
        Fail(throttle, "198.51.100.9", "josh", SignInThrottle.AddressAndUserLimit - 1);
        for (var i = 0; i < 39; i++)
        {
            Fail(throttle, "10.0.0." + i, "josh", SignInThrottle.AddressAndUserLimit);
        }

        Fail(throttle, "10.0.0.39", "josh", 1);

        // josh is at 200 and the table is full, so a failure for another name pushes out the oldest entry under the
        // limit: 198.51.100.9's.
        Fail(throttle, "203.0.113.1", "other", 1);
        Assert.Equal(41, throttle.PairCount);

        time.Now += TimeSpan.FromSeconds(31);
        Assert.Null(throttle.StartPassword("198.51.100.9", "josh"));
        Assert.NotNull(throttle.StartPassword("198.51.100.10", "josh"));
    }

    [Fact]
    public void An_address_whose_failures_found_no_room_in_the_pair_table_gets_no_30_second_try_at_that_name()
    {
        var time = new ManualTime();
        var throttle = new SignInThrottle(time, pairCapacity: 1);
        Fail(throttle, "203.0.113.1", "filler", SignInThrottle.AddressAndUserLimit);

        // Every pair entry is at its limit, so none of josh's failures get one.
        Fail(throttle, "198.51.100.9", "josh", 2);
        for (var i = 0; i < 3; i++)
        {
            Fail(throttle, "10.0.0." + i, "josh", SignInThrottle.AddressLimit);
        }

        Fail(throttle, "10.0.0.3", "josh", SignInThrottle.AddressLimit - 2);
        Assert.Equal(1, throttle.PairCount);

        // A fresh address gets one try. Once it has failed, neither it nor the address that failed earlier gets another.
        Assert.NotNull(throttle.StartPassword("198.51.100.10", "josh"));
        for (var i = 0; i < 3; i++)
        {
            time.Now += TimeSpan.FromSeconds(31);
            Assert.Null(throttle.StartPassword("198.51.100.9", "josh"));
            Assert.Null(throttle.StartPassword("198.51.100.10", "josh"));
        }

        Assert.NotNull(throttle.StartPassword("198.51.100.11", "josh"));
    }

    [Fact]
    public void A_late_success_gives_back_only_to_the_window_it_counted_in()
    {
        var time = new ManualTime();
        var throttle = new SignInThrottle(time);
        var early = throttle.StartPassword("203.0.113.9", "josh")!;
        var earlyCode = throttle.StartCode("josh")!;

        time.Now += TimeSpan.FromMinutes(16);
        for (var i = 0; i < SignInThrottle.AddressAndUserLimit - 1; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh"));
        }

        for (var i = 0; i < SignInThrottle.CodeLimit - 1; i++)
        {
            Assert.NotNull(throttle.StartCode("josh"));
        }

        early.Succeeded();
        earlyCode.Succeeded();

        // The new window still holds all its failures: one more each, then refused.
        Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh"));
        Assert.Null(throttle.StartPassword("203.0.113.9", "josh"));
        Assert.NotNull(throttle.StartCode("josh"));
        Assert.Null(throttle.StartCode("josh"));
    }

    [Fact]
    public void A_clean_address_still_gets_its_grace_try_when_every_address_is_at_its_limit()
    {
        // Five addresses, all at 50, and josh at 200. A one-entry pair table at its limit lets an address spend all 50 on josh.
        var time = new ManualTime();
        var throttle = new SignInThrottle(time, capacity: 5, pairCapacity: 1);
        Fail(throttle, "10.0.0.0", "filler", SignInThrottle.AddressAndUserLimit);
        Fail(throttle, "10.0.0.0", "josh", SignInThrottle.AddressLimit - SignInThrottle.AddressAndUserLimit);
        for (var i = 1; i <= 3; i++)
        {
            Fail(throttle, "10.0.0." + i, "josh", SignInThrottle.AddressLimit);
        }

        Fail(throttle, "10.0.0.4", "josh", SignInThrottle.AddressAndUserLimit);
        for (var i = SignInThrottle.AddressAndUserLimit; i < SignInThrottle.AddressLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("10.0.0.4", "other" + i));
        }

        // No address can be dropped, so a new address gets only the 30-second tries, for any name: one now...
        throttle.StartPassword("198.51.100.4", "someone")!.Succeeded();
        Assert.Null(throttle.StartPassword("198.51.100.4", "someone"));
        Assert.NotNull(throttle.StartPassword("198.51.100.5", "josh"));
        Assert.Null(throttle.StartPassword("198.51.100.5", "josh"));

        // ...and the next 30 seconds later, but only for a pair that hasn't failed since.
        time.Now += TimeSpan.FromSeconds(31);
        Assert.NotNull(throttle.StartPassword("198.51.100.4", "someone"));
        Assert.Null(throttle.StartPassword("198.51.100.5", "josh"));
        Assert.Equal(7, throttle.AddressCount);
    }

    [Fact]
    public void An_entry_at_its_limit_survives_an_overflow_and_the_table_stays_bounded()
    {
        var throttle = new SignInThrottle(new ManualTime(), pairCapacity: 3);
        Fail(throttle, "203.0.113.9", "josh", SignInThrottle.AddressAndUserLimit);

        // A flood of other names pushes out entries under the limit, never the one at it.
        for (var i = 0; i < 100; i++)
        {
            Assert.NotNull(throttle.StartPassword("198.51.100." + (i % 200), "flood" + i));
            Assert.True(throttle.PairCount <= 3);
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "josh"));
    }

    [Fact]
    public void Any_fresh_address_gets_in_when_a_flood_has_filled_the_address_table()
    {
        const int capacity = 5;
        var throttle = new SignInThrottle(new ManualTime(), capacity: capacity);
        for (var i = 0; i < capacity; i++)
        {
            Assert.NotNull(throttle.StartPassword("10.0.0." + i, "flood" + i));
        }

        // Nobody's near a limit; the table is just full. Fresh addresses take the places of the oldest entries, whatever
        // name they try, so there's no reserve for a flood to drain.
        Assert.NotNull(throttle.StartPassword("198.51.100.1", "made-up"));
        Assert.NotNull(throttle.StartPassword("198.51.100.2", "josh"));
        var allowed = Enumerable.Range(0, 2000)
            .Count(i => throttle.StartPassword($"172.{16 + i / 250}.{i % 250}.1", "admin" + i) is not null);
        Assert.Equal(2000, allowed);
        Assert.Equal(capacity, throttle.AddressCount);
    }

    [Fact]
    public void Windows_are_fixed_from_the_first_failure_so_about_10_fit_in_15_minutes()
    {
        var time = new ManualTime();
        var start = time.Now;
        var throttle = new SignInThrottle(time);

        // The window starts at the first failure...
        Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh"));
        time.Now = start + TimeSpan.FromMinutes(14) + TimeSpan.FromSeconds(59);
        for (var i = 0; i < 4; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh"));
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "josh"));

        // ...and a new one begins 15 minutes later, whatever happened just before.
        time.Now = start + TimeSpan.FromMinutes(15);
        for (var i = 0; i < SignInThrottle.AddressAndUserLimit; i++)
        {
            Assert.NotNull(throttle.StartPassword("203.0.113.9", "josh"));
        }

        Assert.Null(throttle.StartPassword("203.0.113.9", "josh"));
    }

    private static string Key(string ip) => ClientAddress.Key(IPAddress.Parse(ip));

    private static void Fail(SignInThrottle throttle, string address, string name, int times)
    {
        for (var i = 0; i < times; i++)
        {
            Assert.NotNull(throttle.StartPassword(address, name));
        }
    }

    private static void FailAcrossNames(SignInThrottle throttle, string address, int times)
    {
        for (var i = 0; i < times; i++)
        {
            Assert.NotNull(throttle.StartPassword(address, $"{address}-name{i}"));
        }
    }

    private sealed class ManualTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
