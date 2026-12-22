using System.Net;
using Rigging.Web.Auth;
using Rigging.Web.Hosting;

namespace Rigging.Tests.WebAuth;

public sealed class ThrottleBoundsTests
{
    [Theory]
    [InlineData(null, "unknown")]
    [InlineData("203.0.113.9", "203.0.113.9")]
    [InlineData("::ffff:203.0.113.9", "203.0.113.9")]
    [InlineData("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64")]
    [InlineData("2001:0db8:0000:00a2::1", "2001:db8:0:a2::/64")]
    [InlineData("::1", "0:0:0:0::/64")]
    public void Client_address_groups_ipv6_by_64(string? ip, string expected) =>
        Assert.Equal(expected, ClientAddress.Key(ip is null ? null : IPAddress.Parse(ip)));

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

        Assert.Equal(201, throttle.KeyCount);

        time.Now += TimeSpan.FromMinutes(16);
        throttle.StartPassword("203.0.113.1", "other");

        Assert.Equal(3, throttle.KeyCount);
    }

    [Fact]
    public void A_full_table_refuses_new_keys_but_not_existing_ones()
    {
        var throttle = new SignInThrottle(capacity: 10);
        for (var i = 0; i < 10; i++)
        {
            Assert.NotNull(throttle.StartPassword("198.51.100." + i, "user" + i));
        }

        Assert.Null(throttle.StartPassword("203.0.113.1", "newcomer"));
        Assert.NotNull(throttle.StartPassword("198.51.100.3", "user3"));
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

    private static string Key(string ip) => ClientAddress.Key(IPAddress.Parse(ip));

    private sealed class ManualTime : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = new(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => Now;
    }
}
