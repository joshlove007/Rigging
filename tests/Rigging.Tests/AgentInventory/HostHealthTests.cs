using Rigging.Agent.Docker;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Components.Parts;

namespace Rigging.Tests.AgentInventory;

public sealed class HostHealthTests
{
    private const long GB = 1L << 30;

    // A Linux agent container: its root, the state folder, the Docker socket and the files Docker writes for it.
    private const string MountInfo = """
        600 500 0:52 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/x
        601 600 0:55 / /proc rw,nosuid - proc proc rw
        602 600 0:56 / /dev rw,nosuid - tmpfs tmpfs rw
        603 600 0:57 / /sys ro - sysfs sysfs ro
        604 600 8:1 /lib/rigging-agent /state rw,relatime - ext4 /dev/sda1 rw
        605 600 8:1 /lib/docker/containers/abc/resolv.conf /etc/resolv.conf rw - ext4 /dev/sda1 rw
        606 600 0:25 /docker.sock /run/docker.sock rw - tmpfs tmpfs rw
        607 600 8:17 /media /media\040files ro - ext4 /dev/sdb1 ro
        608 600 8:17 /media/more /more ro - ext4 /dev/sdb1 ro
        609 600 0:25 /docker.sock /var/run/docker.sock rw - tmpfs tmpfs rw
        """;

    [Fact]
    public void Memory_comes_from_meminfo_in_bytes()
    {
        var (total, available) = HostHealthReader.Memory("MemTotal:       16303428 kB\nMemFree:  1 kB\nMemAvailable:    8151714 kB\n");

        Assert.Equal((16303428L * 1024, 8151714L * 1024), (total, available));
        Assert.Equal((null, null), HostHealthReader.Memory(null));
    }

    [Fact]
    public void Each_data_filesystem_is_listed_once_with_where_it_is_on_the_host()
    {
        var reader = new HostHealthReader(_ => null, path => path switch
        {
            "/" => (40 * GB, 100 * GB),
            "/state" => (39 * GB, 100 * GB),
            "/media files" or "/more" => (2 * GB, 4000 * GB),
            _ => null,
        });

        var disks = reader.Disks(MountInfo, new Dictionary<string, string> { ["/state"] = "/var/lib/rigging-agent" }, "/var/lib/docker");

        Assert.Equal(["/", "/state", "/media files"], disks.Select(d => d.Path));
        Assert.Equal(("/var/lib/docker", true), (disks[0].HostPath, disks[0].DockerData));
        Assert.Equal(("/var/lib/rigging-agent", false), (disks[1].HostPath, disks[1].DockerData));
        Assert.Null(disks[2].HostPath);
        Assert.Equal(2 * GB, disks[2].FreeBytes);
    }

    [Fact]
    public void Without_mountinfo_only_the_root_is_read()
    {
        var reader = new HostHealthReader(_ => null, _ => (1 * GB, 2 * GB));

        var health = reader.Read(new DockerSystemInfo { MemTotal = 8 * GB, SystemTime = "2026-12-30T10:00:00.123456789Z", DockerRootDir = "/path/to/docker-data" }, new Dictionary<string, string>());

        Assert.Equal("/", Assert.Single(health.Disks).Path);
        Assert.Equal(8 * GB, health.MemoryTotalBytes);
        Assert.Null(health.MemoryAvailableBytes);
        Assert.Equal("/path/to/docker-data", health.DockerRootDir);
        Assert.Equal(new DateTimeOffset(2026, 12, 30, 10, 0, 0, TimeSpan.Zero), health.DockerTime?.AddTicks(-(health.DockerTime.Value.Ticks % TimeSpan.TicksPerSecond)));
    }

    [Theory]
    [InlineData(5, Tone.Good)]
    [InlineData(-29, Tone.Good)]
    [InlineData(31, Tone.Warn)]
    [InlineData(-119, Tone.Warn)]
    [InlineData(120, Tone.Bad)]
    [InlineData(-200, Tone.Bad)]
    public void The_clock_warns_well_before_Rigging_stops_taking_its_messages(int seconds, Tone tone)
    {
        var item = HostHealthCheck.Clock(new AgentClock(TimeSpan.FromSeconds(seconds), DateTimeOffset.UnixEpoch), connected: true);

        Assert.Equal(tone, item!.Tone);
        if (tone != Tone.Good)
        {
            Assert.Contains(seconds > 0 ? "ahead of" : "behind", item.Title, StringComparison.Ordinal);
            Assert.Contains("NTP", item.Detail, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void A_host_that_left_is_only_flagged_when_its_clock_explains_why()
    {
        Assert.Null(HostHealthCheck.Clock(new AgentClock(TimeSpan.FromSeconds(50), DateTimeOffset.UnixEpoch), connected: false));
        var bad = HostHealthCheck.Clock(new AgentClock(TimeSpan.FromMinutes(3), DateTimeOffset.UnixEpoch), connected: false);
        Assert.Equal(Tone.Bad, bad!.Tone);
        Assert.Equal("Clock 3 min ahead of Rigging's", bad.Title);
        Assert.Null(HostHealthCheck.Clock(null, connected: true));
    }

    [Theory]
    [InlineData("24.0.2", "2026-12-30", Tone.Warn)]
    [InlineData("20.10.24", "2026-12-30", Tone.Warn)]
    [InlineData("25.0.5", "2026-12-30", Tone.Warn)]
    [InlineData("25.0.5", "2026-12-03", Tone.Good)]
    [InlineData("26.1.4", "2025-05-03", Tone.Warn)]
    [InlineData("27.4.0", "2026-12-30", Tone.Warn)]
    [InlineData("27.4.0", "2025-05-02", Tone.Good)]
    [InlineData("28.5.1", "2026-05-12", Tone.Good)]
    [InlineData("28.5.1", "2026-05-13", Tone.Warn)]
    [InlineData("29.1.0", "2026-12-30", Tone.Good)]
    public void Docker_engines_are_end_of_life_from_their_dated_end(string version, string today, Tone tone) =>
        Assert.Equal(tone, HostHealthCheck.Docker(version, DateOnly.Parse(today, System.Globalization.CultureInfo.InvariantCulture))!.Tone);

    [Theory]
    [InlineData("unknown")]
    [InlineData("fake-docker 1.0")]
    [InlineData("")]
    public void A_Docker_version_that_does_not_parse_says_nothing(string version) =>
        Assert.Null(HostHealthCheck.Docker(version));

    [Theory]
    [InlineData(50, 100, Tone.Good)]
    [InlineData(9, 100, Tone.Warn)]
    [InlineData(4, 100, Tone.Bad)]
    [InlineData(0, 100, Tone.Bad)]
    public void Disks_and_memory_warn_at_ten_percent_and_alarm_at_five(long free, long total, Tone tone)
    {
        Assert.Equal(tone, HostHealthCheck.Disk(new DiskSpace("/state", "/var/lib/rigging-agent", free * GB, total * GB, false)).Tone);
        Assert.Equal(tone, HostHealthCheck.Memory(new HostHealth([], total * GB, free * GB, null, null))!.Tone);
    }

    [Theory]
    [InlineData(160, 2000, Tone.Good)]
    [InlineData(40, 2000, Tone.Warn)]
    [InlineData(40, 1000, Tone.Warn)]
    [InlineData(8, 1000, Tone.Bad)]
    public void A_big_disk_is_judged_by_what_is_left_as_well_as_the_share(long free, long total, Tone tone) =>
        Assert.Equal(tone, HostHealthCheck.Disk(new DiskSpace("/", null, free * GB, total * GB, true)).Tone);

    [Fact]
    public void A_big_disk_with_under_a_gigabyte_left_is_almost_full()
    {
        var disk = HostHealthCheck.Disk(new DiskSpace("/", "/path/to/docker-data", GB / 2, 20 * GB, true));

        Assert.Equal(Tone.Bad, disk.Tone);
        Assert.Equal("Docker's data folder (/path/to/docker-data) is almost full", disk.Title);
    }

    [Fact]
    public void Attention_gets_only_the_problems_worst_first_with_a_link_to_the_host()
    {
        var facts = new HostFacts("0.1.0", "Linux", "x64", "24.0.2", null, null, DateTimeOffset.UnixEpoch,
            new HostHealth([new("/", null, 50 * GB, 100 * GB, true), new("/state", "/path/to/docker", GB / 4, 100 * GB, false)],
                16 * GB, 8 * GB, null, null));

        var issues = HostHealthCheck.Issues("h1", "nas", facts, new AgentClock(TimeSpan.FromSeconds(2), DateTimeOffset.UnixEpoch), connected: true).ToList();

        Assert.Equal(["nas: /path/to/docker is almost full", "nas: Docker 24.0.2 is end of life"], issues.Select(i => i.Title));
        Assert.Equal((Tone.Bad, Tone.Warn), (issues[0].Tone, issues[1].Tone));
        Assert.All(issues, i => Assert.Equal(Links.Host("h1"), i.Href));
        Assert.Empty(HostHealthCheck.Issues("h1", "nas", null, null, connected: false));
    }
}
