using System.Globalization;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Components.Parts;

namespace Rigging.Web.Agents;

/// <summary>One thing about a host's health, worded for the host page and Attention.</summary>
/// <param name="Key">Stable per thing (<c>clock</c>, <c>docker</c>, <c>memory</c>, <c>disk:/state</c>).</param>
public sealed record HostHealthItem(string Key, Tone Tone, string Title, string Detail);

/// <summary>
/// Turns what the agent reports (<see cref="HostHealth"/>) and how far its clock is from Rigging's into a short list,
/// worst first. Read only: nothing here changes the host.
/// </summary>
public static class HostHealthCheck
{
    /// <summary>A clock this far off is worth fixing before it reaches <see cref="ReplayGuard.Window"/>.</summary>
    public static readonly TimeSpan ClockWarning = TimeSpan.FromSeconds(30);

    /// <summary>
    /// When Docker Engine majors stopped getting fixes (endoflife.date/docker-engine, checked 2026-12-30). A major not
    /// listed has ended once any newer one has; one newer than all of them counts as maintained. Synology and other
    /// vendors ship their own builds.
    /// </summary>
    public static readonly IReadOnlyDictionary<int, DateOnly> EndOfLife = new Dictionary<int, DateOnly>
    {
        [25] = new(2026, 12, 4),
        [27] = new(2025, 5, 3),
        [28] = new(2026, 5, 13),
    };

    /// <summary>A disk only warns once it's under both 10% and this much free, so a big, mostly full disk with room to spare doesn't.</summary>
    public const long DiskWarnBytes = 50L << 30;

    /// <summary>And alarms under 5% and this much, or under 1 GB whatever its size.</summary>
    public const long DiskBadBytes = 10L << 30;

    /// <summary>Unused images are worth saying once they hold at least this much.</summary>
    public const long UnusedImagesWarnBytes = 10L << 30;

    public static IReadOnlyList<HostHealthItem> Evaluate(HostFacts? facts, AgentClock? clock, bool connected)
    {
        var items = new List<HostHealthItem>();
        if (Clock(clock, connected) is { } time)
        {
            items.Add(time);
        }

        if (facts is not null)
        {
            if (Docker(facts.DockerVersion) is { } docker)
            {
                items.Add(docker);
            }

            if (facts.Health is { } health)
            {
                if (Memory(health) is { } memory)
                {
                    items.Add(memory);
                }

                items.AddRange(health.Disks.Select(Disk));
                if (health.UnusedImageBytes is { } unused && unused >= UnusedImagesWarnBytes)
                {
                    items.Add(new HostHealthItem("images", Tone.Warn,
                        string.Create(CultureInfo.InvariantCulture, $"Unused images hold at least {unused >> 30} GB"),
                        "No container uses them. Disk use on the host's page lists them and cleans them up."));
                }
            }
        }

        // Worst first; a stable sort keeps the agent's order within a tone.
        return [.. items.OrderBy(i => i.Tone switch { Tone.Bad => 0, Tone.Warn => 1, _ => 2 })];
    }

    /// <summary>The ones that need someone to look, for Attention.</summary>
    /// <param name="memoryConfirmed">Whether low memory was read twice in a row; one low reading alone isn't shown.</param>
    public static IReadOnlyList<HostHealthItem> Problems(HostFacts? facts, AgentClock? clock, bool connected, bool memoryConfirmed = true) =>
        [.. Evaluate(facts, clock, connected).Where(i => (i.Tone is Tone.Warn or Tone.Bad) && (memoryConfirmed || i.Key != "memory"))];

    /// <summary>A host's health problems as Attention items, each linking to the host page.</summary>
    public static IEnumerable<Issue> Issues(string hostId, string hostName, HostFacts? facts, AgentClock? clock, bool connected, bool memoryConfirmed = true) =>
        Problems(facts, clock, connected, memoryConfirmed).Select(i =>
            new Issue(i.Tone, $"{hostName}: {LowerFirst(i.Title)}", i.Detail, Links.Host(hostId), "Open host"));

    private static string LowerFirst(string text) =>
        text.StartsWith("Docker", StringComparison.Ordinal) || text.Length == 0 ? text : char.ToLowerInvariant(text[0]) + text[1..];

    internal static HostHealthItem? Clock(AgentClock? clock, bool connected)
    {
        if (clock is null)
        {
            return null;
        }

        var off = clock.Offset.Duration();
        var way = clock.Offset > TimeSpan.Zero ? "ahead of" : "behind";
        if (off >= ReplayGuard.Window)
        {
            return new("clock", Tone.Bad, $"Clock {Span(off)} {way} Rigging's",
                $"Rigging only accepts messages sent within {Span(ReplayGuard.Window)} of its own time, so this host "
                + "can't stay connected. Set the host's time to sync automatically (NTP), then restart the agent.");
        }

        // A reading from a host that's gone says nothing about now, unless it explains why it went.
        if (!connected)
        {
            return null;
        }

        return off >= ClockWarning
            ? new("clock", Tone.Warn, $"Clock {Span(off)} {way} Rigging's",
                $"At {Span(ReplayGuard.Window)} Rigging stops accepting this host's messages. Set the host's time to sync "
                + "automatically (NTP).")
            : new("clock", Tone.Good, "Clock in step", $"Within {Span(off)} of Rigging's.");
    }

    internal static HostHealthItem? Docker(string? version) => Docker(version, DateOnly.FromDateTime(DateTime.UtcNow));

    /// <summary>Whether Docker <paramref name="major"/> had stopped getting fixes on <paramref name="today"/>.</summary>
    internal static bool IsEndOfLife(int major, DateOnly today) =>
        EndOfLife.TryGetValue(major, out var ended)
            ? ended <= today
            : EndOfLife.Any(e => e.Key > major && e.Value <= today);

    internal static HostHealthItem? Docker(string? version, DateOnly today)
    {
        var text = (version ?? "").Trim();
        if (!int.TryParse(text.Split('.')[0], NumberStyles.None, CultureInfo.InvariantCulture, out var major) || major < 1)
        {
            return null;
        }

        return IsEndOfLife(major, today)
            ? new("docker", Tone.Warn, $"Docker {text} is end of life",
                "Docker no longer fixes bugs or security issues in it. Update Docker, or the system it came with "
                + "(on a Synology, Container Manager updates with DSM).")
            : new("docker", Tone.Good, $"Docker {text}", "Not on Rigging's end-of-life list.");
    }

    internal static HostHealthItem? Memory(HostHealth health)
    {
        if (health is not { MemoryTotalBytes: > 0 and var total, MemoryAvailableBytes: { } available })
        {
            return null;
        }

        var share = (double)available / total;
        var text = $"{Format.Bytes(available)} free of {Format.Bytes(total)}";
        return share < 0.05 ? new("memory", Tone.Bad, "Almost out of memory", $"{text}. The system may stop apps to free some.")
            : share < 0.10 ? new("memory", Tone.Warn, "Memory running low", $"{text}.")
            : new("memory", Tone.Good, "Memory", $"{text}.");
    }

    internal static HostHealthItem Disk(DiskSpace disk)
    {
        var where = disk.DockerData ? $"Docker's data folder{(disk.HostPath is { } root ? $" ({root})" : "")}"
            : disk.HostPath ?? disk.Path;
        var share = disk.TotalBytes > 0 ? (double)disk.FreeBytes / disk.TotalBytes : 1;
        var text = $"{Format.Bytes(disk.FreeBytes)} free of {Format.Bytes(disk.TotalBytes)} "
            + $"({(share * 100).ToString("0", CultureInfo.InvariantCulture)}%)";
        var key = $"disk:{disk.Path}";
        return (share < 0.05 && disk.FreeBytes < DiskBadBytes) || disk.FreeBytes < 1L << 30
            ? new(key, Tone.Bad, $"{where} is almost full", $"{text}. Apps writing there can fail.")
            : share < 0.10 && disk.FreeBytes < DiskWarnBytes
                ? new(key, Tone.Warn, $"{where} is getting full", $"{text}.")
                : new(key, Tone.Good, where, $"{text}.");
    }

    private static string Span(TimeSpan span) =>
        span >= TimeSpan.FromMinutes(1)
            ? span.Seconds == 0 ? $"{(int)span.TotalMinutes} min" : $"{(int)span.TotalMinutes} min {span.Seconds} s"
            : $"{Math.Max(0, (int)span.TotalSeconds)} s";
}
