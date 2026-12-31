using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Agents;

/// <summary>
/// How often connected hosts are asked what's running, and how long an answer is waited for. Saved on the Hosts page;
/// <c>Rigging:Agents:InventoryInterval</c> and <c>:CallTimeout</c> in Compose apply while nothing is saved (as with
/// <see cref="OfflineAfter"/>). Kept in memory, so a change counts at once without a restart.
/// </summary>
public sealed class AgentTiming(IServiceScopeFactory scopes, IOptions<AgentOptions> options)
{
    public const string RefreshKey = "hosts.refresh-every";
    public const string WaitKey = "hosts.agent-timeout";
    public const string SavedAction = "settings.hosts.timing";

    // Health over time needs two readings within its 15 minute window, so no slower than this.
    public static readonly TimeSpan MinRefresh = TimeSpan.FromSeconds(15);
    public static readonly TimeSpan MaxRefresh = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan MinWait = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan MaxWait = TimeSpan.FromMinutes(5);
    public const string RefreshRule = "Pick between 15 seconds and 10 minutes.";
    public const string WaitRule = "Pick between 10 seconds and 5 minutes.";

    private TimeSpan? _refresh;
    private TimeSpan? _wait;
    private readonly Lock _lock = new();

    /// <summary>Raised after a save.</summary>
    public event Action? Changed;

    public TimeSpan Refresh
    {
        get
        {
            lock (_lock)
            {
                return _refresh ?? options.Value.InventoryInterval;
            }
        }
    }

    public TimeSpan Wait
    {
        get
        {
            lock (_lock)
            {
                return _wait ?? options.Value.CallTimeout;
            }
        }
    }

    /// <summary>Whether either was saved here, rather than coming from Compose or the default.</summary>
    public bool RefreshSaved
    {
        get
        {
            lock (_lock)
            {
                return _refresh is not null;
            }
        }
    }

    public bool WaitSaved
    {
        get
        {
            lock (_lock)
            {
                return _wait is not null;
            }
        }
    }

    /// <summary>Reads what's saved (needs the database migrated). Called at startup and after a save.</summary>
    public async Task LoadAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key == RefreshKey || s.Key == WaitKey)
            .ToDictionaryAsync(s => s.Key, s => s.Value, ct);
        lock (_lock)
        {
            _refresh = Read(rows.GetValueOrDefault(RefreshKey), MinRefresh, MaxRefresh);
            _wait = Read(rows.GetValueOrDefault(WaitKey), MinWait, MaxWait);
        }
    }

    /// <summary>
    /// Saves both, in whole seconds; null goes back to Compose's. Audited. Returns the problem, or null when saved.
    /// </summary>
    public async Task<string?> SetAsync(TimeSpan? refresh, TimeSpan? wait, string actor, string? address, CancellationToken ct)
    {
        if (refresh is { } every && (every < MinRefresh || every > MaxRefresh))
        {
            return RefreshRule;
        }

        if (wait is { } patience && (patience < MinWait || patience > MaxWait))
        {
            return WaitRule;
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        // Only what changes is written, so the audit says what actually happened.
        await LoadAsync(ct);
        if (refresh != Saved(RefreshKey))
        {
            await HomePortSettings.WriteAsync(db, RefreshKey, s => s.Value = Seconds(refresh), actor, address, SavedAction,
                refresh is { } r ? $"hosts are checked every {Describe(r)}" : "how often hosts are checked is back to the server's setting", ct);
        }

        if (wait != Saved(WaitKey))
        {
            await HomePortSettings.WriteAsync(db, WaitKey, s => s.Value = Seconds(wait), actor, address, SavedAction,
                wait is { } w ? $"an agent's answer is waited for up to {Describe(w)}" : "the wait for an agent is back to the server's setting", ct);
        }

        await LoadAsync(CancellationToken.None);
        Changed?.Invoke();
        return null;
    }

    private TimeSpan? Saved(string key)
    {
        lock (_lock)
        {
            return key == RefreshKey ? _refresh : _wait;
        }
    }

    public static string Describe(TimeSpan value) =>
        value >= TimeSpan.FromMinutes(1) && value.TotalSeconds % 60 == 0 ? Plural((long)value.TotalMinutes, "minute")
        : Plural((long)value.TotalSeconds, "second");

    private static string Plural(long n, string unit) => string.Create(CultureInfo.InvariantCulture, $"{n} {unit}{(n == 1 ? "" : "s")}");

    private static string? Seconds(TimeSpan? value) => value is { } set ? ((long)set.TotalSeconds).ToString(CultureInfo.InvariantCulture) : null;

    private static TimeSpan? Read(string? stored, TimeSpan min, TimeSpan max) =>
        long.TryParse(stored, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds >= min.TotalSeconds && seconds <= max.TotalSeconds
            ? TimeSpan.FromSeconds(seconds)
            : null;
}
