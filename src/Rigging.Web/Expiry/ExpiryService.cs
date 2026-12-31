using System.Collections.Concurrent;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Expiry;

/// <summary>
/// The inventory of everything that expires: reads every <see cref="IExpirySource"/> on a schedule (a minute after
/// start, then every <see cref="Interval"/>), applies the dates set by hand, and raises the warnings that are due
/// (<see cref="ExpiryWarnings"/>). Unlike the app status, it also runs while nobody is looking: that's the point of a
/// warning. One computation runs at a time; asking while one runs shares it.
/// </summary>
public sealed partial class ExpiryService(
    IEnumerable<IExpirySource> sources,
    IServiceScopeFactory scopes,
    TimeProvider time,
    ILogger<ExpiryService> log) : BackgroundService
{
    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    private readonly IReadOnlyList<IExpirySource> _sources = [.. sources];
    private readonly ConcurrentDictionary<string, ExpirySourceResult> _last = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();
    private readonly CancellationTokenSource _stop = new();
    private Task<ExpiryReport>? _running;
    private bool _runningProbes;
    private ExpiryReport? _latest;

    internal TimeSpan FirstDelay { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>The last list, or null before the first one.</summary>
    public ExpiryReport? Latest => Volatile.Read(ref _latest);

    /// <summary>The last list, or the first one when there's none yet.</summary>
    public async Task<ExpiryReport> GetAsync(CancellationToken ct) => Latest ?? await RefreshAsync(probe: true, ct);

    /// <summary>
    /// A new list. With <paramref name="probe"/> every source is read again (TLS included); without, sources that probe
    /// keep their last items, which is quick enough to do after a date is set.
    /// </summary>
    public Task<ExpiryReport> RefreshAsync(bool probe, CancellationToken ct) => Start(probe).WaitAsync(ct);

    /// <summary>Sets an "expires on" or "rotate by" date on an item that takes one.</summary>
    public async Task<ServiceResult> SetDateAsync(string key, DateOnly date, ExpiryDateKind kind, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (Latest?.Items.FirstOrDefault(i => i.Key == key && i.ManualDate) is not { } item)
        {
            return new(false, "That item doesn't take a date. Check again and retry.");
        }

        if (date < ExpiryDates.Earliest || date > ExpiryDates.Latest)
        {
            return new(false, "Choose a date between 2000 and 2100.");
        }

        await using (var scope = scopes.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            await ExpiryDates.SetAsync(db, item, date, kind, actor.Name, actor.Address, ct);
        }

        await AfterDateChangeAsync(ct);
        return new(true, "Saved.");
    }

    /// <summary>Removes a date set by hand.</summary>
    public async Task<ServiceResult> ClearDateAsync(string key, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (Latest?.Items.FirstOrDefault(i => i.Key == key && i.ManualDate) is not { } item)
        {
            return new(false, "That item doesn't take a date. Check again and retry.");
        }

        bool cleared;
        await using (var scope = scopes.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            cleared = await ExpiryDates.ClearAsync(db, item, actor.Name, actor.Address, ct);
        }

        await AfterDateChangeAsync(ct);
        return cleared ? new(true, "Cleared.") : new(false, "No date was set for it any more.");
    }

    // A computation already running may have read the dates before this change, so a new one starts after it.
    private Task<ExpiryReport> AfterDateChangeAsync(CancellationToken ct) => Start(probe: false, join: false).WaitAsync(ct);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstDelay, time, stoppingToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        using var timer = new PeriodicTimer(Interval, time);
        do
        {
            await TickAsync(stoppingToken);
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    /// <summary>One scheduled round. Whatever goes wrong is logged and the next round tries again; only shutdown stops it.</summary>
    internal async Task TickAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Start(probe: true).WaitAsync(stoppingToken);
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && stoppingToken.IsCancellationRequested))
        {
            LogFailed(ex.GetType().Name);
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _stop.CancelAsync();
        }
        catch (ObjectDisposedException)
        {
            // Already disposed: nothing is running any more.
        }

        await base.StopAsync(cancellationToken);
    }

    public override void Dispose()
    {
        _stop.Dispose();
        base.Dispose();
    }

    // The running computation when it does at least what's asked and joining is allowed; otherwise one that starts after it.
    private Task<ExpiryReport> Start(bool probe, bool join = true)
    {
        lock (_lock)
        {
            if (join && _running is { } running && (_runningProbes || !probe))
            {
                return running;
            }

            var previous = _running;
            Task<ExpiryReport>? task = null;
            task = Task.Run(async () =>
            {
                try
                {
                    if (previous is not null)
                    {
                        // Its failure belongs to its own callers.
                        await ((Task)previous).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                    }

                    return await ComputeAsync(probe, _stop.Token);
                }
                finally
                {
                    lock (_lock)
                    {
                        if (ReferenceEquals(_running, task))
                        {
                            _running = null;
                        }
                    }
                }
            }, CancellationToken.None);
            (_running, _runningProbes) = (task, probe);
            return task;
        }
    }

    internal async Task<ExpiryReport> ComputeAsync(bool probe, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var notes = new List<string>();
        var results = await Task.WhenAll(_sources.Select(source => ReadAsync(source, probe, now, ct)));
        foreach (var (_, sourceNotes) in results)
        {
            notes.AddRange(sourceNotes);
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var items = ApplyDates(results.SelectMany(r => r.Items), await ExpiryDates.GetAllAsync(db, ct));
        var report = new ExpiryReport(now, ExpiryRules.Order(items, now), notes);
        foreach (var warning in await ExpiryWarnings.RaiseAsync(db, report.Items, now, ct))
        {
            LogWarning(warning.Text);
        }

        Volatile.Write(ref _latest, report);
        return report;
    }

    /// <summary>
    /// Fills in the dates set by hand on the items that take one, and lists a date whose item no source reports now
    /// (its host is offline, or it was removed) from what was saved with it, so it isn't lost. Two items with one key are
    /// the same thing from two sources: the first source's is kept (the order they're registered in, ExpirySetup).
    /// </summary>
    internal static IReadOnlyList<ExpiryItem> ApplyDates(IEnumerable<ExpiryItem> found, IReadOnlyDictionary<string, ManualDate> dates)
    {
        var items = new List<ExpiryItem>();
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in found)
        {
            if (!keys.Add(item.Key))
            {
                continue;
            }

            items.Add(item is { ManualDate: true, ExpiresAt: null } && dates.TryGetValue(item.Key, out var date)
                ? item with { ExpiresAt = date.At, DateKind = date.Kind, Note = item.DatedNote }
                : item);
        }

        items.AddRange(dates.Where(d => !keys.Contains(d.Key)).Select(d => new ExpiryItem(
            d.Key, d.Value.Name, d.Value.ItemKind, [.. d.Value.UsedBy.Select(u => new ExpiryUse(u))], d.Value.At, d.Value.Kind,
            ManualDate: true,
            Note: "Rigging can't see this one right now: its host may be offline, or it was removed. If it's gone, clear the date.")));
        return items;
    }

    private async Task<ExpirySourceResult> ReadAsync(IExpirySource source, bool probe, DateTimeOffset now, CancellationToken ct)
    {
        if (!probe && source.Probes && _last.TryGetValue(source.Id, out var cached))
        {
            return cached;
        }

        try
        {
            // A scope each, so the sources can read at the same time.
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var result = await source.ReadAsync(new ExpiryReadContext(db, scope.ServiceProvider, now), ct);
            _last[source.Id] = result;
            return result;
        }
        catch (Exception ex) when (!(ex is OperationCanceledException && ct.IsCancellationRequested))
        {
            LogSourceFailed(source.Id, ex.GetType().Name);
            var note = $"Rigging couldn't read {Describe(source.Id)} just now.";
            return _last.TryGetValue(source.Id, out var last)
                ? last with { Notes = [.. last.Notes, note + " Showing what it found last."] }
                : new ExpirySourceResult([], [note]);
        }
    }

    private static string Describe(string source) => source switch
    {
        TlsExpirySource.SourceId => "the certificates",
        RiggingExpirySource.SourceId => "its own sign-in secrets and tokens",
        ConnectionsExpirySource.SourceId => "the connections",
        StoreExpirySource.SourceId => "the hosts' secret stores",
        _ => $"the {source} list",
    };

    [LoggerMessage(LogLevel.Warning, "Expiry warning: {Text}")]
    private partial void LogWarning(string text);

    [LoggerMessage(LogLevel.Warning, "Working out what expires failed: {Error}")]
    private partial void LogFailed(string error);

    [LoggerMessage(LogLevel.Warning, "Reading the {Source} expiry source failed: {Error}")]
    private partial void LogSourceFailed(string source, string error);
}
