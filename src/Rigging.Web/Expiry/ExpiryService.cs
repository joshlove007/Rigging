using System.Collections.Concurrent;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Expiry;

/// <summary>
/// The inventory of everything that expires: reads every <see cref="IExpirySource"/> on a schedule (a minute after
/// start, then every <see cref="Interval"/>), applies the dates set by hand, and raises the warnings that are due
/// (<see cref="ExpiryWarnings"/>). Unlike the app status, it also runs while nobody is looking: that's the point of a
/// warning. One check runs at a time; asking while one runs shares it. Setting or clearing a date doesn't ask the
/// sources again (some go to every agent): the list is rebuilt from what each found last, at once.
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
    private ExpiryReport? _latest;

    // Bumped by every date set or cleared. A list is only published when it read the dates at least as late as the one
    // shown, so a check that read them before a change can't hide it.
    private long _datesVersion;
    private long _publishedVersion = -1;

    internal TimeSpan FirstDelay { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>The last list, or null before the first one.</summary>
    public ExpiryReport? Latest => Volatile.Read(ref _latest);

    /// <summary>The last list, or the first one when there's none yet.</summary>
    public async Task<ExpiryReport> GetAsync(CancellationToken ct) => Latest ?? await RefreshAsync(ct);

    /// <summary>A new list, every source read again; shares a check that's already running.</summary>
    public Task<ExpiryReport> RefreshAsync(CancellationToken ct) => Start().WaitAsync(ct);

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

    // Rebuilt from the sources' last results with the dates as they are now, without waiting for a check that's running.
    private Task<ExpiryReport> AfterDateChangeAsync(CancellationToken ct)
    {
        Interlocked.Increment(ref _datesVersion);
        return ComputeAsync(read: false, ct);
    }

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
            await Start().WaitAsync(stoppingToken);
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

    // The running check, or a new one.
    private Task<ExpiryReport> Start()
    {
        lock (_lock)
        {
            if (_running is { } running)
            {
                return running;
            }

            Task<ExpiryReport>? task = null;
            task = Task.Run(async () =>
            {
                try
                {
                    return await ComputeAsync(read: true, _stop.Token);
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
            _running = task;
            return task;
        }
    }

    /// <param name="read">Read every source; otherwise use what each found last.</param>
    internal async Task<ExpiryReport> ComputeAsync(bool read, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var notes = new List<string>();
        var results = read
            ? await Task.WhenAll(_sources.Select(source => ReadAsync(source, now, ct)))
            : [.. _sources.Select(source => _last.GetValueOrDefault(source.Id) ?? ExpirySourceResult.Empty)];
        foreach (var (_, sourceNotes) in results)
        {
            notes.AddRange(sourceNotes);
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var version = Interlocked.Read(ref _datesVersion);
        var items = ApplyDates(results.SelectMany(r => r.Items), await ExpiryDates.GetAllAsync(db, ct));
        var report = new ExpiryReport(now, ExpiryRules.Order(items, now), notes);
        foreach (var warning in await ExpiryWarnings.RaiseAsync(db, report.Items, now, ct))
        {
            LogWarning(warning.Text);
        }

        lock (_lock)
        {
            if (version < _publishedVersion)
            {
                // A date changed after this read them; the list shown already has it.
                return _latest!;
            }

            _publishedVersion = version;
            Volatile.Write(ref _latest, report);
        }

        return report;
    }

    /// <summary>
    /// Fills in the dates set by hand on the items that take one, and lists a date whose item no source reports now
    /// (its host is offline, or it was removed) from what was saved with it, so it isn't lost.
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
                ? item with { ExpiresAt = date.At, DateKind = date.Kind, Note = null }
                : item);
        }

        items.AddRange(dates.Where(d => !keys.Contains(d.Key)).Select(d => new ExpiryItem(
            d.Key, d.Value.Name, d.Value.ItemKind, [.. d.Value.UsedBy.Select(u => new ExpiryUse(u))], d.Value.At, d.Value.Kind,
            ManualDate: true,
            Note: "Rigging can't see this one right now: its host may be offline, or it was removed. If it's gone, clear the date.")));
        return items;
    }

    private async Task<ExpirySourceResult> ReadAsync(IExpirySource source, DateTimeOffset now, CancellationToken ct)
    {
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
        _ => $"the {source} list",
    };

    [LoggerMessage(LogLevel.Warning, "Expiry warning: {Text}")]
    private partial void LogWarning(string text);

    [LoggerMessage(LogLevel.Warning, "Working out what expires failed: {Error}")]
    private partial void LogFailed(string error);

    [LoggerMessage(LogLevel.Warning, "Reading the {Source} expiry source failed: {Error}")]
    private partial void LogSourceFailed(string source, string error);
}
