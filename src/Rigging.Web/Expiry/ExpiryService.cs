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
    // What each source gave last, a failure's note included: what every list is made from.
    private readonly ConcurrentDictionary<string, ExpirySourceResult> _current = new(StringComparer.Ordinal);

    // Making a list (dates, warnings, publishing) runs one at a time, so warnings are never raised twice or from dates
    // that have changed since. It's quick; reading the sources happens before, outside it.
    private readonly SemaphoreSlim _assemble = new(1, 1);
    private Task<ExpiryReport>? _running;
    private Task<ExpiryReport>? _cheap;
    // Each read of a source is numbered when it starts; a result is kept only if no later read's already is, so a slow
    // read can't put older results over a newer check's.
    private readonly ConcurrentDictionary<string, long> _readNumber = new(StringComparer.Ordinal);
    private long _reads;
    private ExpiryReport? _latest;

    internal TimeSpan FirstDelay { get; init; } = TimeSpan.FromMinutes(1);

    /// <summary>The last list, or null before the first one.</summary>
    public ExpiryReport? Latest => Volatile.Read(ref _latest);

    /// <summary>The last list, or the first one when there's none yet.</summary>
    public async Task<ExpiryReport> GetAsync(CancellationToken ct) => Latest ?? await RefreshAsync(ct);

    /// <summary>A new list, every source read again; shares a check that's already running.</summary>
    public Task<ExpiryReport> RefreshAsync(CancellationToken ct) => Start().WaitAsync(ct);

    /// <summary>
    /// A new list with every source read again except the certificates, which probe each address over the network and
    /// keep what they found last. Quick enough for a page load, so a token or connection made a minute ago is listed
    /// without waiting for the hourly check. A full check, or another quick one, that's already running is shared
    /// instead, so many open pages don't each ask every agent.
    /// </summary>
    public Task<ExpiryReport> RefreshCheapAsync(CancellationToken ct)
    {
        lock (_lock)
        {
            if ((_running ?? _cheap) is { } shared)
            {
                return shared.WaitAsync(ct);
            }

            Task<ExpiryReport>? task = null;
            task = Task.Run(async () =>
            {
                try
                {
                    return await ComputeAsync(read: true, _stop.Token, only: source => source.Id != TlsExpirySource.SourceId);
                }
                finally
                {
                    lock (_lock)
                    {
                        if (ReferenceEquals(_cheap, task))
                        {
                            _cheap = null;
                        }
                    }
                }
            }, CancellationToken.None);
            _cheap = task;
            return task.WaitAsync(ct);
        }
    }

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

    // Made again from what the sources gave last, with the dates as they are now; a check that's still reading isn't waited for.
    private Task<ExpiryReport> AfterDateChangeAsync(CancellationToken ct) => ComputeAsync(read: false, ct);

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
        _assemble.Dispose();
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

    /// <param name="read">Read the sources first; otherwise use what each gave last.</param>
    /// <param name="only">With <paramref name="read"/>, the sources to read; the others keep what they gave last.</param>
    internal async Task<ExpiryReport> ComputeAsync(bool read, CancellationToken ct, Func<IExpirySource, bool>? only = null)
    {
        if (read)
        {
            var sourcesNow = time.GetUtcNow();
            var reading = _sources.Where(source => only?.Invoke(source) ?? true).ToList();
            var number = Interlocked.Increment(ref _reads);
            var results = await Task.WhenAll(reading.Select(source => ReadAsync(source, sourcesNow, ct)));
            lock (_lock)
            {
                for (var i = 0; i < reading.Count; i++)
                {
                    var id = reading[i].Id;
                    if (_readNumber.GetValueOrDefault(id) < number)
                    {
                        _readNumber[id] = number;
                        _current[id] = results[i];
                    }
                }
            }
        }

        await _assemble.WaitAsync(ct);
        try
        {
            var now = time.GetUtcNow();
            var results = _sources.Select(source => _current.GetValueOrDefault(source.Id) ?? ExpirySourceResult.Empty).ToList();
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var items = ApplyDates(results.SelectMany(r => r.Items), await ExpiryDates.GetAllAsync(db, ct));
            var report = new ExpiryReport(now, ExpiryRules.Order(items, now), [.. results.SelectMany(r => r.Notes)]);
            foreach (var warning in await ExpiryWarnings.RaiseAsync(db, report.Items, now, ct))
            {
                LogWarning(warning.Text);
            }

            Volatile.Write(ref _latest, report);
            return report;
        }
        finally
        {
            _assemble.Release();
        }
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
            if (!keys.Add(item.Key) || (item.OnlyWithDate && !dates.ContainsKey(item.Key)))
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
