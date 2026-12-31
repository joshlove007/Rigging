using System.Threading.Channels;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Alerts;

/// <summary>How long to wait before each retry of a failed delivery. Tests register their own.</summary>
internal sealed record AlertRetry(IReadOnlyList<TimeSpan> Delays)
{
    public static AlertRetry Default { get; } = new([TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(1)]);
}

/// <summary>One delivery, for the Alerts page. No payload, no secret: the channel, when and how it went.</summary>
internal sealed record AlertDelivery(Guid AlertId, string Title, AlertEvent Event, AlertChannel Channel, DateTimeOffset At, bool Delivered, string Detail);

/// <summary>
/// Delivers alerts in the background through every channel that's on (ported from HomePort's
/// <c>SecurityAlertSender</c>, without its restart checkpoint). Tier-0 alerts have a queue of their own that is always
/// read first, aren't throttled and can't be switched off, so a flood of anything else never holds them up. Other
/// alerts go out at most once per throttle key per <see cref="ThrottleWindow"/>; one that doesn't fit the queue is
/// counted, never anyone held up. Each delivery reads the settings once and its retries reuse them; email goes to each
/// chosen admin separately, so only the addresses that failed are retried. A retry waits without holding up other
/// deliveries. A delivery that failed for good is audited (channel and reason only).
/// </summary>
internal sealed partial class AlertSender(
    AlertSettingsStore store, AlertChannels channels, IServiceScopeFactory scopes, TimeProvider time, AlertRetry retry,
    ILogger<AlertSender> logger) : BackgroundService
{
    public const string FailedAction = "alerts.delivery-failed";
    public const int Capacity = 100;
    public const int Parallel = 4;
    public static readonly TimeSpan ThrottleWindow = TimeSpan.FromMinutes(10);
    private const int RecentKept = 50;
    private const int MaxThrottleKeys = 1000;

    private readonly Channel<Queued> _urgent = Channel.CreateBounded<Queued>(Capacity);
    private readonly Channel<Queued> _normal = Channel.CreateBounded<Queued>(Capacity);
    private readonly SemaphoreSlim _running = new(Parallel, Parallel);
    private readonly Dictionary<string, DateTimeOffset> _throttle = new(StringComparer.Ordinal);
    private readonly LinkedList<AlertDelivery> _recent = new();
    private readonly Lock _lock = new();
    private int _heldBack;

    /// <summary>Told when an audit entry's alert is finished with, so the watcher can move its checkpoint.</summary>
    public Func<long, CancellationToken, Task>? OnDone { get; set; }

    /// <summary>Alerts not queued since the start because they were throttled or the queue was full.</summary>
    public int HeldBack => Volatile.Read(ref _heldBack);

    /// <summary>The latest deliveries, newest first.</summary>
    public IReadOnlyList<AlertDelivery> Recent()
    {
        lock (_lock)
        {
            return [.. _recent];
        }
    }

    /// <summary>
    /// Queues <paramref name="alert"/>, to go out with the settings at the time it's delivered, or with
    /// <paramref name="config"/> when given (the old channels, when where alerts go changes). False when it's throttled
    /// or there's no room.
    /// </summary>
    public bool TryQueue(Alert alert, AlertConfig? config = null)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (!alert.Tier0 && !PassThrottle(alert))
        {
            Interlocked.Increment(ref _heldBack);
            return false;
        }

        if ((alert.Tier0 ? _urgent : _normal).Writer.TryWrite(new Queued(alert, config)))
        {
            return true;
        }

        Interlocked.Increment(ref _heldBack);
        LogQueueFull(Alert.Key(alert.Event));
        return false;
    }

    /// <summary>
    /// Sends a test alert through <paramref name="channel"/> now, once, with the saved settings (email: to every chosen
    /// admin), and says how each try went.
    /// </summary>
    public async Task<IReadOnlyList<ChannelResult>> TestAsync(AlertChannel channel, CancellationToken ct)
    {
        var config = await store.ReadAsync(ct);
        var alert = new Alert(AlertEvent.Test, "Test alert", "This is a test alert from Rigging. If you can read it, this channel works.",
            time.GetUtcNow(), "test");
        var results = new List<ChannelResult>();
        foreach (var to in await TargetsAsync(channel, config, ct))
        {
            var result = await channels.SendAsync(channel, alert, config, to, ct);
            Record(new AlertDelivery(alert.Id, alert.Title, alert.Event, channel, time.GetUtcNow(), result.Delivered, result.Detail));
            results.Add(result);
        }

        return results;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var deliveries = new List<Task>();
        try
        {
            while (true)
            {
                await _running.WaitAsync(stoppingToken);
                Queued next;
                try
                {
                    next = await NextAsync(stoppingToken);
                }
                catch
                {
                    _running.Release();
                    throw;
                }

                deliveries.RemoveAll(t => t.IsCompleted);
                deliveries.Add(Task.Run(async () =>
                {
                    try
                    {
                        await DeliverAsync(next, stoppingToken);
                    }
                    finally
                    {
                        _running.Release();
                    }
                }, CancellationToken.None));
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }

        await Task.WhenAll(deliveries);
    }

    /// <summary>The next alert, tier 0 first.</summary>
    private async Task<Queued> NextAsync(CancellationToken ct)
    {
        while (true)
        {
            if (_urgent.Reader.TryRead(out var next) || _normal.Reader.TryRead(out next))
            {
                return next;
            }

            using var either = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var urgent = _urgent.Reader.WaitToReadAsync(either.Token).AsTask();
            var normal = _normal.Reader.WaitToReadAsync(either.Token).AsTask();
            await Task.WhenAny(urgent, normal);
            await either.CancelAsync();
            ct.ThrowIfCancellationRequested();
        }
    }

    private async Task DeliverAsync(Queued queued, CancellationToken ct)
    {
        var alert = queued.Alert;
        try
        {
            await SendAsync(queued, ct);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // Stopping: not finished, so the watcher sends it again after the restart.
            return;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            LogFailed(Alert.Key(alert.Event), exception.GetType().Name);
        }

        if (alert.AuditId is { } id && OnDone is { } done)
        {
            try
            {
                await done(id, CancellationToken.None);
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                LogFailed(Alert.Key(alert.Event), exception.GetType().Name);
            }
        }
    }

    private async Task SendAsync(Queued queued, CancellationToken ct)
    {
        var alert = queued.Alert;
        {
            var config = queued.Config ?? await store.ReadAsync(ct);
            if (!config.Settings.IsOn(alert.Event))
            {
                return;
            }

            var tries = new List<Task>();
            foreach (var channel in AlertChannels.Enabled(config.Settings))
            {
                foreach (var to in await TargetsAsync(channel, config, ct))
                {
                    tries.Add(DeliverOneAsync(alert, channel, config, to, ct));
                }
            }

            await Task.WhenAll(tries);
        }
    }

    private async Task DeliverOneAsync(Alert alert, AlertChannel channel, AlertConfig config, string? to, CancellationToken ct)
    {
        ChannelResult result;
        var attempt = 0;
        while (true)
        {
            // An admin disabled, or whose address changed, since the alert was queued gets no more of it.
            if (to is not null && attempt > 0 && !await StillRecipientAsync(config, to, ct))
            {
                return;
            }

            result = await channels.SendAsync(channel, alert, config, to, ct);
            if (result.Delivered || !result.Retry || attempt >= retry.Delays.Count)
            {
                break;
            }

            await Task.Delay(retry.Delays[attempt++], time, ct);
        }

        // Audited before it's listed, so the list never shows a failure the audit log doesn't have yet.
        if (!result.Delivered)
        {
            LogNotDelivered(AlertChannels.Name(channel), Alert.Key(alert.Event));
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            AuditLog.Add(db, AuditLog.System, FailedAction, $"{AlertChannels.Name(channel)}, {Alert.Key(alert.Event)}: {result.Detail}");
            await db.SaveChangesAsync(CancellationToken.None);
        }

        Record(new AlertDelivery(alert.Id, alert.Title, alert.Event, channel, time.GetUtcNow(), result.Delivered, result.Detail));
    }

    /// <summary>Who a channel sends to: for email, each chosen admin's address (none: one try that says so); else once.</summary>
    private async Task<IReadOnlyList<string?>> TargetsAsync(AlertChannel channel, AlertConfig config, CancellationToken ct)
    {
        if (channel != AlertChannel.Email)
        {
            return [null];
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var recipients = await AlertChannels.RecipientsAsync(db, config.Settings.Email.AdminIds, ct);
        return recipients.Count == 0 ? [null] : [.. recipients.Select(r => r.Address)];
    }

    private async Task<bool> StillRecipientAsync(AlertConfig config, string address, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var recipients = await AlertChannels.RecipientsAsync(db, config.Settings.Email.AdminIds, ct);
        return recipients.Any(r => string.Equals(r.Address, address, StringComparison.OrdinalIgnoreCase));
    }

    private bool PassThrottle(Alert alert)
    {
        lock (_lock)
        {
            if (_throttle.TryGetValue(alert.ThrottleKey, out var last) && alert.Time - last < ThrottleWindow)
            {
                return false;
            }

            if (_throttle.Count >= MaxThrottleKeys)
            {
                foreach (var old in _throttle.Where(p => alert.Time - p.Value >= ThrottleWindow).Select(p => p.Key).ToList())
                {
                    _throttle.Remove(old);
                }

                if (_throttle.Count >= MaxThrottleKeys)
                {
                    return false;
                }
            }

            _throttle[alert.ThrottleKey] = alert.Time;
            return true;
        }
    }

    private void Record(AlertDelivery delivery)
    {
        lock (_lock)
        {
            _recent.AddFirst(delivery);
            while (_recent.Count > RecentKept)
            {
                _recent.RemoveLast();
            }
        }
    }

    public override void Dispose()
    {
        _running.Dispose();
        base.Dispose();
    }

    private sealed record Queued(Alert Alert, AlertConfig? Config);

    [LoggerMessage(LogLevel.Warning, "The alert queue is full; a {Event} alert wasn't queued")]
    private partial void LogQueueFull(string @event);

    [LoggerMessage(LogLevel.Warning, "An alert ({Channel}, {Event}) couldn't be delivered")]
    private partial void LogNotDelivered(string channel, string @event);

    [LoggerMessage(LogLevel.Warning, "Delivering a {Event} alert failed: {Error}")]
    private partial void LogFailed(string @event, string error);
}
