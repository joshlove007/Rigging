using System.Threading.Channels;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Contracts.Mail;

namespace Rigging.Web.Alerts;

/// <summary>How long to wait before each retry of a failed delivery. Tests register their own.</summary>
internal sealed record AlertRetry(IReadOnlyList<TimeSpan> Delays)
{
    public static AlertRetry Default { get; } = new([TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(1)]);

    /// <summary>How often the outbox is read for tier-0 alerts that didn't fit the queue.</summary>
    public TimeSpan Sweep { get; init; } = TimeSpan.FromSeconds(15);
}

/// <summary>One delivery, for the Alerts page. No payload, no secret: the channel, when and how it went.</summary>
internal sealed record AlertDelivery(Guid AlertId, string Title, AlertEvent Event, AlertChannel Channel, DateTimeOffset At, bool Delivered, string Detail);

/// <summary>
/// Delivers alerts in the background through every channel that's on (ported from HomePort's
/// <c>SecurityAlertSender</c>). Tier-0 alerts go through the <see cref="AlertOutbox"/>: each is stored with the channels,
/// secrets and email recipients in effect when it was queued, read first, never throttled or switched off, and removed
/// only once every channel is done with it, so a full queue, a restart, a settings change or disabling the only
/// recipient can't silence one. Other alerts go out at most once per throttle key per <see cref="ThrottleWindow"/>,
/// with the settings at delivery. A retry waits without holding up other deliveries; one that failed for good is
/// audited (channel and reason only).
/// </summary>
internal sealed partial class AlertSender(
    AlertSettingsStore store, AlertChannels channels, AlertOutbox outbox, IServiceScopeFactory scopes, TimeProvider time,
    AlertRetry retry, ILogger<AlertSender> logger) : BackgroundService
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
    private readonly SemaphoreSlim _wake = new(0, 1);
    private readonly Dictionary<string, DateTimeOffset> _throttle = new(StringComparer.Ordinal);
    private readonly HashSet<string> _loaded = new(StringComparer.Ordinal);
    private readonly LinkedList<AlertDelivery> _recent = new();
    private readonly Lock _lock = new();
    private int _heldBack;

    /// <summary>Told when an audit entry's (non-tier-0) alert is finished with, so the watcher can move its checkpoint.</summary>
    public Func<long, CancellationToken, Task>? OnDone { get; set; }

    /// <summary>Alerts not queued since the start because they were throttled or the queue was full (never tier 0).</summary>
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
    /// Queues a routine (not tier-0) alert, to go out with the settings at delivery. False when it's throttled or
    /// there's no room. Tier-0 alerts go through <see cref="QueueTier0Async"/>.
    /// </summary>
    public bool TryQueue(Alert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (alert.Tier0)
        {
            throw new InvalidOperationException("Tier-0 alerts go through the outbox (QueueTier0Async).");
        }

        if (!PassThrottle(alert))
        {
            Interlocked.Increment(ref _heldBack);
            return false;
        }

        if (_normal.Writer.TryWrite(new Queued(alert, null, null)))
        {
            return true;
        }

        Interlocked.Increment(ref _heldBack);
        LogQueueFull(Alert.Key(alert.Event));
        return false;
    }

    /// <summary>
    /// Stores a tier-0 alert in the outbox with the settings now (or <paramref name="config"/>, the old channels when
    /// alerts move) and its recipients now, then delivers it. Throws when it can't be stored.
    /// </summary>
    public async Task QueueTier0Async(Alert alert, CancellationToken ct, AlertConfig? config = null)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        // False when this audit entry's alert is already stored (or sent): never twice.
        if (await outbox.AddAsync(await SnapshotAsync(db, alert, config ?? await store.ReadAsync(ct), ct), ct))
        {
            Wake();
        }
    }

    /// <summary>
    /// What a tier-0 alert keeps: the settings and secrets of <paramref name="config"/>, and for email the chosen
    /// admins now, plus the admin the alert is about whatever their state, so disabling them doesn't silence it.
    /// </summary>
    public static async Task<OutboxItem> SnapshotAsync(RiggingDb db, Alert alert, AlertConfig config, CancellationToken ct)
    {
        var recipients = new List<string>();
        if (config.Settings.Email.Enabled)
        {
            recipients.AddRange((await AlertChannels.RecipientsAsync(db, config.Settings.Email.AdminIds, ct)).Select(r => r.Address));
            if (alert.SubjectAdmin is { } subject)
            {
                var email = await db.Admins.AsNoTracking().Where(a => a.UserName == subject).Select(a => a.Email).FirstOrDefaultAsync(ct);
                if (MailAddresses.IsUsable(email) && !recipients.Contains(email, StringComparer.OrdinalIgnoreCase))
                {
                    recipients.Add(email);
                }
            }
        }

        return new OutboxItem(alert, config.Settings, OutboxSecrets.From(config.Secrets), recipients);
    }

    /// <summary>Reads the outbox again now (a tier-0 alert was stored in another transaction).</summary>
    public void Wake()
    {
        try
        {
            _wake.Release();
        }
        catch (SemaphoreFullException)
        {
            // Already woken.
        }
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
        foreach (var to in await TargetsAsync(channel, config, null, ct))
        {
            var result = await channels.SendAsync(channel, alert, config, to, ct);
            Record(new AlertDelivery(alert.Id, alert.Title, alert.Event, channel, time.GetUtcNow(), result.Delivered, result.Detail));
            results.Add(result);
        }

        return results;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var sweeping = SweepLoopAsync(stoppingToken);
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

        await Task.WhenAll([.. deliveries, sweeping]);
    }

    // Moves stored tier-0 alerts into the queue: at the start, when woken, and every so often for ones that didn't fit.
    private async Task SweepLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await SweepAsync(ct);
                await _wake.WaitAsync(retry.Sweep, ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                LogFailed("outbox", exception.GetType().Name);
                try
                {
                    await Task.Delay(retry.Sweep, time, ct);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }
    }

    internal async Task SweepAsync(CancellationToken ct)
    {
        HashSet<string> loaded;
        lock (_lock)
        {
            loaded = [.. _loaded];
        }

        foreach (var item in await outbox.ReadAsync(loaded, Capacity, ct))
        {
            lock (_lock)
            {
                if (!_loaded.Add(AlertOutbox.Key(item.Alert)))
                {
                    continue;
                }
            }

            if (!_urgent.Writer.TryWrite(new Queued(item.Alert, item.Config, item)))
            {
                // Full: it stays stored and the next sweep tries again.
                lock (_lock)
                {
                    _loaded.Remove(AlertOutbox.Key(item.Alert));
                }

                return;
            }
        }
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
            // Stopping: not finished. A tier-0 one stays in the outbox; a routine one is read again from the audit log.
            return;
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            LogFailed(Alert.Key(alert.Event), exception.GetType().Name);
        }

        try
        {
            if (queued.Stored is not null)
            {
                await outbox.RemoveAsync(alert, CancellationToken.None);
                lock (_lock)
                {
                    _loaded.Remove(AlertOutbox.Key(alert));
                }
            }
            else if (alert.AuditId is { } id && OnDone is { } done)
            {
                await done(id, CancellationToken.None);
            }
        }
        catch (Exception exception) when (exception is not OutOfMemoryException)
        {
            LogFailed(Alert.Key(alert.Event), exception.GetType().Name);
        }
    }

    private async Task SendAsync(Queued queued, CancellationToken ct)
    {
        var alert = queued.Alert;
        var config = queued.Config ?? await store.ReadAsync(ct);
        if (!config.Settings.IsOn(alert.Event))
        {
            return;
        }

        var tries = new List<Task>();
        foreach (var channel in AlertChannels.Enabled(config.Settings))
        {
            foreach (var to in await TargetsAsync(channel, config, queued.Stored, ct))
            {
                tries.Add(DeliverOneAsync(alert, channel, config, to, recheck: queued.Stored is null, ct));
            }
        }

        await Task.WhenAll(tries);
    }

    private async Task DeliverOneAsync(Alert alert, AlertChannel channel, AlertConfig config, string? to, bool recheck, CancellationToken ct)
    {
        ChannelResult result;
        var attempt = 0;
        while (true)
        {
            // A routine alert stops for an admin disabled (or whose address changed) since it was queued. A tier-0 one
            // keeps the recipients it was queued with: disabling someone mustn't hide that they were disabled.
            if (recheck && to is not null && attempt > 0 && !await StillRecipientAsync(config, to, ct))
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

        // A stored alert carries the secret from when it was queued. If that has been replaced since (a leaked one
        // rotated) and the destination is the same, it's tried once more with the current one before it's given up.
        if (!result.Delivered && !recheck && channel != AlertChannel.Email
            && Rotated(channel, config, await CurrentOrNullAsync(ct)) is { } current)
        {
            result = await channels.SendAsync(channel, alert, current, to, ct);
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

    /// <summary>
    /// <paramref name="config"/> with today's secret for <paramref name="channel"/>, when the destination (webhook address,
    /// or ntfy server and topic) is unchanged and only the secret differs; else null.
    /// </summary>
    internal static AlertConfig? Rotated(AlertChannel channel, AlertConfig config, AlertConfig? current)
    {
        if (current is null)
        {
            return null;
        }

        var (then, now) = (config.Secrets, current.Secrets);
        return channel switch
        {
            // Only while the channel is still on: one switched off (say, because its server can't be trusted any
            // more) never gets the new secret.
            AlertChannel.Webhook when current.Settings.Webhook.Enabled && then.WebhookUrl == now.WebhookUrl && now.WebhookSecret is { Length: > 0 } && now.WebhookSecret != then.WebhookSecret =>
                new AlertConfig(config.Settings, new AlertSecrets(then.WebhookUrl, now.WebhookSecret, then.NtfyTopic, then.NtfyToken)),
            AlertChannel.Ntfy when current.Settings.Ntfy.Enabled && then.NtfyTopic == now.NtfyTopic
                && string.Equals(config.Settings.Ntfy.Server, current.Settings.Ntfy.Server, StringComparison.OrdinalIgnoreCase) && now.NtfyToken != then.NtfyToken =>
                new AlertConfig(config.Settings, new AlertSecrets(then.WebhookUrl, then.WebhookSecret, then.NtfyTopic, now.NtfyToken)),
            _ => null,
        };
    }

    /// <summary>Today's alert settings, or null when they can't be read: the failure must still be audited.</summary>
    private async Task<AlertConfig?> CurrentOrNullAsync(CancellationToken ct)
    {
        try
        {
            return await store.ReadAsync(ct);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return null;
        }
    }

    /// <summary>Who a channel sends to: for email, the stored or chosen admins' addresses (none: one try that says so); else once.</summary>
    private async Task<IReadOnlyList<string?>> TargetsAsync(AlertChannel channel, AlertConfig config, OutboxItem? stored, CancellationToken ct)
    {
        if (channel != AlertChannel.Email)
        {
            return [null];
        }

        if (stored is not null)
        {
            return stored.Recipients.Count == 0 ? [null] : [.. stored.Recipients];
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
        _wake.Dispose();
        base.Dispose();
    }

    private sealed record Queued(Alert Alert, AlertConfig? Config, OutboxItem? Stored);

    [LoggerMessage(LogLevel.Warning, "The alert queue is full; a {Event} alert wasn't queued")]
    private partial void LogQueueFull(string @event);

    [LoggerMessage(LogLevel.Warning, "An alert ({Channel}, {Event}) couldn't be delivered")]
    private partial void LogNotDelivered(string channel, string @event);

    [LoggerMessage(LogLevel.Warning, "Delivering a {Event} alert failed: {Error}")]
    private partial void LogFailed(string @event, string error);
}
