using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Logbook;

/// <summary>How often the service looks for work. Tests set it to never and call <see cref="LogbookService.TickAsync"/>.</summary>
internal sealed record LogbookTiming(TimeSpan Interval)
{
    public static LogbookTiming Default { get; } = new(TimeSpan.FromSeconds(5));
}

/// <summary>Events made from something Rigging recorded, and how far it was read.</summary>
internal sealed record LogbookBatch(IReadOnlyList<(LogbookDraft Draft, DateTimeOffset Time)> Events, long Checkpoint);

/// <summary>
/// Turns what Rigging recorded into events. The service queues them and moves the checkpoint in one transaction, so each
/// is queued exactly once. Nothing that does a change calls in here: a producer reads what the change already saved, so
/// it can't block or break it.
/// </summary>
internal interface ILogbookProducer
{
    Task<LogbookBatch> ReadAsync(RiggingDb db, long after, CancellationToken ct);
}

/// <summary>How a disconnect went.</summary>
/// <param name="Unsent">Critical events HomePort wouldn't get; over 0 and not <see cref="Done"/> means the admin must confirm.</param>
/// <param name="TokenRevoked">HomePort confirmed the token is revoked (<c>204</c>).</param>
internal sealed record LogbookDisconnect(bool Done, int Unsent = 0, bool TokenRevoked = false);

/// <summary>What the settings card shows. No secret.</summary>
internal sealed record LogbookView
{
    public LogbookPairing? Pairing { get; init; }

    /// <summary>The six words to compare on HomePort's approval page.</summary>
    public string? Words { get; init; }

    public int Queued { get; init; }

    /// <summary>Critical events that have waited more than 10 minutes.</summary>
    public int CriticalOverdue { get; init; }

    public int TimeAhead { get; init; }

    public int Lost { get; init; }

    public int TooOld { get; init; }

    public bool Unreachable { get; init; }

    /// <summary>HomePort's clock minus Rigging's, when a time problem makes it worth showing.</summary>
    public TimeSpan? ClockWarning { get; init; }

    public bool ClockProblem { get; init; }
}

/// <summary>
/// Sends Rigging's events to HomePort's Logbook (C5, docs/design-events.md): pairing, the outbox, one request at a time
/// with C5 §4's answers, heartbeats, loss reports and disconnect. It runs in the background and nothing waits on it; the
/// events wait in the database while HomePort is down.
/// </summary>
internal sealed partial class LogbookService(
    IServiceScopeFactory scopes, LogbookClient client, LogbookKeys keys, IDataProtectionProvider protection, TimeProvider time,
    LogbookTiming timing, ILogger<LogbookService> logger) : BackgroundService
{
    public const string TokenKey = "logbook.token";
    public const string Actor = "system (Logbook)";
    public const string PairedAction = "logbook.paired";
    public const string ApprovedAction = "logbook.approved";
    public const string RevokedAction = "logbook.revoked";
    public const string TokenAction = "logbook.token";
    public const string DisconnectedAction = "logbook.disconnected";
    public const string LostAction = "logbook.disconnect.lost";
    public const string BacklogAction = "logbook.backlog";
    private const string Purpose = "Rigging.Logbook.Token";

    public const int BacklogAlarm = 100;
    public static readonly TimeSpan Overdue = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan Heartbeat = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan Quarter = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan ProbeEvery = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan StoreFullWait = TimeSpan.FromMinutes(10);
    private const int MaxBackoffSeconds = 300;
    private const int MaxSendsPerTick = 100;

    private readonly SemaphoreSlim _gate = new(1, 1);
    private IReadOnlyList<ILogbookProducer> _producers = [];

    // The outbox clock (design §3): seconds that only go forward, from the saved value plus the monotonic time since.
    private double _clockBase;
    private long _clockStamp;
    private bool _clockRunning;

    // When the next things are due, on the outbox clock. Zero is now, so a restart tries everything once.
    // _holdUntil is Rigging's own backoff, which an approval or a disconnect ends early. _askedUntil is HomePort's
    // Retry-After, which only time ends. Heartbeats have their own schedule and end neither (C5 §4).
    private double _holdUntil;
    private double _askedUntil;
    private double _heartbeatAt;
    private double _statusAt;
    private double _registerAt;
    private double _probeAt;
    private double _criticalAt;
    private double _formatAt;
    private int _backoff;
    private double? _unreachableSince;
    private TimeSpan? _clockOffset;
    private bool _heartbeatTimeRefused;

    /// <summary>Set once, before the first tick, by the setup that registers the producers.</summary>
    public void Use(IEnumerable<ILogbookProducer> producers) => _producers = [.. producers];

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (timing.Interval == System.Threading.Timeout.InfiniteTimeSpan)
        {
            return;
        }

        using var timer = new PeriodicTimer(timing.Interval, time);
        try
        {
            do
            {
                try
                {
                    await TickAsync(stoppingToken);
                }
                catch (Exception exception) when (exception is not OperationCanceledException && exception is not OutOfMemoryException)
                {
                    LogFailed(exception.GetType().Name);
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    /// <summary>One round: queue what's new, then send what's due, one request at a time.</summary>
    public async Task TickAsync(CancellationToken ct)
    {
        // Never paired: nothing to do, and nothing written.
        if (await ReadPairingAsync(ct) is not { } paired)
        {
            return;
        }

        // A disconnect that was decided and then interrupted (a restart, an error) is finished, not undone.
        if (paired.DisconnectingBy is { } by)
        {
            await LockedAsync((db, state) => state.Pairing?.DisconnectingBy is null
                ? Task.FromResult(new LogbookDisconnect(true))
                : FinishDisconnectAsync(db, state, new Actor(by), ct), ct);
            return;
        }

        await MaintainSafelyAsync(ct);
        for (var i = 0; i < MaxSendsPerTick; i++)
        {
            if (!await LockedAsync((db, state) => SendNextAsync(db, state, ct), ct))
            {
                return;
            }
        }
    }

    // Queues what's new, and says whether there was anything; null when it couldn't. A failure is logged, and what's
    // already queued still goes: one bad record mustn't stop the sender, or a disconnect.
    private async Task<bool?> MaintainSafelyAsync(CancellationToken ct)
    {
        try
        {
            return await LockedAsync((db, state) => MaintainAsync(db, state, ct), ct);
        }
        catch (Exception exception) when (exception is not OperationCanceledException && exception is not OutOfMemoryException)
        {
            LogFailed(exception.GetType().Name);
            return null;
        }
    }

    private async Task<LogbookPairing?> ReadPairingAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        return (await LogbookState.LoadAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), ct)).Pairing;
    }

    /// <summary>
    /// Runs <paramref name="work"/> alone, with the state loaded and the outbox clock running, then saves the state. The
    /// gate makes this the only writer of the queue and the state.
    /// </summary>
    private async Task<T> LockedAsync<T>(Func<RiggingDb, LogbookState, Task<T>> work, CancellationToken ct)
    {
        await _gate.WaitAsync(ct);
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var state = await LogbookState.LoadAsync(db, ct);
            await StartClockAsync(db, state, ct);
            state.InstallId ??= Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
            var result = await work(db, state);
            // The work is done: saving it isn't cancelled.
            await SaveAsync(db, state, CancellationToken.None);
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task StartClockAsync(RiggingDb db, LogbookState state, CancellationToken ct)
    {
        if (_clockRunning)
        {
            return;
        }

        // The wall clock only counts for the gap while Rigging was stopped: nothing if it went back, an hour at most.
        var gap = state.ClockSavedAt == default ? 0 : Math.Clamp((time.GetUtcNow() - state.ClockSavedAt).TotalSeconds, 0, 3600);
        var queued = await db.LogbookOutbox.MaxAsync(e => (long?)e.EnqueuedAt, ct) ?? 0;
        _clockBase = Math.Max(state.Clock + gap, queued);
        _clockStamp = time.GetTimestamp();
        _clockRunning = true;
    }

    /// <summary>The outbox clock now.</summary>
    internal double Clock => _clockBase + time.GetElapsedTime(_clockStamp).TotalSeconds;

    // Nothing changed: the clock alone is written once a minute, so an idle Rigging doesn't keep the disk awake.
    private async Task SaveAsync(RiggingDb db, LogbookState state, CancellationToken ct)
    {
        if (!state.Changed && !db.ChangeTracker.HasChanges() && Clock - state.Clock < Minute.TotalSeconds)
        {
            return;
        }

        state.Clock = Clock;
        state.ClockSavedAt = time.GetUtcNow();
        await state.PutAsync(db, ct);
        await db.SaveChangesAsync(ct);
    }

    private async Task<bool> MaintainAsync(RiggingDb db, LogbookState state, CancellationToken ct)
    {
        var read = false;
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await LogbookQueue.AgeOutAsync(db, state, time.GetUtcNow(), Clock, ct);
        if (state.Pairing is { } pairing)
        {
            foreach (var producer in _producers)
            {
                var batch = await producer.ReadAsync(db, pairing.AuditCheckpoint, ct);
                foreach (var (draft, at) in batch.Events)
                {
                    await LogbookQueue.AddAsync(db, state, draft, at, Clock, ct);
                }

                read |= batch.Checkpoint != pairing.AuditCheckpoint;
                pairing.AuditCheckpoint = batch.Checkpoint;
            }

            await LogbookQueue.ReportLossesAsync(db, state, time.GetUtcNow(), Clock, ct);
            await CheckBacklogAsync(db, pairing, ct);
        }

        await SaveAsync(db, state, ct);
        await transaction.CommitAsync(ct);
        return read;
    }

    // The guard on critical events, which nothing caps: an alarm once they pile up, naming the types.
    private async Task CheckBacklogAsync(RiggingDb db, LogbookPairing pairing, CancellationToken ct)
    {
        var waiting = await db.LogbookOutbox.CountAsync(e => e.Critical != null, ct);
        if (waiting >= BacklogAlarm && !pairing.BacklogRaised)
        {
            pairing.BacklogRaised = true;
            var types = await db.LogbookOutbox.Where(e => e.Critical != null).GroupBy(e => e.Type)
                .Select(g => new { g.Key, Count = g.Count() }).ToListAsync(ct);
            Audit(db, Actor, BacklogAction, string.Create(CultureInfo.InvariantCulture,
                $"{waiting} important events are waiting for HomePort: {string.Join(", ", types.OrderByDescending(t => t.Count).Select(t => $"{t.Count} {t.Key}"))}"));
        }
        else if (waiting < BacklogAlarm / 2)
        {
            pairing.BacklogRaised = false;
        }
    }

    // ---- Sending ----

    /// <summary>Makes the one request that's due. True when there may be another to make right away.</summary>
    private async Task<bool> SendNextAsync(RiggingDb db, LogbookState state, CancellationToken ct)
    {
        if (state.Pairing is not { } pairing || !Uri.TryCreate(pairing.IntakeUrl, UriKind.Absolute, out var intake))
        {
            return false;
        }

        if (await ReadTokenAsync(db, ct) is not { } token)
        {
            pairing.Pause = LogbookPause.Token;
            pairing.Problem = "Rigging can't read the saved events token any more. Paste it again.";
            return false;
        }

        var now = Clock;
        if (pairing.Phase == LogbookPhase.Unregistered)
        {
            if (now < _registerAt)
            {
                return false;
            }

            await RegisterAsync(db, state, pairing, intake, token, ct);
            return false;
        }

        if (pairing.Pause is not (LogbookPause.None or LogbookPause.Format))
        {
            if (now < _statusAt)
            {
                return false;
            }

            await ReadStatusAsync(db, state, pairing, intake, token, ct);
            return pairing.Pause == LogbookPause.None;
        }

        if (pairing.Pause == LogbookPause.Format)
        {
            // One request every 15 minutes until one is accepted (C5 §4): the first queued event, or a heartbeat.
            // A Retry-After or a backoff from an earlier attempt holds this one too.
            if (now < Math.Max(_formatAt, Math.Max(_holdUntil, _askedUntil)))
            {
                return false;
            }

            _formatAt = now + Quarter.TotalSeconds;
            if (await PickAsync(db, now, ct) is { } first)
            {
                await SendEntryAsync(db, state, pairing, first, intake, token, ct);
            }
            else
            {
                await SendHeartbeatAsync(db, state, pairing, intake, token, ct);
            }

            return pairing.Pause == LogbookPause.None;
        }

        if (now >= _heartbeatAt)
        {
            await SendHeartbeatAsync(db, state, pairing, intake, token, ct);
            return true;
        }

        if (now < Math.Max(_holdUntil, _askedUntil) || await PickAsync(db, now, ct) is not { } entry)
        {
            return false;
        }

        await SendEntryAsync(db, state, pairing, entry, intake, token, ct);
        return pairing.Pause == LogbookPause.None && Clock >= Math.Max(_holdUntil, _askedUntil);
    }

    // Ready critical events first, then a due retry of the set-aside ones, then everything else, each oldest first.
    private async Task<LogbookOutboxEntry?> PickAsync(RiggingDb db, double now, CancellationToken ct)
    {
        var queue = db.LogbookOutbox.AsTracking().OrderBy(e => e.Time).ThenBy(e => e.Id);
        var entry = await queue.FirstOrDefaultAsync(e => e.Hold == LogbookHold.None && e.Critical != null, ct);
        if (entry is null && now >= _criticalAt)
        {
            entry = await queue.FirstOrDefaultAsync(e => e.Hold == LogbookHold.CriticalStoreFull, ct);
        }

        if (entry is null && now >= _probeAt)
        {
            entry = await queue.FirstOrDefaultAsync(e => e.Hold == LogbookHold.TimeAhead, ct);
        }

        return entry ?? await queue.FirstOrDefaultAsync(e => e.Hold == LogbookHold.None, ct);
    }

    private async Task SendEntryAsync(
        RiggingDb db, LogbookState state, LogbookPairing pairing, LogbookOutboxEntry entry, Uri intake, string token, CancellationToken ct)
    {
        if (entry.Signature is null || entry.KeyId != pairing.KeyId)
        {
            if (keys.Sign(pairing.KeyId, LogbookKeys.EventTag, entry.Body) is not { } signature)
            {
                KeyLost(pairing);
                return;
            }

            (entry.Signature, entry.KeyId) = (signature, pairing.KeyId);
            // Saved before sending, so a retry sends the same header and body.
            await db.SaveChangesAsync(ct);
        }

        // A retry of a set-aside event counts against the shared budget, whatever comes back.
        var probe = entry.Hold;
        if (probe == LogbookHold.TimeAhead)
        {
            _probeAt = Clock + ProbeEvery.TotalSeconds;
        }
        else if (probe == LogbookHold.CriticalStoreFull)
        {
            _criticalAt = Clock + StoreFullWait.TotalSeconds;
        }

        var answer = await client.SendEventAsync(intake, token, entry.Body, entry.Signature, ct);
        Note(answer);

        if (Accepted(answer))
        {
            _backoff = 0;
            if (entry.Type == LogbookEnvelope.DroppedType || state.Losses.WaitBuild is null)
            {
                state.Losses.EndWait();
            }

            state.Losses.TooOld = 0;
            pairing.LastAcceptedAt = time.GetUtcNow();
            Resume(pairing);
            db.LogbookOutbox.Remove(entry);
            await db.SaveChangesAsync(ct);
            // The event HomePort was refusing went through, so the ones set aside with it go back in line.
            if (probe != LogbookHold.None)
            {
                await db.LogbookOutbox.Where(e => e.Hold == probe).ExecuteUpdateAsync(
                    u => u.SetProperty(e => e.Hold, LogbookHold.None).SetProperty(e => e.Released, probe == LogbookHold.TimeAhead), ct);
            }

            return;
        }

        var status = answer.Status is { } s ? (int)s : 0;
        if (status == 413 || (status == 400 && answer.Code is "invalid-envelope" or "too-old"))
        {
            LogRefused(entry.Type, answer.Describe);
            var report = entry.Type == LogbookEnvelope.DroppedType;
            LogbookQueue.Lose(state, entry, time.GetUtcNow());
            if (answer.Code == "too-old")
            {
                state.Losses.TooOld++;
            }

            // A report HomePort refuses for good would be refused again at once: wait an hour, then twice as long.
            if (report)
            {
                state.Losses.BackoffHours = state.Losses.BackoffHours == 0 ? 1 : Math.Min(24, state.Losses.BackoffHours * 2);
                state.Losses.NotBefore = Clock + state.Losses.BackoffHours * 3600d;
                state.Losses.WaitBuild = status == 413 || answer.Code != "too-old" ? LogbookQueue.Build : null;
            }

            db.LogbookOutbox.Remove(entry);
        }
        else if (status == 409 && answer.Code == "time-ahead")
        {
            if (probe != LogbookHold.TimeAhead && !await db.LogbookOutbox.AnyAsync(e => e.Hold == LogbookHold.TimeAhead, ct))
            {
                _probeAt = Clock + ProbeEvery.TotalSeconds;
            }

            entry.Hold = LogbookHold.TimeAhead;
            // A release stops at the first one still ahead: the later ones would be refused too.
            if (entry.Released)
            {
                var later = await db.LogbookOutbox.AsTracking()
                    .Where(e => e.Released && e.Hold == LogbookHold.None && e.Time >= entry.Time && e.Id != entry.Id).ToListAsync(ct);
                later.ForEach(e => (e.Hold, e.Released) = (LogbookHold.TimeAhead, false));
                entry.Released = false;
            }
        }
        else if (status == 503 && answer.Code == "critical-store-full" && entry.Critical is not null)
        {
            _criticalAt = Clock + (answer.RetryAfter ?? StoreFullWait).TotalSeconds;
            entry.Hold = LogbookHold.CriticalStoreFull;
            var waiting = await db.LogbookOutbox.AsTracking()
                .Where(e => e.Critical != null && e.Hold == LogbookHold.None && e.Id != entry.Id).ToListAsync(ct);
            waiting.ForEach(e => e.Hold = LogbookHold.CriticalStoreFull);
        }
        else
        {
            Refused(pairing, answer);
            await AuditRevokedAsync(db, pairing);
        }

        // With the counters, so a dropped event and its count are saved together.
        await SaveAsync(db, state, ct);
    }

    // What every answer other than 202 means for the sender as a whole (C5 §4's table).
    private void Refused(LogbookPairing pairing, LogbookAnswer answer)
    {
        var status = answer.Status is { } s ? (int)s : 0;
        var now = Clock;
        switch (status)
        {
            case 401:
                Pause(pairing, LogbookPause.Token, "HomePort refused the events token (unknown, ended or revoked).", Quarter);
                break;
            case 403 when answer.Code == "source-unregistered":
                if (pairing.Registered)
                {
                    Pause(pairing, LogbookPause.Pairing, "HomePort no longer knows this pairing. Pair again with a new token.", Quarter);
                }
                else
                {
                    pairing.Phase = LogbookPhase.Unregistered;
                    _registerAt = now;
                }

                break;
            case 403 when answer.Code == "source-pending":
                pairing.Phase = LogbookPhase.Pending;
                Pause(pairing, LogbookPause.Pending, null, Minute);
                break;
            case 403 when answer.Code == "source-revoked":
                _statusAt = now + Quarter.TotalSeconds;
                Revoke(pairing);
                break;
            case 403:
                Pause(pairing, LogbookPause.Token, "HomePort refused the events token: it needs the logbook:write scope and the Rigging owner.", Quarter);
                break;
            case 400 when answer.Code is "bad-signature" or "source-mismatch":
                Pause(pairing, LogbookPause.Key, $"HomePort and Rigging disagree about the signing key ({answer.Code}).", Minute);
                break;
            case 415:
                pairing.Pause = LogbookPause.Format;
                pairing.Problem = "HomePort refused the request's form. Check nothing between them changes it.";
                _formatAt = now + Quarter.TotalSeconds;
                break;
            case 429:
                _askedUntil = now + (answer.RetryAfter ?? Minute).TotalSeconds;
                break;
            case 503 when answer.Code == "store-full":
                _askedUntil = now + (answer.RetryAfter ?? StoreFullWait).TotalSeconds;
                break;
            default:
                // No answer, a 5xx or anything unexpected: the same bytes again, waiting longer each time.
                _backoff = _backoff == 0 ? 2 : Math.Min(MaxBackoffSeconds, _backoff * 2);
                var wait = _backoff * (0.5 + RandomNumberGenerator.GetInt32(0, 1001) / 2000d);
                _holdUntil = now + wait;
                if (answer.RetryAfter is { } asked)
                {
                    _askedUntil = now + asked.TotalSeconds;
                }

                if (status != 0)
                {
                    LogUnexpected(answer.Describe);
                }

                break;
        }
    }

    private void Pause(LogbookPairing pairing, LogbookPause pause, string? problem, TimeSpan next)
    {
        pairing.Pause = pause;
        pairing.Problem = problem;
        _statusAt = Clock + next.TotalSeconds;
    }

    private static void Resume(LogbookPairing pairing)
    {
        pairing.Pause = LogbookPause.None;
        pairing.Problem = null;
    }

    private static void KeyLost(LogbookPairing pairing)
    {
        pairing.Pause = LogbookPause.Key;
        pairing.Problem = "Rigging's signing key for this pairing is missing. Disconnect, then pair again.";
    }

    private void Revoke(LogbookPairing pairing)
    {
        pairing.Pause = LogbookPause.Revoked;
        pairing.Problem = "HomePort revoked this pairing. Pair again with a new token.";
        if (pairing.Phase != LogbookPhase.Revoked)
        {
            pairing.Phase = LogbookPhase.Revoked;
            _revoked = true;
        }
    }

    // Set by Revoke, and audited by the caller, which has the database.
    private bool _revoked;

    private static bool Accepted(LogbookAnswer answer) =>
        answer.Status == HttpStatusCode.Accepted && answer.Text("status") is "accepted" or "duplicate";

    // "HomePort unreachable" and the clock offset come from every answer, whatever it says.
    private void Note(LogbookAnswer answer)
    {
        if (answer.Status is null or HttpStatusCode.InternalServerError or HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout)
        {
            _unreachableSince ??= Clock;
        }
        else
        {
            _unreachableSince = null;
        }

        if (answer.Date is { } date)
        {
            _clockOffset = date - time.GetUtcNow();
        }
    }

    private async Task<bool> SendHeartbeatAsync(
        RiggingDb db, LogbookState state, LogbookPairing pairing, Uri intake, string token, CancellationToken ct)
    {
        var queued = await db.LogbookOutbox.CountAsync(ct);
        var beat = new LogbookDraft(LogbookEnvelope.HeartbeatType, "info", null, [("queued", queued)]);
        if (LogbookBuilder.Build(beat, state.Source, time.GetUtcNow()) is not { } body
            || keys.Sign(pairing.KeyId, LogbookKeys.EventTag, body.Bytes) is not { } signature)
        {
            KeyLost(pairing);
            return false;
        }

        var answer = await client.SendEventAsync(intake, token, body.Bytes, signature, ct);
        Note(answer);
        var status = answer.Status is { } s ? (int)s : 0;
        _heartbeatAt = Clock + Heartbeat.TotalSeconds;
        if (Accepted(answer))
        {
            _heartbeatTimeRefused = false;
            state.Losses.TooOld = 0;
            // After a too-old report, this ends the wait before the next one (C5 §7.5). Retry-After isn't touched.
            if (state.Losses.WaitBuild is null)
            {
                state.Losses.EndWait();
            }

            pairing.LastAcceptedAt = time.GetUtcNow();
            Resume(pairing);
        }
        else if (status is 0 or 500 or 502 or 504)
        {
            // A fresh one every minute until HomePort answers; queued events keep their own backoff.
            _heartbeatAt = Clock + Minute.TotalSeconds;
        }
        else if (answer.Code is "too-old" or "time-ahead")
        {
            _heartbeatTimeRefused = true;
        }
        else if (status == 429)
        {
            // Heartbeats have their own limit and schedule (C5 §4).
            _heartbeatAt = Clock + (answer.RetryAfter ?? Minute).TotalSeconds;
        }
        else if (status is 400 or 401 or 403 or 415)
        {
            Refused(pairing, answer);
        }

        await AuditRevokedAsync(db, pairing);
        return Accepted(answer);
    }

    // ---- Pairing ----

    private async Task RegisterAsync(
        RiggingDb db, LogbookState state, LogbookPairing pairing, Uri intake, string token, CancellationToken ct)
    {
        var answer = await client.RegisterAsync(intake, token, Encoding.UTF8.GetBytes(pairing.RegistrationBody), ct);
        Note(answer);
        var status = answer.Status is { } s ? (int)s : 0;
        _registerAt = Clock + Quarter.TotalSeconds;
        if (status is 200 or 201)
        {
            if (answer.Text("source") != state.Source || answer.Text("keyId") != pairing.KeyId
                || answer.Text("homeportId") is not { Length: 32 } homeport || !homeport.All(char.IsAsciiHexDigitLower))
            {
                pairing.Pause = LogbookPause.Pairing;
                pairing.Problem = "HomePort's answer to the pairing didn't match what Rigging sent.";
                return;
            }

            _backoff = 0;
            pairing.HomeportId = homeport;
            if (!pairing.Registered)
            {
                pairing.Registered = true;
                Audit(db, Actor, PairedAction, $"key {pairing.KeyId}");
            }

            _statusAt = Clock + Minute.TotalSeconds;
            switch (answer.Text("state"))
            {
                case "approved":
                    Approve(db, pairing);
                    break;
                case "revoked":
                    Revoke(pairing);
                    break;
                default:
                    pairing.Phase = LogbookPhase.Pending;
                    pairing.Pause = LogbookPause.Pending;
                    pairing.Problem = null;
                    break;
            }

            await AuditRevokedAsync(db, pairing);
        }
        else if (status == 409)
        {
            pairing.Pause = LogbookPause.Pairing;
            pairing.Problem = answer.Code == "source-taken"
                ? "HomePort already has a live pairing for this Rigging. Revoke it on HomePort's Logbook sources page."
                : $"HomePort refused the pairing ({answer.Code ?? "conflict"}). Disconnect, make a new token and pair again.";
        }
        else if (status is 400 or 415)
        {
            pairing.Pause = LogbookPause.Pairing;
            pairing.Problem = $"HomePort refused the pairing request ({answer.Describe}).";
        }
        else if (status is 401 or 403)
        {
            pairing.Pause = LogbookPause.Token;
            pairing.Problem = status == 401
                ? "HomePort refused the events token (unknown, ended or revoked)."
                : "HomePort refused the events token: it needs the logbook:write scope and the Rigging owner.";
        }
        else
        {
            // No answer, 429, 5xx or unexpected: the same body again; HomePort answers a repeat with the same pairing.
            _backoff = _backoff == 0 ? 2 : Math.Min(MaxBackoffSeconds, _backoff * 2);
            _registerAt = Clock + Math.Max(_backoff, answer.RetryAfter?.TotalSeconds ?? 0);
            pairing.Problem = status == 0 ? "HomePort didn't answer. Rigging keeps trying." : $"HomePort answered {answer.Describe}. Rigging keeps trying.";
        }
    }

    private async Task ReadStatusAsync(
        RiggingDb db, LogbookState state, LogbookPairing pairing, Uri intake, string token, CancellationToken ct)
    {
        var answer = await client.StatusAsync(intake, token, state.InstallId!, ct);
        Note(answer);
        var status = answer.Status is { } s ? (int)s : 0;
        var soon = pairing.Pause is LogbookPause.Pending or LogbookPause.Key ? Minute : Quarter;
        _statusAt = Clock + soon.TotalSeconds;
        if (status == 200)
        {
            if (answer.Text("source") != state.Source)
            {
                return;
            }

            switch (answer.Text("state"))
            {
                // Only the key this pairing registered: Rigging doesn't rotate yet, and an older pairing's key here
                // must not become current (approval deletes the others).
                case "approved" when answer.Text("keyId") == pairing.KeyId && keys.Has(pairing.KeyId):
                    // What HomePort refused the signature of is signed again (C5 §4), not sent as it was.
                    if (pairing.Pause == LogbookPause.Key)
                    {
                        await db.LogbookOutbox.Where(e => e.Signature != null)
                            .ExecuteUpdateAsync(u => u.SetProperty(e => e.Signature, (string?)null), ct);
                    }

                    Approve(db, pairing);
                    break;
                case "approved" when answer.Text("keyId") == pairing.KeyId:
                    KeyLost(pairing);
                    break;
                case "approved":
                    pairing.Pause = LogbookPause.Key;
                    pairing.Problem = "HomePort holds another key than this pairing's. Disconnect, then pair again.";
                    break;
                case "pending":
                    pairing.Phase = LogbookPhase.Pending;
                    pairing.Pause = LogbookPause.Pending;
                    pairing.Problem = null;
                    _statusAt = Clock + Minute.TotalSeconds;
                    break;
                case "revoked":
                    Revoke(pairing);
                    _statusAt = Clock + Quarter.TotalSeconds;
                    break;
            }
        }
        else if (status == 429)
        {
            _statusAt = Clock + (answer.RetryAfter ?? Minute).TotalSeconds;
        }
        else if (status == 403 && answer.Code == "source-unregistered")
        {
            Refused(pairing, answer);
        }
        else if (status is 401 or 403 && pairing.Pause != LogbookPause.Revoked)
        {
            Refused(pairing, answer);
        }

        await AuditRevokedAsync(db, pairing);
    }

    private void Approve(RiggingDb db, LogbookPairing pairing)
    {
        pairing.Phase = LogbookPhase.Approved;
        Resume(pairing);
        if (!pairing.Approved)
        {
            pairing.Approved = true;
            Audit(db, Actor, ApprovedAction, $"key {pairing.KeyId}");
        }

        // An earlier pairing's keys are kept until now, so a forged "revoked" costs nothing (C5 §6.2).
        keys.DeleteAllBut(pairing.KeyId);
        _backoff = 0;
        (_holdUntil, _heartbeatAt) = (0, 0);
    }

    private async Task AuditRevokedAsync(RiggingDb db, LogbookPairing pairing)
    {
        if (_revoked)
        {
            _revoked = false;
            Audit(db, Actor, RevokedAction, $"key {pairing.KeyId}");
            await db.SaveChangesAsync(CancellationToken.None);
        }
    }

    /// <summary>
    /// Pairs with HomePort (or, with the token already in use, only changes the address it's reached at). Returns what's
    /// wrong with the input, or null once saved; the pairing itself carries on in the background.
    /// </summary>
    public async Task<string?> PairAsync(
        string? intakeUrl, string? token, string? readToken, Uri? publicUrl, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        Framing.FramedSubmit.Demand();
        if (!LogbookClient.TryParseIntake(intakeUrl, out var intake))
        {
            return "Use HomePort's https address, or http://homeport:8080 when both share a private Docker network.";
        }

        token = token?.Trim();
        if (string.IsNullOrEmpty(token) || token.Length > 512 || !token.All(c => c is > ' ' and < (char)127))
        {
            return "Paste the events token from HomePort.";
        }

        if (token == readToken)
        {
            return "Use a second token for events: a HomePort token with only the logbook:write scope.";
        }

        if (LogbookClient.SourceUrl(publicUrl) is not { } sourceUrl)
        {
            return "Set Rigging's public https address first (Settings, Address and framing). HomePort links to it.";
        }

        await LockedAsync(async (db, state) =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            var old = state.Pairing;
            if (old is not null && old.SourceUrl == sourceUrl && old.Phase != LogbookPhase.Revoked && await ReadTokenAsync(db, ct) == token)
            {
                // A Retry-After holds for the same destination only.
                if (old.IntakeUrl != intake!.AbsoluteUri)
                {
                    _askedUntil = 0;
                }

                var moved = old.IntakeUrl != intake.AbsoluteUri;
                old.IntakeUrl = intake.AbsoluteUri;
                if (old.Pause != LogbookPause.Pending)
                {
                    Resume(old);
                }

                Audit(db, actor.Name, TokenAction, moved ? "address saved" : "saved again", actor.Address);
            }
            else
            {
                _askedUntil = 0;
                if (old is null)
                {
                    // The first look of a new pairing only notes how things are: what changed without one isn't news.
                    await db.Settings.Where(s => s.Key == LogbookAuditEvents.ChannelsKey || s.Key == LogbookAuditEvents.FramingKey
                        || s.Key == LogbookAuditEvents.NetworksKey || s.Key == LogbookAuditEvents.ProxiesKey).ExecuteDeleteAsync(ct);
                }

                var (keyId, publicKey) = keys.Create();
                var body = JsonSerializer.Serialize(new Dictionary<string, string>
                {
                    ["source"] = state.Source,
                    ["name"] = "Rigging",
                    ["publicKey"] = Convert.ToBase64String(publicKey),
                    ["sourceUrl"] = sourceUrl,
                });
                state.Pairing = new LogbookPairing
                {
                    IntakeUrl = intake!.AbsoluteUri,
                    SourceUrl = sourceUrl,
                    RegistrationBody = body,
                    PublicKey = Convert.ToBase64String(publicKey),
                    KeyId = keyId,
                    // Events start with this pairing; a pairing again carries on where the last one had got to.
                    AuditCheckpoint = old?.AuditCheckpoint ?? await db.Audit.MaxAsync(a => (long?)a.Id, ct) ?? 0,
                };
                await PutTokenAsync(db, protection.CreateProtector(Purpose).Protect(token), ct);
                Audit(db, actor.Name, TokenAction, old is null ? "added" : "replaced", actor.Address);
            }

            ResetSchedule();
            await SaveAsync(db, state, ct);
            await transaction.CommitAsync(ct);
            return true;
        }, ct);
        return null;
    }

    private void ResetSchedule()
    {
        (_holdUntil, _heartbeatAt, _statusAt, _registerAt, _probeAt, _criticalAt, _formatAt) = (0, 0, 0, 0, 0, 0, 0);
        _backoff = 0;
        _unreachableSince = null;
        _heartbeatTimeRefused = false;
    }

    /// <summary>
    /// Disconnect (C5 §6.3), in two parts. First every waiting critical event is sent; if HomePort doesn't take them all
    /// within about a minute, or doesn't take a heartbeat now, it says how many would be lost and stays paired unless
    /// <paramref name="confirmLoss"/>. Then the disconnect is decided and saved, and only then is HomePort told, so it
    /// never hears of a disconnect that doesn't happen. From there it's always finished: the token is revoked and the
    /// keys, the token and the queue are deleted.
    /// </summary>
    public async Task<LogbookDisconnect> DisconnectAsync(bool confirmLoss, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        Framing.FramedSubmit.Demand();
        // What was recorded before this goes out first, and counts: all of it, up to where the log ends now.
        long recorded;
        await using (var scope = scopes.CreateAsyncScope())
        {
            recorded = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.MaxAsync(a => (long?)a.Id, ct) ?? 0;
        }

        bool unread;
        while (true)
        {
            var read = await MaintainSafelyAsync(ct);
            unread = read is null;
            if (read != true || !((await ReadPairingAsync(ct))?.AuditCheckpoint < recorded))
            {
                break;
            }
        }

        return await LockedAsync(async (db, state) =>
        {
            if (state.Pairing is not { } pairing)
            {
                return new LogbookDisconnect(true);
            }

            if (pairing.DisconnectingBy is not null)
            {
                return await FinishDisconnectAsync(db, state, actor, CancellationToken.None);
            }

            var token = await ReadTokenAsync(db, ct);
            var intake = Uri.TryCreate(pairing.IntakeUrl, UriKind.Absolute, out var url) ? url : null;
            var canSend = token is not null && intake is not null && pairing is { Approved: true, Pause: LogbookPause.None };
            if (canSend)
            {
                // Set-aside ones get one more try: the clock may be right again, or HomePort have room.
                await db.LogbookOutbox.Where(e => e.Critical != null).ExecuteUpdateAsync(
                    u => u.SetProperty(e => e.Hold, LogbookHold.None).SetProperty(e => e.Released, false), ct);
                db.ChangeTracker.Clear();
                await DrainAsync(db, state, pairing, intake!, token!, ct);
            }

            var sayGoodbye = pairing is { Approved: true } && pairing.Phase != LogbookPhase.Revoked;
            // A heartbeat only settles whether to ask first. The disconnect event is sent whatever it says.
            var ready = sayGoodbye && canSend && pairing.Pause == LogbookPause.None && Clock >= _askedUntil
                && await SendHeartbeatAsync(db, state, pairing, intake!, token!, ct);
            // Records that couldn't be read count as one: how many events they hold isn't known.
            var unsent = await db.LogbookOutbox.CountAsync(e => e.Critical != null, ct) + (sayGoodbye && !ready ? 1 : 0)
                + (unread ? 1 : 0);
            if (unsent > 0 && !confirmLoss)
            {
                return new LogbookDisconnect(false, unsent);
            }

            ct.ThrowIfCancellationRequested();
            pairing.DisconnectingBy = actor.Name;
            pairing.Goodbye = sayGoodbye ? Goodbye(state, pairing, actor) : null;
            await SaveAsync(db, state, CancellationToken.None);
            return await FinishDisconnectAsync(db, state, actor, CancellationToken.None);
        }, ct);
    }

    private byte[]? Goodbye(LogbookState state, LogbookPairing pairing, Actor actor) => LogbookBuilder.Build(
        LogbookDraft.Important(LogbookCatalogue.LogbookChanged, "rigging", ("change", "disconnected"),
            ("keyId", pairing.KeyId), ("by", LogbookBuilder.Name(ByName(actor.Name))), ("link", "/settings/portals")),
        state.Source, time.GetUtcNow())?.Bytes;

    // Sends the saved disconnect event until HomePort takes it, refuses it for good, or about a minute is up. It's never
    // in the outbox: only a decided disconnect may say it.
    private async Task<bool> SendGoodbyeAsync(
        LogbookPairing pairing, byte[] body, Uri? intake, string? token, CancellationToken stop)
    {
        if (intake is null || token is null || keys.Sign(pairing.KeyId, LogbookKeys.EventTag, body) is not { } signature)
        {
            return false;
        }

        var deadline = Clock + Minute.TotalSeconds;
        // A Retry-After already given is waited out first.
        var wait = Math.Max(0, _askedUntil - Clock);
        for (var step = 2d; Clock + wait <= deadline; step = Math.Min(15, step * 2))
        {
            if (wait > 0)
            {
                await Task.Delay(TimeSpan.FromSeconds(wait), time, stop);
            }

            var answer = await client.SendEventAsync(intake, token, body, signature, stop);
            Note(answer);
            if (Accepted(answer))
            {
                return true;
            }

            if (answer.Status == HttpStatusCode.RequestEntityTooLarge
                || (answer.Status == HttpStatusCode.BadRequest && answer.Code is "invalid-envelope" or "too-old"))
            {
                LogRefused(LogbookCatalogue.LogbookChanged, answer.Describe);
                return false;
            }

            wait = Math.Max(step, answer.RetryAfter?.TotalSeconds ?? 0);
        }

        return false;
    }

    // Decided, so nothing here is undone: the disconnect event goes, the token is revoked and everything else too. A
    // stop of the app while the event is still being sent leaves it to the next start.
    private async Task<LogbookDisconnect> FinishDisconnectAsync(
        RiggingDb db, LogbookState state, Actor actor, CancellationToken stop)
    {
        var none = CancellationToken.None;
        var pairing = state.Pairing!;
        var intake = Uri.TryCreate(pairing.IntakeUrl, UriKind.Absolute, out var url) ? url : null;
        var token = await ReadTokenAsync(db, none);
        var goodbyeLost = pairing.Goodbye is { } body && !await SendGoodbyeAsync(pairing, body, intake, token, stop);
        if (!goodbyeLost && pairing.Goodbye is not null)
        {
            pairing.Goodbye = null;
            await SaveAsync(db, state, none);
        }

        var revoked = token is not null && intake is not null
            && (await client.RevokeOwnTokenAsync(intake, token, none)).Status == HttpStatusCode.NoContent;

        db.ChangeTracker.Clear();
        var unsent = await db.LogbookOutbox.CountAsync(e => e.Critical != null, none);
        if (goodbyeLost)
        {
            unsent++;
            state.Losses.Add("alert", time.GetUtcNow());
        }

        await using var transaction = await db.Database.BeginTransactionAsync(none);
        foreach (var entry in await db.LogbookOutbox.AsTracking().ToListAsync(none))
        {
            LogbookQueue.Lose(state, entry, time.GetUtcNow());
            db.LogbookOutbox.Remove(entry);
        }

        if (unsent > 0)
        {
            Audit(db, actor.Name, LostAction,
                string.Create(CultureInfo.InvariantCulture, $"{unsent} important events never reached HomePort"), actor.Address);
        }

        state.Pairing = null;
        await PutTokenAsync(db, null, none);
        Audit(db, actor.Name, DisconnectedAction, revoked ? "token revoked" : "token not confirmed revoked", actor.Address);
        await SaveAsync(db, state, none);
        await transaction.CommitAsync(none);
        keys.DeleteAllBut(null);
        _askedUntil = 0;
        ResetSchedule();
        return new LogbookDisconnect(true, unsent, revoked);
    }

    // Sends the critical events for up to a minute, stopping at the first sign HomePort won't take them now.
    private async Task DrainAsync(
        RiggingDb db, LogbookState state, LogbookPairing pairing, Uri intake, string token, CancellationToken ct)
    {
        var deadline = Clock + Minute.TotalSeconds;
        _holdUntil = 0;
        while (Clock < deadline && Clock >= _askedUntil && pairing.Pause == LogbookPause.None)
        {
            var entry = await db.LogbookOutbox.AsTracking().Where(e => e.Critical != null && e.Hold == LogbookHold.None)
                .OrderBy(e => e.Time).ThenBy(e => e.Id).FirstOrDefaultAsync(ct);
            if (entry is null)
            {
                return;
            }

            await SendEntryAsync(db, state, pairing, entry, intake, token, ct);
            if (_holdUntil > Clock)
            {
                return;
            }
        }
    }

    public async Task<LogbookView> ViewAsync(CancellationToken ct)
    {
        // Read without the gate: the page mustn't wait for a request in flight.
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var state = await LogbookState.LoadAsync(db, ct);
        var pairing = state.Pairing;
        var queue = db.LogbookOutbox.AsNoTracking();
        var ahead = await queue.CountAsync(e => e.Hold == LogbookHold.TimeAhead, ct);
        var overdueBefore = _clockRunning ? (long)(Clock - Overdue.TotalSeconds) : 0;
        var clockProblem = ahead > 0 || _heartbeatTimeRefused || state.Losses.TooOld > 0;
        return new LogbookView
        {
            Pairing = pairing,
            Words = pairing is { HomeportId: { } homeport }
                ? LogbookKeys.PairingWords(homeport, state.Source, pairing.SourceUrl, Convert.FromBase64String(pairing.PublicKey))
                : null,
            Queued = await queue.CountAsync(ct),
            CriticalOverdue = await queue.CountAsync(e => e.Critical != null && e.EnqueuedAt <= overdueBefore, ct),
            TimeAhead = ahead,
            Lost = state.Losses.Info + state.Losses.Warning + state.Losses.Alert,
            TooOld = state.Losses.TooOld,
            Unreachable = _unreachableSince is { } since && Clock - since >= Overdue.TotalSeconds,
            ClockProblem = clockProblem,
            ClockWarning = clockProblem ? _clockOffset : null,
        };
    }

    private async Task<string?> ReadTokenAsync(RiggingDb db, CancellationToken ct)
    {
        var row = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == TokenKey, ct);
        if (row?.ProtectedValue is not { Length: > 0 } stored)
        {
            return null;
        }

        try
        {
            return protection.CreateProtector(Purpose).Unprotect(stored);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private static async Task PutTokenAsync(RiggingDb db, string? protectedToken, CancellationToken ct)
    {
        var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == TokenKey, ct);
        if (row is null)
        {
            row = new Setting { Key = TokenKey };
            db.Settings.Add(row);
        }

        row.ProtectedValue = protectedToken;
        row.UpdatedAt = DateTimeOffset.UtcNow;
    }

    private void Audit(RiggingDb db, string actor, string action, string details, string? address = null) =>
        AgentAudit.Add(db, time, actor, action, details, address);

    internal static string ByName(string actor) => actor.StartsWith("admin ", StringComparison.Ordinal) ? actor[6..] : actor;

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    [LoggerMessage(LogLevel.Warning, "The Logbook sender failed: {Error}")]
    private partial void LogFailed(string error);

    [LoggerMessage(LogLevel.Warning, "HomePort refused a {Type} event for good: {Answer}")]
    private partial void LogRefused(string type, string answer);

    [LoggerMessage(LogLevel.Warning, "HomePort's Logbook answered {Answer}; Rigging keeps the event and retries")]
    private partial void LogUnexpected(string answer);
}
