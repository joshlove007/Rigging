using System.Globalization;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;
using Rigging.Web.Expiry;

namespace Rigging.Web.Alerts;

/// <summary>
/// Reads the audit log as it grows and turns the entries that matter into alerts (HomePort's <c>AuditAlerts</c> and
/// watcher, much reduced). Watching the log rather than calling from each feature means nothing that's audited can be
/// missed, whichever code path wrote it. An alert is built from the action and who did it, never the entry's detail
/// (it can hold names and values people typed), except for an expiry warning, whose detail is Rigging's own wording.
/// Where it got to is saved with each alert finished, so after a restart it sends what was still queued or not yet read,
/// and never one it already delivered (HomePort's checkpoint, adapted); on its very first run it starts from the end of
/// the log rather than alerting on history.
/// </summary>
internal sealed partial class AlertWatcher(
    IServiceScopeFactory scopes, AlertSender sender, AlertSettingsStore store, AlertOutbox outbox, TimeProvider time, ILogger<AlertWatcher> logger)
    : BackgroundService
{
    public const string CheckpointKey = "alerts.checkpoint";
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(15);
    private const int Batch = 500;
    private readonly SemaphoreSlim _scanning = new(1, 1);

    /// <summary>What each watched action means: its event and how it reads after "by someone".</summary>
    internal static readonly IReadOnlyDictionary<string, (AlertEvent Event, string Title)> Actions = new Dictionary<string, (AlertEvent, string)>(StringComparer.Ordinal)
    {
        [Vpn.VpnWatch.LeakAction] = (AlertEvent.VpnLeak, "VPN leak"),
        [Vpn.VpnWatch.ProblemAction] = (AlertEvent.ContainerProblem, "VPN problem"),
        ["admin.created"] = (AlertEvent.AdminChange, "Admin account created"),
        ["admin.jit-created"] = (AlertEvent.AdminChange, "Admin account created at first sign-in"),
        ["admin.approved"] = (AlertEvent.AdminChange, "Admin account approved"),
        ["admin.enabled"] = (AlertEvent.AdminChange, "Admin account enabled"),
        ["admin.disabled"] = (AlertEvent.AdminChange, "Admin account disabled"),
        ["admin.linked"] = (AlertEvent.AdminChange, "Admin account linked to a sign-in provider"),
        ["admin.unlinked"] = (AlertEvent.AdminChange, "Admin account unlinked from a sign-in provider"),
        ["admin.password.reset"] = (AlertEvent.AdminChange, "Admin password reset"),
        ["admin.totp.reset"] = (AlertEvent.AdminChange, "Admin two-factor sign-in reset"),
        [Auth.StepUp.WeakenedAction] = (AlertEvent.SignInChange, "\"Confirm it's you\" now asks less"),
        ["signin.sso.disabled"] = (AlertEvent.SignInChange, "Single sign-on turned off"),
        ["signin.sso.enabled"] = (AlertEvent.SignInChange, "Single sign-on turned on"),
        ["host.paired"] = (AlertEvent.HostPairing, "Host paired"),
        ["host.removed"] = (AlertEvent.HostPairing, "Host removed"),
        ["connections.save"] = (AlertEvent.Credential, "Connection saved"),
        ["connections.delete"] = (AlertEvent.Credential, "Connection deleted"),
        ["settings.dns"] = (AlertEvent.Credential, "DNS provider settings changed"),
        ["settings.arcane"] = (AlertEvent.Credential, "Arcane settings changed"),
        ["settings.portal"] = (AlertEvent.Credential, "Portal settings changed"),
        ["settings.portal.removed"] = (AlertEvent.Credential, "Portal removed"),
        ["settings.homeport.token"] = (AlertEvent.Credential, "HomePort token changed"),
        ["store.recovery.show"] = (AlertEvent.Credential, "Secret store recovery key shown"),
        ["store.recovery.replace"] = (AlertEvent.Credential, "Secret store recovery key replaced"),
        ["store.recovery.saved"] = (AlertEvent.Credential, "Secret store recovery key saved"),
        ["apitoken.create"] = (AlertEvent.Credential, "API token created"),
        ["settings.hosting.public-url"] = (AlertEvent.AccessChange, "Rigging's public address changed"),
        ["settings.hosting.agent-url"] = (AlertEvent.AccessChange, "The address new hosts connect to changed"),
        ["settings.hosting.frame-ancestor.added"] = (AlertEvent.AccessChange, "A site was allowed to show Rigging in a frame"),
        ["settings.hosting.frame-ancestor.removed"] = (AlertEvent.AccessChange, "A site may no longer show Rigging in a frame"),
        ["settings.hosting.trusted-proxy.added"] = (AlertEvent.AccessChange, "Trusted proxy added"),
        ["settings.hosting.trusted-proxy.removed"] = (AlertEvent.AccessChange, "Trusted proxy removed"),
        ["settings.hosting.full-app.on"] = (AlertEvent.AccessChange, "What a framing site may open changed"),
        ["dock.paired"] = (AlertEvent.AccessChange, "A Dock host was paired"),
        [Library.TunnelService.Action] = (AlertEvent.Credential, "A tunnel install started (a way in from the internet)"),
        // A map of the whole setup left Rigging: someone who didn't make it should hear.
        [Recovery.RecoveryExportService.AuditAction] = (AlertEvent.Credential, "Disaster recovery export downloaded"),
        [AlertSettingsStore.SavedAction] = (AlertEvent.AlertsChanged, "Alert settings changed"),
        [ExpiryWarnings.Action] = (AlertEvent.ExpiryWarning, "Something is about to expire"),
        [DnsRecords.DynamicDnsWatcher.ChangedAction] = (AlertEvent.PublicAddressChanged, "Your public IP changed"),
        [DnsRecords.DynamicDnsWatcher.HeldAction] = (AlertEvent.PublicAddressChanged, "Dynamic DNS held a change"),
        [Backups.BackupService.FailedAction] = (AlertEvent.BackupFailed, "Rigging's database backup failed"),
        [Health.HealthWatch.ProblemAction] = (AlertEvent.ContainerProblem, "Containers need attention"),
        [Rigging.Web.Drift.DriftWatcher.FoundAction] = (AlertEvent.Drift, "Something Rigging set up was changed"),

        // Rigging's record of its own events to HomePort (docs/design-events.md): who may read it changed, or it's stuck.
        [Logbook.LogbookService.TokenAction] = (AlertEvent.Credential, "The token for sending events to HomePort changed"),
        [Logbook.LogbookService.PairedAction] = (AlertEvent.AccessChange, "Sending events to HomePort was set up"),
        [Logbook.LogbookService.ApprovedAction] = (AlertEvent.AccessChange, "HomePort approved receiving Rigging's events"),
        [Logbook.LogbookService.RevokedAction] = (AlertEvent.AccessChange, "HomePort stopped taking Rigging's events"),
        [Logbook.LogbookService.DisconnectedAction] = (AlertEvent.AccessChange, "Rigging stopped sending events to HomePort"),
        [Logbook.LogbookService.BacklogAction] = (AlertEvent.AccessChange, "Important events are piling up instead of reaching HomePort"),

        // Its detail is Rigging's own sentence too, or HomePort's words about a certificate it holds back (one line, at most
        // 500 characters). It goes with the same switch as expiry warnings.
        [Certificates.HomePortCertificates.FailedAction] = (AlertEvent.ExpiryWarning, "A certificate couldn't be renewed"),
    };

    /// <summary>The alert for <paramref name="entry"/>, or null when it isn't one that alerts.</summary>
    internal static Alert? Classify(AuditEntry entry)
    {
        if (!Actions.TryGetValue(entry.Action, out var known))
        {
            // Every sign-in setting (providers, LDAP, local accounts, certificates, the sign-in page) is tier 0.
            if (!entry.Action.StartsWith("settings.signin.", StringComparison.Ordinal))
            {
                return null;
            }

            known = (AlertEvent.SignInChange, "Sign-in settings changed");
        }

        var id = entry.Id.ToString(CultureInfo.InvariantCulture);
        if (known.Event == AlertEvent.ExpiryWarning)
        {
            var text = AlertPayload.Short(entry.Details ?? "Something Rigging tracks is about to expire.", 300);
            return new Alert(known.Event, known.Title, text + " See Settings > Expiring.", entry.At, "expiry:" + text);
        }

        if (known.Event == AlertEvent.PublicAddressChanged)
        {
            // Rigging's own words (DynamicDnsWatcher): addresses and record names, nothing secret.
            var text = AlertPayload.Short(entry.Details ?? "Your public IP changed.", 400);
            return new Alert(known.Event, known.Title, text + " See Settings > DNS providers.", entry.At, "public-address:" + text);
        }

        // Rigging writes admin changes as "admin <name>..." (AdminCli, ExternalSignIn, PasswordRecovery): the name is only
        // used to find their address, never put in the alert.
        var subject = known.Event == AlertEvent.AdminChange && entry.Details is { } details && details.StartsWith("admin ", StringComparison.Ordinal)
            ? details[6..].Split([' ', ','], 2)[0] : null;
        if (known.Event == AlertEvent.ContainerProblem)
        {
            // Rigging's own sentence: host and container names, and what it saw.
            var text = AlertPayload.Short(entry.Details ?? "A container needs attention.", 300);
            return new Alert(known.Event, known.Title, text + " See Home > Attention.", entry.At, $"audit:{id}");
        }

        if (known.Event == AlertEvent.VpnLeak)
        {
            // Rigging's own sentence (VpnWatch): host and container names, and addresses.
            var text = AlertPayload.Short(entry.Details ?? "An app may be going out from your home address.", 400);
            return new Alert(known.Event, known.Title, text + " See VPN in Rigging.", entry.At, $"audit:{id}");
        }

        if (known.Event == AlertEvent.Drift)
        {
            // Rigging's own sentence (DriftWatcher): what changed, by the names it was set up with.
            var text = AlertPayload.Short(entry.Details ?? "Something Rigging set up was changed.", 300);
            return new Alert(known.Event, known.Title, text + " See Overview in Rigging.", entry.At, $"audit:{id}");
        }

        if (known.Event == AlertEvent.BackupFailed)
        {
            // The detail is Rigging's own wording. BackupService only writes this action once a day (stored, so a restart
            // doesn't reset it); the daily key keeps a race between two failures to one alert too.
            var text = AlertPayload.Short(entry.Details ?? "A backup failed.", 300);
            return new Alert(known.Event, known.Title, $"The backup failed ({text}). See Settings > Backups.", entry.At,
                "backup-failed:" + entry.At.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture));
        }

        var by = AlertPayload.Short(entry.Actor);
        var where = string.IsNullOrEmpty(entry.Address) ? "" : $" from {AlertPayload.Short(entry.Address, 45)}";
        return new Alert(known.Event, known.Title,
            $"{known.Title} by {by}{where}. If that wasn't expected, check the audit log (entry {id}).", entry.At, $"audit:{id}")
        { SubjectAdmin = string.IsNullOrEmpty(subject) ? null : subject };
    }

    /// <summary>On a start, entries older than this aren't alerted one by one but counted in one "missed" alert.</summary>
    public static readonly TimeSpan CatchUpAge = TimeSpan.FromHours(24);

    /// <summary>And at most this many are, the newest ones; the older rest are counted in the same way.</summary>
    public const int CatchUpRows = 200;

    private readonly SemaphoreSlim _saving = new(1, 1);
    private readonly Lock _lock = new();
    private readonly SortedSet<long> _pending = [];
    private readonly SortedSet<long> _done = [];
    private long _after = -1;
    private long _scanned = -1;
    private bool _loaded;

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        // Wired here rather than in the sender's constructor, which the watcher itself depends on.
        sender.OnDone = MarkDoneAsync;
        return base.StartAsync(cancellationToken);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(Interval, time);
        do
        {
            try
            {
                await ScanAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                return;
            }
            catch (Exception exception) when (exception is not OutOfMemoryException)
            {
                LogScanFailed(exception.GetType().Name);
            }
        }
        while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    /// <summary>
    /// Reads what's new in the audit log and queues its alerts. Returns how many it queued. The first scan after a start
    /// reads the saved checkpoint and catches up on what came after it (see <see cref="CatchUpAge"/>).
    /// </summary>
    internal async Task<int> ScanAsync(CancellationToken ct)
    {
        // One scan at a time, so an entry is never queued twice.
        await _scanning.WaitAsync(ct);
        try
        {
            return await ScanOnceAsync(ct);
        }
        finally
        {
            _scanning.Release();
        }
    }

    /// <summary>For tests: forget what's in memory, as a restart does, so the next scan starts from the saved checkpoint.</summary>
    internal async Task RestartAsync(CancellationToken ct)
    {
        await _scanning.WaitAsync(ct);
        lock (_lock)
        {
            (_loaded, _after, _scanned) = (false, -1, -1);
            _pending.Clear();
            _done.Clear();
        }

        _scanning.Release();
    }

    public override void Dispose()
    {
        _scanning.Dispose();
        _saving.Dispose();
        base.Dispose();
    }

    private async Task<int> ScanOnceAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var catchUp = false;
        if (!_loaded)
        {
            var (saved, corrupt) = await ReadStateAsync(db, ct);
            if (saved is null)
            {
                // The very first run: start at the end, history doesn't alert. A checkpoint that can't be read starts there
                // too, but says so, since alerts for the changes just before may never go out.
                var last = await db.Audit.MaxAsync(a => (long?)a.Id, ct) ?? 0;
                if (corrupt)
                {
                    await sender.QueueTier0Async(new Alert(AlertEvent.Missed, "Alert checkpoint reset",
                        "Rigging couldn't read how far its alerts had got, so it started again from the newest audit log entry. "
                        + "Alerts for changes made just before may be missing: check the audit log.", time.GetUtcNow(), "checkpoint-reset"), ct);
                }

                lock (_lock)
                {
                    (_after, _scanned) = (last, last);
                }

                await SaveStateAsync(ct);
                _loaded = true;
                return corrupt ? 1 : 0;
            }

            lock (_lock)
            {
                _after = saved.After;
                _done.UnionWith(saved.Done.Where(id => id > saved.After));
                _scanned = saved.After;
            }

            catchUp = true;
        }

        var queued = catchUp ? await MissedAsync(db, ct) : 0;
        // Only once the catch-up is stored: if it failed, the next scan starts it again from the saved checkpoint.
        _loaded = true;
        while (true)
        {
            var from = Volatile.Read(ref _scanned);
            var entries = await db.Audit.AsNoTracking().Where(a => a.Id > from).OrderBy(a => a.Id).Take(Batch).ToListAsync(ct);
            if (entries.Count == 0)
            {
                await SaveStateAsync(ct);
                return queued;
            }

            foreach (var entry in entries)
            {
                bool skip;
                lock (_lock)
                {
                    skip = _done.Contains(entry.Id) || _pending.Contains(entry.Id);
                }

                if (!skip && Classify(entry) is { } found)
                {
                    var alert = found with { AuditId = entry.Id };
                    if (alert.Tier0)
                    {
                        // Stored (with today's channels and recipients) before the checkpoint moves past it: from here the
                        // outbox owns it, across restarts.
                        await sender.QueueTier0Async(alert, ct);
                        lock (_lock)
                        {
                            _done.Add(entry.Id);
                        }

                        queued++;
                    }
                    else
                    {
                        lock (_lock)
                        {
                            _pending.Add(entry.Id);
                        }

                        if (sender.TryQueue(alert))
                        {
                            queued++;
                        }
                        else
                        {
                            lock (_lock)
                            {
                                _pending.Remove(entry.Id);
                            }
                        }
                    }
                }

                lock (_lock)
                {
                    _scanned = entry.Id;
                }
            }

            await SaveStateAsync(ct);
        }
    }

    /// <summary>
    /// After a start: the entries past the checkpoint that would alert but are too old or too many to send one by one are
    /// marked done and counted in one tier-0 alert.
    /// </summary>
    private async Task<int> MissedAsync(RiggingDb db, CancellationToken ct)
    {
        var after = _after;
        var cutoff = time.GetUtcNow() - CatchUpAge;
        var settings = (await store.ReadAsync(ct)).Settings;
        var candidates = new List<AuditEntry>();
        await foreach (var entry in db.Audit.AsNoTracking().Where(a => a.Id > after).OrderBy(a => a.Id).AsAsyncEnumerable().WithCancellation(ct))
        {
            bool done;
            lock (_lock)
            {
                done = _done.Contains(entry.Id);
            }

            // Only what would have gone out: a switched-off expiry warning was never missed.
            if (!done && Classify(entry) is { } alert && settings.IsOn(alert.Event))
            {
                candidates.Add(entry);
            }
        }

        var missed = candidates.Where(e => e.At < cutoff).ToList();
        var recent = candidates.Where(e => e.At >= cutoff).ToList();
        if (recent.Count > CatchUpRows)
        {
            missed.AddRange(recent.Take(recent.Count - CatchUpRows));
        }

        if (missed.Count == 0)
        {
            return 0;
        }

        var first = missed.Min(e => e.Id).ToString(CultureInfo.InvariantCulture);
        var last = missed.Max(e => e.Id).ToString(CultureInfo.InvariantCulture);
        var count = missed.Count.ToString(CultureInfo.InvariantCulture);
        // Stored before the entries are marked done: if storing fails, the next scan tries the whole catch-up again.
        await sender.QueueTier0Async(new Alert(AlertEvent.Missed, "Missed alerts",
            $"Rigging missed {count} alert{(missed.Count == 1 ? "" : "s")} while it was stopped (audit log entries {first} to {last}). See the audit log.",
            time.GetUtcNow(), "missed:" + first), ct);
        lock (_lock)
        {
            _done.UnionWith(missed.Select(e => e.Id));
        }

        await SaveStateAsync(ct);
        return 1;
    }

    /// <summary>Called by the sender once an entry's alert is finished with (delivered, failed for good, or switched off).</summary>
    internal async Task MarkDoneAsync(long auditId, CancellationToken ct)
    {
        lock (_lock)
        {
            _pending.Remove(auditId);
            _done.Add(auditId);
        }

        await SaveStateAsync(ct);
    }

    /// <summary>
    /// Saves where alerting got to: every entry up to <c>After</c> is finished with, and so is each one in <c>Done</c>.
    /// After a restart, entries past <c>After</c> not in <c>Done</c> are alerted again, so a queued alert is never lost and
    /// a delivered one is never sent twice.
    /// </summary>
    private async Task SaveStateAsync(CancellationToken ct)
    {
        await _saving.WaitAsync(ct);
        try
        {
            CheckpointState state;
            lock (_lock)
            {
                // Everything scanned and not still pending is finished with, so the checkpoint moves up to the first one
                // that is (or to the last one scanned).
                var low = _pending.Count > 0 ? Math.Min(_pending.Min - 1, _scanned) : _scanned;
                if (low > _after)
                {
                    _after = low;
                }

                _done.RemoveWhere(id => id <= _after);
                state = new CheckpointState(_after, [.. _done]);
            }

            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var row = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == CheckpointKey, ct);
            if (row is null)
            {
                row = new Setting { Key = CheckpointKey };
                db.Settings.Add(row);
            }

            row.Value = JsonSerializer.Serialize(state);
            row.UpdatedAt = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(ct);

            // The checkpoint now covers these entries, so their "sent" markers aren't needed to keep them from going twice.
            await outbox.PruneSentAsync(state.After, ct);
        }
        finally
        {
            _saving.Release();
        }
    }

    /// <summary>The saved checkpoint; null and <c>Corrupt</c> when there's one that can't be read.</summary>
    internal static async Task<(CheckpointState? State, bool Corrupt)> ReadStateAsync(RiggingDb db, CancellationToken ct)
    {
        var row = await db.Settings.AsNoTracking().FirstOrDefaultAsync(s => s.Key == CheckpointKey, ct);
        if (row is null)
        {
            return (null, false);
        }

        try
        {
            return JsonSerializer.Deserialize<CheckpointState>(row.Value ?? "") is { Done: not null } state ? (state, false) : (null, true);
        }
        catch (JsonException)
        {
            return (null, true);
        }
    }

    internal sealed record CheckpointState(long After, IReadOnlyList<long> Done);

    [LoggerMessage(LogLevel.Warning, "Reading the audit log for alerts failed: {Error}")]
    private partial void LogScanFailed(string error);
}
