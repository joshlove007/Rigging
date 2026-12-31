using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Alerts;

/// <summary>
/// The agent's own alerts (FEAT-008, docs/design-host-control.md A.4). One alert target, kept with its secrets in
/// reserved secret-store entries the control plane can't name. A new target is a pending change until a test alert's
/// code is typed back; with a working target already there, moving or removing it also waits 15 minutes on the
/// agent's own clock from when the old target was warned, it's told again when it takes effect, and cancelling works
/// at once. A warning that can't be delivered is sent again every half hour, and only after 24 hours does the change
/// happen without it, so a dead target can still be replaced. Alerts go out in the background with retries; the latest
/// deliveries are kept in memory.
/// </summary>
internal sealed class AgentAlerts : IDisposable
{
    public static readonly TimeSpan CoolDown = TimeSpan.FromMinutes(15);

    /// <summary>How long a move or removal waits when the warning to the target in effect never gets through.</summary>
    public static readonly TimeSpan UnwarnedWait = TimeSpan.FromHours(24);

    /// <summary>How often a warning that failed is sent again.</summary>
    public static readonly TimeSpan WarnAgainAfter = TimeSpan.FromMinutes(30);

    /// <summary>How long a test alert's code works.</summary>
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(30);

    public const int MaxWrongCodes = 5;

    internal const string ActiveName = SecretStore.ReservedPrefix + "alerts/target";
    internal const string PendingName = SecretStore.ReservedPrefix + "alerts/pending";
    internal const string TestName = SecretStore.ReservedPrefix + "alerts/test";

    private const int RecentKept = 20;
    private const string Alphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ";
    private static readonly SecretUse Use = new("agent", "alerts", "Agent alerts");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly SecretStore _store;
    private readonly IAlertTransport _transport;
    private readonly string _hostId;
    private readonly string _sealingKeyPath;
    private readonly TimeProvider _time;
    private readonly TextWriter _log;
    private readonly Lock _gate = new();
    private readonly LinkedList<AgentAlertDelivery> _recent = new();
    private readonly CancellationTokenSource _stopping = new();
    private DateTimeOffset _warnedAt;

    public AgentAlerts(SecretStore store, IAlertTransport transport, string hostId, string sealingKeyPath, TimeProvider time, TextWriter log)
    {
        (_store, _transport, _hostId, _sealingKeyPath, _time, _log) = (store, transport, hostId, sealingKeyPath, time, log);
    }

    /// <summary>How long each retry of a failed alert waits. Tests make it short.</summary>
    internal IReadOnlyList<TimeSpan> RetryDelays { get; init; } = [TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(5)];

    /// <summary>The background sends still running, for tests to wait on.</summary>
    internal Task Sending { get; private set; } = Task.CompletedTask;

    private sealed record Active(AlertTarget Target, DateTimeOffset ConfirmedAt);

    /// <param name="Warning">
    /// How the warning to the target in effect went (<see cref="AgentAlertWarnings"/>); null when there was none to warn.
    /// </param>
    /// <param name="DeliveredAt">When that warning got through: the 15 minutes count from then.</param>
    private sealed record Pending(
        AlertTarget? Target, DateTimeOffset RequestedAt, DateTimeOffset? TestedAt, string? Warning = null, DateTimeOffset? DeliveredAt = null);

    /// <param name="Fingerprint">Which target the code went to, so a code sent to one target can't confirm another.</param>
    private sealed record TestCode(string For, string Hash, DateTimeOffset SentAt, int Wrong, string Fingerprint);

    /// <summary>How many times a warning to the target in effect is tried before it counts as failed.</summary>
    public const int WarningTries = 3;

    /// <summary>There's a target whose test alert was confirmed. Container writes need this.</summary>
    public bool IsWorking
    {
        get
        {
            Tick();
            return Read<Active>(ActiveName) is not null;
        }
    }

    private string DefaultLabel => _hostId.Length > 12 ? _hostId[..12] : _hostId;

    public AgentAlertsView View()
    {
        Tick();
        var active = Read<Active>(ActiveName);
        var pending = Read<Pending>(PendingName);
        var test = Read<TestCode>(TestName);
        List<AgentAlertDelivery> recent;
        lock (_recent)
        {
            recent = [.. _recent];
        }

        return new(
            active?.Target.View(active.ConfirmedAt),
            pending is null ? null : new AgentAlertPendingView(pending.Target?.View(null), pending.RequestedAt,
                Earliest(pending, active), pending.TestedAt is not null, test?.For == PendingName ? test.SentAt : null, pending.Warning),
            active is not null,
            _time.GetUtcNow(),
            recent,
            SealedSecrets.IsSupported && File.Exists(_sealingKeyPath));
    }

    /// <summary><c>alerts.save</c>: the new target, as a pending change.</summary>
    public AgentAlertReply Save(AgentAlertSaveArgs args)
    {
        if (!AgentAlertChannels.All.Contains(args.Channel))
        {
            return Refuse("Choose ntfy, Pushover or email.");
        }

        var allowed = AgentAlertChannels.SecretFields(args.Channel);
        if (args.Values.Keys.Any(allowed.Contains) || (args.SealedSecrets?.Keys.Any(k => !allowed.Contains(k)) ?? false))
        {
            return Refuse("Secrets go sealed, and only the channel's own.");
        }

        Dictionary<string, string> secrets;
        try
        {
            secrets = Open(args);
        }
        catch (AgentRefusal e)
        {
            return Refuse(e.Message);
        }

        var (target, problem) = AlertTarget.Parse(args.Channel, args.Values, secrets, DefaultLabel);
        if (target is null)
        {
            return Refuse(problem!);
        }

        AlertTarget? warn;
        DateTimeOffset effective, requested;
        lock (_gate)
        {
            var active = Read<Active>(ActiveName);
            var now = _time.GetUtcNow();
            warn = active?.Target;
            requested = now;
            if (!Write(new Dictionary<string, object?>
            {
                [PendingName] = new Pending(target, now, null, warn is null ? null : AgentAlertWarnings.Sending),
                [TestName] = null,
            }, out var failed))
            {
                return Refuse(failed);
            }

            effective = now + CoolDown;
        }

        if (warn is null)
        {
            return Done("Saved. Send a test alert, then type its code here: the target counts once that works.");
        }

        Warn(warn, requested, ChangeWarning(target, effective));
        return Done($"Saved. Send a test alert to it and type its code here. It takes over from the current target at {Clock(effective)} UTC at the earliest, once the current target has been warned (the warning is going out now).");
    }

    /// <summary><c>alerts.test</c>: a test alert with a code, to the pending target if there is one, else to the one in effect.</summary>
    public async Task<AgentAlertReply> TestAsync(CancellationToken ct)
    {
        Tick();
        var code = NewCode();
        AlertTarget target;
        lock (_gate)
        {
            // Chosen and bound in one step, so a save in between can't send one target's code that confirms another.
            var pending = Read<Pending>(PendingName);
            var active = Read<Active>(ActiveName);
            var (chosen, name) = pending?.Target is { } next ? (next, PendingName) : active is not null ? (active.Target, ActiveName) : (null, null);
            if (chosen is null)
            {
                return Refuse(pending is not null ? "The alert target is being removed, so there's nothing to test." : "Save an alert target first.");
            }

            if (!Write(new Dictionary<string, object?> { [TestName] = new TestCode(name!, Hash(code), _time.GetUtcNow(), 0, Fingerprint(chosen)) }, out var failed))
            {
                return Refuse(failed);
            }

            target = chosen;
        }

        var alert = new AgentAlert("test alert",
            $"This is a test alert from this host's Rigging agent. To confirm it arrived, type this code in Rigging: {code}. It works for {CodeLifetime.TotalMinutes:0} minutes.",
            Urgent: false, Test: true);
        var result = await _transport.SendAsync(target, alert, ct);
        Record(alert, result);
        return result.Delivered
            ? Done($"Test alert sent ({result.Detail}). Type the code it shows.")
            : Refuse($"The test alert didn't go out: {result.Detail}.");
    }

    /// <summary><c>alerts.confirm</c>: the test alert's code. Right: the target counts as working (a new one after its cool-down).</summary>
    public AgentAlertReply Confirm(string code)
    {
        string message;
        lock (_gate)
        {
            var test = Read<TestCode>(TestName);
            var now = _time.GetUtcNow();
            if (test is null || now - test.SentAt > CodeLifetime || test.Wrong >= MaxWrongCodes)
            {
                return Refuse("There's no test code waiting. Send a test alert first.");
            }

            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Hash(Normalize(code))), Encoding.ASCII.GetBytes(test.Hash)))
            {
                var wrong = test with { Wrong = test.Wrong + 1 };
                Write(new Dictionary<string, object?> { [TestName] = wrong.Wrong >= MaxWrongCodes ? null : wrong }, out _);
                return Refuse(wrong.Wrong >= MaxWrongCodes ? "That code isn't right. Too many tries: send a new test alert." : "That code isn't right.");
            }

            var changes = new Dictionary<string, object?> { [TestName] = null };
            if (test.For == ActiveName && Read<Active>(ActiveName) is { } active && Fingerprint(active.Target) == test.Fingerprint)
            {
                changes[ActiveName] = active with { ConfirmedAt = now };
                message = "Confirmed: this host's alerts reach you.";
            }
            else if (test.For == PendingName && Read<Pending>(PendingName) is { Target: { } tested } pending && Fingerprint(tested) == test.Fingerprint)
            {
                changes[PendingName] = pending with { TestedAt = now };
                message = Read<Active>(ActiveName) is null
                    ? "Confirmed: this host's alerts now go there."
                    : $"Confirmed. It takes over from the current target at {Clock(Earliest(pending, Read<Active>(ActiveName)))} UTC at the earliest, after that target was warned.";
            }
            else
            {
                return Refuse("The target that test was for has changed. Send a new test alert.");
            }

            if (!Write(changes, out var failed))
            {
                return Refuse(failed);
            }
        }

        Tick();
        return Done(message);
    }

    /// <summary><c>alerts.remove</c>: asks to remove the target, which waits 15 minutes and warns it.</summary>
    public AgentAlertReply Remove()
    {
        AlertTarget current;
        DateTimeOffset effective, requested;
        lock (_gate)
        {
            var active = Read<Active>(ActiveName);
            if (active is null)
            {
                // Nothing works yet, so nothing is widened: a waiting first target just goes.
                return Write(new Dictionary<string, object?> { [PendingName] = null, [TestName] = null }, out var gone)
                    ? Done("Removed.")
                    : Refuse(gone);
            }

            var now = _time.GetUtcNow();
            if (!Write(new Dictionary<string, object?> { [PendingName] = new Pending(null, now, null, AgentAlertWarnings.Sending), [TestName] = null }, out var failed))
            {
                return Refuse(failed);
            }

            (current, effective, requested) = (active.Target, now + CoolDown, now);
        }

        Warn(current, requested, ChangeWarning(null, effective));
        return Done($"The alert target goes at {Clock(effective)} UTC at the earliest, once it has been warned (the warning is going out now).");
    }

    // The warning the target in effect gets about a pending change: a move, or (no new target) turning alerts off.
    private static AgentAlert ChangeWarning(AlertTarget? target, DateTimeOffset effective) => target is null
        ? new AgentAlert("alerts are being turned off",
            $"Someone asked Rigging to stop this host's alerts. That takes effect at {Clock(effective)} UTC unless it's cancelled on Rigging's Alerts page. " +
            "Until a new target works, Rigging can't turn on container writes on this host. If this wasn't you, cancel it and check who has admin access.")
        : new AgentAlert("alerts are being moved",
            $"Someone asked Rigging to send this host's alerts to {target.Destination()} instead. That takes effect at {Clock(effective)} UTC, " +
            "once the new target passed a test, unless it's cancelled on Rigging's Alerts page. If this wasn't you, cancel it and check who has admin access.");

    /// <summary>
    /// Run when the agent starts: a warning not yet delivered is sent again. One that was lost with the last process
    /// starts the waits over, since the person may only hear of the change now; one that had failed keeps counting its
    /// day, or an agent restarted nightly could never drop a dead target.
    /// </summary>
    public void Resume()
    {
        AlertTarget current;
        Pending pending;
        lock (_gate)
        {
            if (Read<Active>(ActiveName) is not { } active
                || Read<Pending>(PendingName) is not { Warning: AgentAlertWarnings.Sending or AgentAlertWarnings.Failed } waiting)
            {
                return;
            }

            (current, pending) = (active.Target, waiting with
            {
                RequestedAt = waiting.Warning == AgentAlertWarnings.Sending ? _time.GetUtcNow() : waiting.RequestedAt,
                Warning = AgentAlertWarnings.Sending,
                DeliveredAt = null,
            });
            if (!Write(new Dictionary<string, object?> { [PendingName] = pending }, out _))
            {
                return;
            }
        }

        Warn(current, pending.RequestedAt, ChangeWarning(pending.Target, pending.RequestedAt + CoolDown));
    }

    /// <summary>
    /// A warning about something that's about to change, to the target in effect, in the background;
    /// <paramref name="done"/> hears whether it was delivered. With no working target it hears no, at once.
    /// </summary>
    public void SendWarning(AgentAlert alert, Action<bool> done)
    {
        Tick();
        if (Read<Active>(ActiveName) is { } active)
        {
            Deliver(active.Target, alert, WarningTries, result => done(result.Delivered));
        }
        else
        {
            Log($"warning not sent (no alert target): {alert.Title}");
            done(false);
        }
    }

    /// <summary><c>alerts.cancel</c>: drops a pending change, at once.</summary>
    public AgentAlertReply Cancel()
    {
        AlertTarget? tell;
        lock (_gate)
        {
            if (Read<Pending>(PendingName) is null)
            {
                return Done("Nothing was waiting.");
            }

            if (!Write(new Dictionary<string, object?> { [PendingName] = null, [TestName] = null }, out var failed))
            {
                return Refuse(failed);
            }

            tell = Read<Active>(ActiveName)?.Target;
        }

        if (tell is not null)
        {
            Deliver(tell, new AgentAlert("alert change cancelled", "The change to where this host's alerts go was cancelled. They keep coming here.", Urgent: false));
        }

        return Done("Cancelled.");
    }

    /// <summary>
    /// Sends <paramref name="alert"/> to the target in effect, in the background, with retries. With no working
    /// target it's only written to the agent's log.
    /// </summary>
    public void Send(AgentAlert alert)
    {
        Tick();
        if (Read<Active>(ActiveName) is { } active)
        {
            Deliver(active.Target, alert);
        }
        else
        {
            Log($"alert not sent (no alert target): {alert.Title}");
        }
    }

    /// <summary>Puts a pending change in effect once it may: tested (a new target) and past its cool-down.</summary>
    public void Tick()
    {
        AlertTarget? old = null;
        AlertTarget? now = null;
        lock (_gate)
        {
            var pending = Read<Pending>(PendingName);
            if (pending is null)
            {
                return;
            }

            var active = Read<Active>(ActiveName);
            // A move waits for its test, and 15 minutes from when the old target was warned, or a day without that.
            if (_time.GetUtcNow() < EffectiveAt(pending, active) || (pending.Target is not null && pending.TestedAt is null))
            {
                return;
            }

            var changes = new Dictionary<string, object?>
            {
                [PendingName] = null,
                [ActiveName] = pending.Target is { } target ? new Active(target, pending.TestedAt!.Value) : null,
            };
            if (Read<TestCode>(TestName)?.For == ActiveName)
            {
                changes[TestName] = null;
            }

            if (!Write(changes, out _))
            {
                return;
            }

            (old, now) = (active?.Target, pending.Target);
        }

        Log($"alert target: {(now is null ? "removed" : "now " + now.Destination())}");
        if (old is not null)
        {
            Deliver(old, now is null
                ? new AgentAlert("alerts turned off", "This host's alerts are now off, as asked 15 minutes ago. Rigging can't turn on container writes here until a new target works.")
                : new AgentAlert("alerts moved", $"This host's alerts now go to {now.Destination()}, as asked 15 minutes ago. This target gets no more."));
        }

        if (now is not null)
        {
            Deliver(now, new AgentAlert("alerts now come here", "This host's Rigging agent sends its alerts here from now on.", Urgent: false));
        }
    }

    /// <summary>Calls <see cref="Tick"/> every 30 seconds until <paramref name="ct"/> ends, so a change takes effect on time.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        try
        {
            Resume();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgentRefusal or JsonException)
        {
            Log("couldn't send the waiting alert warning again");
        }

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), _time, ct);
                WarnAgain();
                Tick();
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgentRefusal or JsonException)
            {
                Log("alert target check failed");
            }
        }
    }

    public void Dispose()
    {
        _stopping.Cancel();
        _stopping.Dispose();
    }

    // The warning about a pending change; its result is written to that change (if it's still the one waiting).
    private void Warn(AlertTarget target, DateTimeOffset requestedAt, AgentAlert alert)
    {
        _warnedAt = _time.GetUtcNow();
        Deliver(target, alert, WarningTries, result =>
        {
            lock (_gate)
            {
                if (Read<Pending>(PendingName) is { } pending && pending.RequestedAt == requestedAt)
                {
                    Write(new Dictionary<string, object?>
                    {
                        [PendingName] = result.Delivered
                            ? pending with { Warning = AgentAlertWarnings.Delivered, DeliveredAt = _time.GetUtcNow() }
                            : pending with { Warning = AgentAlertWarnings.Failed },
                    }, out _);
                }
            }
        });
    }

    /// <summary>Sends a failed warning again, once <see cref="WarnAgainAfter"/> has passed since the last try.</summary>
    public void WarnAgain()
    {
        AlertTarget current;
        Pending pending;
        lock (_gate)
        {
            if (Read<Active>(ActiveName) is not { } active || Read<Pending>(PendingName) is not { Warning: AgentAlertWarnings.Failed } failed
                || _time.GetUtcNow() - _warnedAt < WarnAgainAfter)
            {
                return;
            }

            (current, pending) = (active.Target, failed with { Warning = AgentAlertWarnings.Sending });
            if (!Write(new Dictionary<string, object?> { [PendingName] = pending }, out _))
            {
                return;
            }
        }

        Warn(current, pending.RequestedAt, ChangeWarning(pending.Target, _time.GetUtcNow() + CoolDown));
    }

    private void Deliver(AlertTarget target, AgentAlert alert, int? tries = null, Action<AlertResult>? done = null)
    {
        var token = _stopping.Token;
        var send = Task.Run(async () =>
        {
            for (var attempt = 0; ; attempt++)
            {
                AlertResult result;
                try
                {
                    result = await _transport.SendAsync(target, alert, token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception e) when (e is not OutOfMemoryException)
                {
                    result = new(false, e.GetType().Name, Retry: true);
                }

                if (result.Delivered || !result.Retry || attempt + 1 >= (tries ?? RetryDelays.Count + 1))
                {
                    Record(alert, result);
                    done?.Invoke(result);
                    return;
                }

                try
                {
                    await Task.Delay(RetryDelays.Count == 0 ? TimeSpan.Zero : RetryDelays[Math.Min(attempt, RetryDelays.Count - 1)], _time, token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        }, CancellationToken.None);
        lock (_recent)
        {
            Sending = Task.WhenAll(Sending, send);
        }
    }

    private void Record(AgentAlert alert, AlertResult result)
    {
        lock (_recent)
        {
            _recent.AddFirst(new AgentAlertDelivery(_time.GetUtcNow(), alert.Title, result.Delivered, result.Detail));
            while (_recent.Count > RecentKept)
            {
                _recent.RemoveLast();
            }
        }

        Log($"alert \"{alert.Title}\": {(result.Delivered ? "delivered" : "not delivered")} ({result.Detail})");
    }

    private static DateTimeOffset EffectiveAt(Pending pending, Active? active) => active is null ? pending.RequestedAt
        : pending.Warning == AgentAlertWarnings.Delivered ? (pending.DeliveredAt ?? pending.RequestedAt) + CoolDown
        : pending.RequestedAt + UnwarnedWait;

    // The earliest it could be, to show: a warning still going out may yet arrive at once.
    private static DateTimeOffset Earliest(Pending pending, Active? active) =>
        active is not null && pending.Warning == AgentAlertWarnings.Sending ? pending.RequestedAt + CoolDown : EffectiveAt(pending, active);

    private T? Read<T>(string name) where T : class
    {
        try
        {
            return _store.Get(name) is { } item ? JsonSerializer.Deserialize<T>(item.Value, Json) : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private bool Write(Dictionary<string, object?> changes, out string problem)
    {
        try
        {
            _store.ChangeReserved(changes.ToDictionary(c => c.Key, c => c.Value is null
                ? null
                : new SecretPut(SecretKinds.Other, JsonSerializer.Serialize(c.Value, c.Value.GetType(), Json), [Use])));
            problem = "";
            return true;
        }
        catch (AgentRefusal e)
        {
            problem = e.Message;
            return false;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            problem = "The agent couldn't write its state folder.";
            return false;
        }
    }

    private Dictionary<string, string> Open(AgentAlertSaveArgs args)
    {
        var secrets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (field, box) in args.SealedSecrets ?? new Dictionary<string, string>())
        {
            try
            {
                secrets[field] = SealedSecrets.Open(File.ReadAllText(_sealingKeyPath), box,
                    AgentAlertSaveArgs.SecretContext(_hostId, args.Channel, field));
            }
            catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException
                or ArgumentException or PlatformNotSupportedException)
            {
                throw new AgentRefusal("The agent couldn't decrypt the secret. Pair the host again.", e);
            }
        }

        return secrets;
    }

    private static string NewCode() =>
        string.Create(8, 0, (span, _) =>
        {
            for (var i = 0; i < span.Length; i++)
            {
                span[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
            }
        });

    // As typed: any case, with spaces or dashes.
    private static string Normalize(string code) =>
        new([.. code.Where(char.IsAsciiLetterOrDigit).Select(char.ToUpperInvariant)]);

    private static string Fingerprint(AlertTarget target) =>
        Convert.ToHexStringLower(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(target, Json)));

    private static string Hash(string code) => Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(code)));

    private static string Clock(DateTimeOffset at) => at.UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture);

    private void Log(string line) =>
        _log.WriteLine($"{_time.GetUtcNow().ToString("u", CultureInfo.InvariantCulture)} {ReadCommands.TerminalSafe(line)}");

    private AgentAlertReply Done(string message) => new(true, message, View());

    private AgentAlertReply Refuse(string message) => new(false, message, View());
}
