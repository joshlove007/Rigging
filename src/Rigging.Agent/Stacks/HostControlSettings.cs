using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Alerts;
using Rigging.Agent.Secrets;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// The agent's own container settings (docs/design-host-control.md A.3, A.4): whether the agent may change containers,
/// the folders compose projects may live in, and the images an admin added to the protected list. Kept in a reserved
/// secret-store entry, so only these ops change them. A widening change (writes turned on, a folder added, a protected
/// image removed) is recorded with the agent's own time,
/// alerted at once and applied only 15 minutes later; the control plane can't shorten that. It's refused without a
/// working alert target, and it only ever takes effect if its warning was delivered. Narrowing changes apply at once.
/// Every change alerts.
/// </summary>
internal sealed partial class HostControlSettings(SecretStore store, AgentAlerts alerts, TimeProvider time)
{
    public static readonly TimeSpan CoolDown = TimeSpan.FromMinutes(15);
    internal const string EntryName = SecretStore.ReservedPrefix + "host-control";
    private const int MaxItems = 50;
    private static readonly SecretUse Use = new("agent", "host-control", "Container settings");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly Lock _gate = new();

    /// <param name="Warning">How the warning went, one of <see cref="AgentAlertWarnings"/>.</param>
    internal sealed record Change(string Kind, string Value, DateTimeOffset RequestedAt, string? Warning = null);

    internal sealed record State(
        IReadOnlyList<string> Folders, IReadOnlyList<string> Protected, IReadOnlyList<Change> Pending, bool WritesOn = false,
        bool UpdatesOn = false)
    {
        public static State Empty { get; } = new([], [], []);
    }

    /// <summary>The settings in effect, after any due change is applied.</summary>
    public State Current()
    {
        Tick();
        return Read();
    }

    public static IReadOnlyList<StackPendingChange> PendingOf(State state) =>
        [.. state.Pending.Select(c => new StackPendingChange(c.Kind, c.Value, c.RequestedAt, c.RequestedAt + CoolDown, c.Warning))];

    /// <summary><c>stack.settings</c>: the writes and updates switches, the allowed folders and the protected images.</summary>
    public StackReply Apply(StackSettingsArgs args)
    {
        // The switches have no value.
        var value = args.Kind is StackSettingKinds.WritesOn or StackSettingKinds.WritesOff
            or StackSettingKinds.UpdatesOn or StackSettingKinds.UpdatesOff ? "" : Normalize(args.Kind, args.Value);
        if (value is null)
        {
            return new(false, args.Kind is StackSettingKinds.AddFolder or StackSettingKinds.RemoveFolder
                ? "Give a folder as a full path on the host, like /path/to/docker."
                : args.Kind is StackSettingKinds.AddProtected or StackSettingKinds.RemoveProtected
                    ? "Give an image repository, like vaultwarden/server or ghcr.io/example/app."
                    : "That isn't a container setting this agent knows.", StackCodes.NotAllowed);
        }

        var widening = StackSettingKinds.IsWidening(args.Kind) && !args.Cancel;
        if (widening && !alerts.IsWorking)
        {
            return new(false, $"Set up this host's alert target and test it first ({AgentAlertWords.Where}): a change like this is only made after a warning there.", StackCodes.NotAllowed);
        }

        // Updates need writes on, which may have come due without anything having asked since. Not when cancelling: that
        // would put into effect the very request being cancelled, if its wait is over and nothing has looked since.
        if (args.Kind == StackSettingKinds.UpdatesOn && !args.Cancel)
        {
            Tick();
        }

        AgentAlert alert;
        Change? warned = null;
        string message;
        try
        {
            lock (_gate)
            {
                var state = Read();
                var now = time.GetUtcNow();
                var pending = state.Pending
                    .Where(c => !(Opposes(c.Kind, args.Kind) && c.Value == value) && !(c.Kind == args.Kind && c.Value == value)).ToList();
                if (args.Cancel)
                {
                    // Only what was asked for is dropped: cancelling never applies its opposite.
                    var kept = state.Pending.Where(c => !(c.Kind == args.Kind && c.Value == value)).ToList();
                    if (kept.Count == state.Pending.Count)
                    {
                        return new(true, "Nothing like that was waiting.");
                    }

                    Save(state with { Pending = kept });
                    alert = new("container setting change cancelled", $"{Words(args.Kind, value)}: cancelled.", Urgent: false);
                    message = "Cancelled.";
                }
                else if (args.Kind == StackSettingKinds.WritesOn && state.WritesOn)
                {
                    return new(true, "Rigging can already change containers on this host.");
                }
                else if (args.Kind == StackSettingKinds.UpdatesOn && state.UpdatesOn)
                {
                    return new(true, "Rigging can already update apps on this host.");
                }
                else if (args.Kind == StackSettingKinds.UpdatesOn && !state.WritesOn)
                {
                    return new(false, "Turn on container changes for this host first: updating an app starts and stops its containers too.", StackCodes.NotAllowed);
                }
                else if (args.Kind == StackSettingKinds.RemoveProtected && !state.Protected.Contains(value))
                {
                    return new(false, ProtectedImages.Defaults.Contains(value)
                        ? "That's one of the built-in protected images, which can't be removed."
                        : "That image isn't on the list.", StackCodes.NotAllowed);
                }
                else if ((args.Kind == StackSettingKinds.AddFolder && state.Folders.Count + state.Pending.Count >= MaxItems)
                    || (args.Kind == StackSettingKinds.AddProtected && state.Protected.Count >= MaxItems))
                {
                    return new(false, $"At most {MaxItems} on the list.", StackCodes.NotAllowed);
                }
                else if (StackSettingKinds.IsWidening(args.Kind))
                {
                    warned = new Change(args.Kind, value, now, AgentAlertWarnings.Sending);
                    pending.Add(warned);
                    Save(state with { Pending = pending });
                    var at = (now + CoolDown).UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture);
                    alert = Asked(warned);
                    message = $"Asked for. It takes effect at {at} UTC, 15 minutes from now on the agent's clock. A warning is going out to this host's alert target.";
                }
                else
                {
                    Save(Applied(state with { Pending = pending }, args.Kind, value));
                    alert = new("container setting changed", $"{Words(args.Kind, value)}: done.", Urgent: args.Kind != StackSettingKinds.AddProtected);
                    message = "Done.";
                }
            }
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }

        if (warned is null)
        {
            alerts.Send(alert);
        }
        else
        {
            Warn(warned, alert);
        }

        return new(true, message);
    }

    /// <summary>
    /// Run when the agent starts: a warning not marked as delivered or failed was lost with the last process, so it's
    /// sent again, and that change's 15 minutes start over.
    /// </summary>
    public void Resume()
    {
        List<Change> again;
        lock (_gate)
        {
            var state = Read();
            var now = time.GetUtcNow();
            again = [.. state.Pending.Where(c => c.Warning is null or AgentAlertWarnings.Sending)
                .Select(c => c with { RequestedAt = now, Warning = AgentAlertWarnings.Sending })];
            if (again.Count == 0)
            {
                return;
            }

            Save(state with { Pending = [.. state.Pending.Select(c => again.FirstOrDefault(a => a.Kind == c.Kind && a.Value == c.Value) ?? c)] });
        }

        foreach (var change in again)
        {
            Warn(change, Asked(change));
        }
    }

    /// <summary>Applies a waiting change on time, without waiting for someone to ask about it.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        var resume = true;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (resume)
                {
                    Resume();
                    resume = false;
                }

                await Task.Delay(TimeSpan.FromSeconds(30), time, ct);
                Tick();
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgentRefusal or JsonException)
            {
                resume = false;
            }
        }
    }

    private static AgentAlert Asked(Change change) => new("container setting widening asked for",
        $"{Words(change.Kind, change.Value)}. It takes effect at {(change.RequestedAt + CoolDown).UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture)} UTC " +
        "unless it's cancelled in Rigging (Settings > Container managers). If this wasn't you, cancel it and check who has admin access.");

    // The warning's result is written to the change it was about, if that's still the one waiting.
    private void Warn(Change change, AgentAlert alert) => alerts.SendWarning(alert, delivered =>
    {
        lock (_gate)
        {
            var state = Read();
            if (!state.Pending.Contains(change))
            {
                return;
            }

            var result = change with { Warning = delivered ? AgentAlertWarnings.Delivered : AgentAlertWarnings.Failed };
            try
            {
                Save(state with { Pending = [.. state.Pending.Select(c => c == change ? result : c)] });
            }
            catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
            {
                // It stays "sending", so it never takes effect; it's sent again when the agent restarts.
            }
        }
    });

    /// <summary>
    /// Applies widening changes whose 15 minutes have passed and whose warning was delivered, and alerts that they're
    /// in effect. Without a working alert target by then, nothing takes effect.
    /// </summary>
    public void Tick()
    {
        var working = alerts.IsWorking;
        List<Change> due;
        lock (_gate)
        {
            var state = Read();
            var now = time.GetUtcNow();
            due = [.. state.Pending.Where(c => working && now >= c.RequestedAt + CoolDown && c.Warning == AgentAlertWarnings.Delivered)];
            if (due.Count == 0)
            {
                return;
            }

            var next = state with { Pending = [.. state.Pending.Except(due)] };
            foreach (var change in due)
            {
                next = Applied(next, change.Kind, change.Value);
            }

            try
            {
                Save(next);
            }
            catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
            {
                return;
            }
        }

        foreach (var change in due)
        {
            alerts.Send(new AgentAlert("container setting now in effect", $"{Words(change.Kind, change.Value)}: now in effect, as asked 15 minutes ago."));
        }
    }

    private static State Applied(State state, string kind, string value) => kind switch
    {
        StackSettingKinds.AddFolder => state with { Folders = [.. state.Folders.Append(value).Distinct().Order(StringComparer.Ordinal)] },
        StackSettingKinds.RemoveFolder => state with { Folders = [.. state.Folders.Where(f => f != value)] },
        StackSettingKinds.AddProtected => state with { Protected = [.. state.Protected.Append(value).Distinct().Order(StringComparer.Ordinal)] },
        StackSettingKinds.RemoveProtected => state with { Protected = [.. state.Protected.Where(p => p != value)] },
        StackSettingKinds.WritesOn => state with { WritesOn = true },
        // Updates need writes, and don't come back by themselves when writes are turned on again.
        StackSettingKinds.WritesOff => state with
        {
            WritesOn = false,
            UpdatesOn = false,
            Pending = [.. state.Pending.Where(c => c.Kind != StackSettingKinds.UpdatesOn)],
        },
        StackSettingKinds.UpdatesOn => state with { UpdatesOn = state.WritesOn },
        StackSettingKinds.UpdatesOff => state with { UpdatesOn = false },
        _ => state,
    };

    // A narrowing change also drops the waiting widening it undoes (removing a folder still waiting to be added).
    private static bool Opposes(string waiting, string asked) => (waiting, asked) is
        (StackSettingKinds.AddFolder, StackSettingKinds.RemoveFolder) or (StackSettingKinds.RemoveProtected, StackSettingKinds.AddProtected)
        or (StackSettingKinds.WritesOn, StackSettingKinds.WritesOff) or (StackSettingKinds.UpdatesOn, StackSettingKinds.UpdatesOff);

    private static string Words(string kind, string value) => kind switch
    {
        StackSettingKinds.AddFolder => $"Allow compose projects in {value}",
        StackSettingKinds.RemoveFolder => $"Stop allowing compose projects in {value}",
        StackSettingKinds.AddProtected => $"Protect {value}",
        StackSettingKinds.WritesOn => "Let Rigging start, stop and restart adopted apps on this host",
        StackSettingKinds.WritesOff => "Stop Rigging changing containers on this host",
        StackSettingKinds.UpdatesOn => "Let Rigging update adopted apps on this host, which creates containers",
        StackSettingKinds.UpdatesOff => "Stop Rigging updating apps on this host",
        _ => $"Stop protecting {value}",
    };

    /// <summary>A folder as a clean absolute path, or an image repository in lower case; null when it's neither.</summary>
    internal static string? Normalize(string kind, string? value)
    {
        value = value?.Trim();
        switch (kind)
        {
            case StackSettingKinds.AddFolder or StackSettingKinds.RemoveFolder:
                if (value is not { Length: > 1 and <= 400 } || !value.StartsWith('/') || value.Any(char.IsControl)
                    || value.Split('/').Any(s => s is "." or ".."))
                {
                    return null;
                }

                var clean = "/" + string.Join('/', value.Split('/', StringSplitOptions.RemoveEmptyEntries));
                return clean == "/" ? null : clean;
            case StackSettingKinds.AddProtected or StackSettingKinds.RemoveProtected:
                return value is not null && Repository().IsMatch(value) ? value.ToLowerInvariant() : null;
            default:
                return null;
        }
    }

    private State Read()
    {
        try
        {
            return store.Get(EntryName) is { } item ? JsonSerializer.Deserialize<State>(item.Value, Json) ?? State.Empty : State.Empty;
        }
        catch (JsonException)
        {
            return State.Empty;
        }
    }

    private void Save(State state) =>
        store.ChangeReserved(new Dictionary<string, SecretPut?>
        {
            [EntryName] = new(SecretKinds.Other, JsonSerializer.Serialize(state, Json), [Use]),
        });

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\z")]
    private static partial Regex Repository();
}
