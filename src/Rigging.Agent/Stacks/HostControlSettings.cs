using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Alerts;
using Rigging.Agent.Secrets;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// The agent's own container settings (docs/design-host-control.md A.3, A.4): the folders compose projects may live
/// in, and the images an admin added to the protected list. Kept in a reserved secret-store entry, so only these ops
/// change them. A widening change (a folder added, a protected image removed) is recorded with the agent's own time,
/// alerted at once and applied only 15 minutes later; the control plane can't shorten that. Narrowing changes apply at
/// once. Every change alerts.
/// </summary>
internal sealed partial class HostControlSettings(SecretStore store, AgentAlerts alerts, TimeProvider time)
{
    public static readonly TimeSpan CoolDown = TimeSpan.FromMinutes(15);
    internal const string EntryName = SecretStore.ReservedPrefix + "host-control";
    private const int MaxItems = 50;
    private static readonly SecretUse Use = new("agent", "host-control", "Container settings");
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly Lock _gate = new();

    internal sealed record Change(string Kind, string Value, DateTimeOffset RequestedAt);

    internal sealed record State(
        IReadOnlyList<string> Folders, IReadOnlyList<string> Protected, IReadOnlyList<Change> Pending, bool WritesOn = false)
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
        [.. state.Pending.Select(c => new StackPendingChange(c.Kind, c.Value, c.RequestedAt, c.RequestedAt + CoolDown))];

    /// <summary><c>stack.settings</c>. Stage 1 knows folders and protected images; writes come with stage 2.</summary>
    public StackReply Apply(StackSettingsArgs args)
    {
        var value = Normalize(args.Kind, args.Value);
        if (value is null)
        {
            return new(false, args.Kind is StackSettingKinds.AddFolder or StackSettingKinds.RemoveFolder
                ? "Give a folder as a full path on the host, like /path/to/docker."
                : args.Kind is StackSettingKinds.AddProtected or StackSettingKinds.RemoveProtected
                    ? "Give an image repository, like vaultwarden/server or ghcr.io/example/app."
                    : "That isn't a container setting this agent knows.", StackCodes.NotAllowed);
        }

        AgentAlert alert;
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
                    pending.Add(new Change(args.Kind, value, now));
                    Save(state with { Pending = pending });
                    var at = (now + CoolDown).UtcDateTime.ToString("HH:mm", CultureInfo.InvariantCulture);
                    alert = new("container setting widening asked for",
                        $"{Words(args.Kind, value)}. It takes effect at {at} UTC unless it's cancelled in Rigging (Settings > Containers). If this wasn't you, cancel it and check who has admin access.");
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

        alerts.Send(alert);
        return new(true, message);
    }

    /// <summary>Applies widening changes whose 15 minutes have passed, and alerts that they're in effect.</summary>
    public void Tick()
    {
        List<Change> due;
        lock (_gate)
        {
            var state = Read();
            var now = time.GetUtcNow();
            due = [.. state.Pending.Where(c => now >= c.RequestedAt + CoolDown)];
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
        _ => state,
    };

    // A narrowing change also drops the waiting widening it undoes (removing a folder still waiting to be added).
    private static bool Opposes(string waiting, string asked) => (waiting, asked) is
        (StackSettingKinds.AddFolder, StackSettingKinds.RemoveFolder) or (StackSettingKinds.RemoveProtected, StackSettingKinds.AddProtected);

    private static string Words(string kind, string value) => kind switch
    {
        StackSettingKinds.AddFolder => $"Allow compose projects in {value}",
        StackSettingKinds.RemoveFolder => $"Stop allowing compose projects in {value}",
        StackSettingKinds.AddProtected => $"Protect {value}",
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
