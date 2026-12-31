namespace Rigging.Contracts;

// The agent's own alerts (FEAT-008, docs/design-host-control.md A.4). The agent keeps one alert target in its secret
// store and sends alerts to it itself, so a compromised control plane can't hide them. A target counts as working only
// once a test alert reached a person: the test carries a code that's typed back. Moving or removing a working target
// takes 15 minutes on the agent's own clock, and the old target is told at once and again when it takes effect.

/// <summary>Words the agent and Rigging share about an agent's own alerts.</summary>
public static class AgentAlertWords
{
    /// <summary>Where they're set, as every message that needs them says it. There's nothing to set on the host's page.</summary>
    public const string Where = "Settings > Alerts, under Alerts from each host's agent";

    /// <summary>The agent's secret store entry that holds the alert target in use, its password or token included.</summary>
    public const string TargetSecret = "rigging/alerts/target";
}

/// <summary>The channels an agent can send its alerts through.</summary>
public static class AgentAlertChannels
{
    public const string Ntfy = "ntfy";
    public const string Pushover = "pushover";
    public const string Email = "email";

    public static readonly IReadOnlyList<string> All = [Ntfy, Pushover, Email];

    /// <summary>The fields that are secrets, sent sealed: never in <see cref="AgentAlertSaveArgs.Values"/>.</summary>
    public static IReadOnlyList<string> SecretFields(string channel) => channel switch
    {
        Ntfy => ["topic", "token"],
        Pushover => ["userKey", "appToken"],
        Email => ["password"],
        _ => [],
    };
}

/// <summary>
/// <c>alerts.save</c>: a new alert target. Non-secret fields are in <see cref="Values"/> (ntfy: <c>server</c>;
/// email: <c>host</c>, <c>port</c>, <c>security</c>, <c>username</c>, <c>from</c>, <c>to</c>; any: <c>label</c>, the
/// host's name in the alerts, and <c>allowLan</c>), secrets sealed to the agent's key in <see cref="SealedSecrets"/>.
/// It's saved as a pending change: it needs a test alert confirmed, and, when there's already a working target, 15
/// minutes.
/// </summary>
public sealed record AgentAlertSaveArgs(
    string Channel, IReadOnlyDictionary<string, string> Values, IReadOnlyDictionary<string, string>? SealedSecrets = null)
{
    /// <summary>What a sealed secret for the alert target on a host is bound to.</summary>
    public static string SecretContext(string hostId, string channel, string field) => $"{hostId}|alerts|{channel}|{field}";

    public override string ToString() => $"AgentAlertSaveArgs {{ {Channel} }}";
}

/// <summary><c>alerts.confirm</c>: the code from the test alert, as the admin read it.</summary>
public sealed record AgentAlertConfirmArgs(string Code)
{
    public override string ToString() => "AgentAlertConfirmArgs";
}

/// <summary>An alert target as the agent shows it: where it goes, without any secret.</summary>
/// <param name="Destination">For example "ntfy.sh", "Pushover" or "mail.example.com to a•••@example.com".</param>
/// <param name="Label">The name the alerts use for this host.</param>
public sealed record AgentAlertTargetView(string Channel, string Destination, string Label, DateTimeOffset? ConfirmedAt);

/// <summary>A change to the alert target that isn't in effect yet.</summary>
/// <param name="Target">The new target, or null when the change removes it.</param>
/// <param name="EffectiveAt">The earliest time it takes effect, on the agent's clock.</param>
/// <param name="Tested">A test alert's code was typed back: needed before a new target takes effect.</param>
/// <param name="TestSentAt">When the last test alert went out, if one did.</param>
/// <param name="Warning">
/// How the warning to the target in effect went, one of <see cref="AgentAlertWarnings"/>; null when there was none to
/// warn. The change takes effect 15 minutes after it's delivered, or without it only after a day.
/// </param>
public sealed record AgentAlertPendingView(
    AgentAlertTargetView? Target, DateTimeOffset RequestedAt, DateTimeOffset EffectiveAt, bool Tested, DateTimeOffset? TestSentAt,
    string? Warning = null);

public static class AgentAlertWarnings
{
    public const string Sending = "sending";
    public const string Delivered = "delivered";

    /// <summary>It failed every try. It's sent again every half hour; without it the change waits 24 hours, so a dead target can't block a move away from it for good.</summary>
    public const string Failed = "failed";
}

/// <summary>One alert the agent tried to send. No content beyond the title.</summary>
public sealed record AgentAlertDelivery(DateTimeOffset At, string Title, bool Delivered, string Detail);

/// <summary><c>alerts.get</c>.</summary>
/// <param name="Working">There's a target whose test alert was confirmed: what container writes need.</param>
/// <param name="Now">The agent's clock, so the page can count down a cool-down.</param>
/// <param name="CanReceiveSecrets">False when the agent can't decrypt secrets sent from the UI.</param>
public sealed record AgentAlertsView(
    AgentAlertTargetView? Active,
    AgentAlertPendingView? Pending,
    bool Working,
    DateTimeOffset Now,
    IReadOnlyList<AgentAlertDelivery> Recent,
    bool CanReceiveSecrets = true);

/// <summary>The answer to every <c>alerts.*</c> change: a sentence that's safe to show, and the state after it.</summary>
public sealed record AgentAlertReply(bool Ok, string Message, AgentAlertsView? View = null);
