namespace Rigging.Contracts;

// The host firewall helper (docs/design-isolation.md §4). The agent generates and checks; only the owner ever applies.
// Network names are untrusted text: show them as text only.

/// <summary>Whether this host needs the rule and what can be said about it.</summary>
public enum FirewallState
{
    /// <summary>Docker itself drops direct routes (Engine 28 or later): assumed, not seen.</summary>
    NotNeeded,

    /// <summary>A recent report from the host shows exactly the rule the script writes now.</summary>
    Verified,

    /// <summary>The agent has nowhere to read the host's report from.</summary>
    NotMounted,

    /// <summary>No report yet.</summary>
    Missing,

    /// <summary>The report is older than ten minutes, or from before the last restart of the host.</summary>
    Stale,

    /// <summary>The report can't be trusted or read: not root's, writable by others, or not in the expected form.</summary>
    Unreadable,

    /// <summary>The report shows no rule, or not the one for the host's networks now.</summary>
    NotCovering,
}

public sealed record FirewallNetwork(string Name, string Subnet);

/// <summary>A network the rule leaves alone, and why.</summary>
public sealed record FirewallLeftOut(string Name, string Reason);

/// <param name="Script">The rule, for a root task at start-up; null when the host doesn't need it.</param>
/// <param name="EvidenceScript">The report, for a root task every five minutes; null until the agent has its folder.</param>
/// <param name="UndoScript">Takes the rule away again.</param>
/// <param name="EvidenceMounted">The agent has the report folder, so the script names its real path on the host.</param>
public sealed record FirewallReport(
    FirewallState State,
    string Text,
    string EngineVersion,
    IReadOnlyList<FirewallNetwork> Covered,
    IReadOnlyList<FirewallLeftOut> LeftOut,
    string? Script,
    string? EvidenceScript,
    string? UndoScript,
    bool EvidenceMounted);
