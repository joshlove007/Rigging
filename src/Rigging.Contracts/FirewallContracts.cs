namespace Rigging.Contracts;

// The host firewall helper (docs/design-isolation.md §4). The agent generates and checks; only the owner ever applies.
// Network names are untrusted text: show them as text only.

/// <param name="Pool">The range Rigging's own app networks come from, which the rule covers ahead of time.</param>
public sealed record FirewallPlanArgs(string Pool);

public static class FirewallPools
{
    public const string Default = "10.21.0.0/18";

    /// <summary>
    /// A private IPv4 range from /16 to /24 in canonical form, so it splits into at most 256 networks of /24; null when
    /// the text isn't one.
    /// </summary>
    public static System.Net.IPNetwork? Parse(string? pool)
    {
        if (pool is null || !System.Net.IPNetwork.TryParse(pool.Trim(), out var network)
            || network.BaseAddress.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork
            || network.PrefixLength is < 16 or > 24
            || !LanAddresses.IsLan(network.BaseAddress))
        {
            return null;
        }

        return network;
    }
}

/// <summary>Whether this host needs the rule and whether it's in force.</summary>
public enum FirewallState
{
    /// <summary>Docker itself drops direct routes (Engine 28 or later): assumed, not seen.</summary>
    NotNeeded,

    /// <summary>A recent report from the host shows the rule covering every network.</summary>
    Verified,

    /// <summary>The agent has nowhere to read the host's report from.</summary>
    NotMounted,

    /// <summary>No report yet.</summary>
    Missing,

    /// <summary>The report is older than ten minutes, or from before the last restart of the host.</summary>
    Stale,

    /// <summary>The report can't be trusted or read: not root's, writable by others, or not in the expected form.</summary>
    Unreadable,

    /// <summary>The rule is missing, or doesn't cover every network.</summary>
    NotCovering,
}

public sealed record FirewallNetwork(string Name, string Subnet);

/// <summary>A network the rule leaves alone, and why.</summary>
public sealed record FirewallLeftOut(string Name, string Reason);

/// <param name="Script">The rule, for a root task at start-up; null when the host doesn't need it.</param>
/// <param name="EvidenceScript">The report, for a root task every five minutes.</param>
/// <param name="UndoScript">Takes the rule away again.</param>
/// <param name="EvidenceMounted">The agent has the report folder, so the script names its real path on the host.</param>
/// <param name="PoolProblem">Why the pool isn't covered, or null.</param>
public sealed record FirewallReport(
    FirewallState State,
    string Text,
    string EngineVersion,
    string Pool,
    IReadOnlyList<FirewallNetwork> Covered,
    IReadOnlyList<FirewallLeftOut> LeftOut,
    string? Script,
    string? EvidenceScript,
    string? UndoScript,
    bool EvidenceMounted,
    string? PoolProblem = null);
