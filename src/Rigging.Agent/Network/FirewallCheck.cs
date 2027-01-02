using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>Whether the host's report shows the rule the script writes in force (docs/design-isolation.md §4.3).</summary>
internal static partial class FirewallCheck
{
    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(10);

    public static (FirewallState State, string Text) Check(
        FirewallPlanner.Plan plan, FirewallEvidence.Reading evidence, DateTimeOffset now)
    {
        if (evidence.Problem is { } problem)
        {
            return (problem, evidence.Why!);
        }

        if (evidence.CurrentBootId is null || evidence.BootId != evidence.CurrentBootId)
        {
            return (FirewallState.Stale, "The host's report is from before its last restart.");
        }

        if ((now - evidence.At).Duration() > MaxAge)
        {
            return (FirewallState.Stale, "The host's report is more than ten minutes old.");
        }

        // The jump must come first, or a rule ahead of it could let packets past.
        var first = evidence.Rules.FirstOrDefault(r => r.StartsWith("-A PREROUTING ", StringComparison.Ordinal));
        if (first is null || Jump().Match(first) is not { Success: true } jump)
        {
            return (FirewallState.NotCovering, "The rule isn't in place.");
        }

        // Only the very rules the script writes, in their order, are vouched for: anything else could undo them.
        var prefix = $"-A {jump.Groups[1].Value} ";
        var rules = evidence.Rules.Where(r => r.StartsWith(prefix, StringComparison.Ordinal)).Select(r => r[prefix.Length..]);
        return rules.SequenceEqual(FirewallPlanner.Rules(plan), StringComparer.Ordinal)
            ? (FirewallState.Verified,
                "The host's own report shows the rule for the networks listed below: devices outside this host's Docker networks can't reach them directly. It doesn't keep containers on different networks apart.")
            : (FirewallState.NotCovering, "The rule in place isn't the one for this host's networks now. Run the new script on the host.");
    }

    [GeneratedRegex(@"^-A PREROUTING -j (RIGGING-DIRECT-[0-9]+)\z")]
    private static partial Regex Jump();
}
