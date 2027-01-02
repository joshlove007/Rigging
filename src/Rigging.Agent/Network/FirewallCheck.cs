using System.Net;
using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>Whether the host's report shows the rule in force and covering every network (docs/design-isolation.md §4.3).</summary>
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

        var prefix = $"-A {jump.Groups[1].Value} ";
        var rules = evidence.Rules.Where(r => r.StartsWith(prefix, StringComparison.Ordinal)).Select(r => r[prefix.Length..]).ToList();
        if (rules is not ["-m addrtype --dst-type LOCAL -j RETURN", ..])
        {
            return (FirewallState.NotCovering, "The rule in place isn't the one Rigging writes.");
        }

        var named = new HashSet<(IPNetwork, string)>();
        var own = new HashSet<(IPNetwork, string)>();
        var dropped = new HashSet<IPNetwork>();
        foreach (var rule in rules.Skip(1))
        {
            if (Drop().Match(rule) is { Success: true } drop && IPNetwork.TryParse(drop.Groups[1].Value, out var blocked))
            {
                dropped.Add(blocked);
            }
            else if (Own().Match(rule) is { Success: true } mine && IPNetwork.TryParse(mine.Groups[1].Value, out var range)
                && (plan.Bridges.Any(b => b.Subnet.Equals(range)) || (plan.Pool is { } ours && ours.Equals(range))))
            {
                // An allow after its range's drop never runs.
                if (!dropped.Contains(range))
                {
                    own.Add((range, mine.Groups[2].Value));
                }
            }
            else if (Named().Match(rule) is { Success: true } allow && IPNetwork.TryParse(allow.Groups[1].Value, out var subnet)
                && Expected(plan, subnet, allow.Groups[2].Value))
            {
                if (!dropped.Contains(subnet))
                {
                    named.Add((subnet, allow.Groups[2].Value));
                }
            }
            else
            {
                return (FirewallState.NotCovering,
                    "The rule in place lets something through that the current script wouldn't. Run the new script on the host.");
            }
        }

        var missing = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var bridge in plan.Bridges)
        {
            // Docker's own bridge names are covered by the network's own traffic; a chosen name needs its exact line.
            var allowed = bridge.Interface is { } name && !IsDockerName(name)
                ? named.Contains((bridge.Subnet, name))
                : own.Contains((bridge.Subnet, "br-+")) && own.Contains((bridge.Subnet, "docker+"));
            if (!allowed || !dropped.Contains(bridge.Subnet))
            {
                missing.Add(bridge.Name);
            }
        }

        if (plan.Pool is { } pool
            && (!dropped.Contains(pool) || FirewallPlanner.PoolLines(pool).Any(l => !named.Contains((l.Subnet, l.Interface)))))
        {
            missing.Add($"Rigging's range {pool}");
        }

        return missing.Count > 0
            ? (FirewallState.NotCovering, $"The rule doesn't cover {string.Join(", ", missing)}. Run the new script on the host.")
            : (FirewallState.Verified, "The host's own report shows the rule in place for every network listed below.");
    }

    // An interface the rule may let reach a range: the network's own bridge, by Docker's naming or the one it asked for.
    private static bool Expected(FirewallPlanner.Plan plan, IPNetwork subnet, string name)
    {
        if (name.StartsWith("rg-s", StringComparison.Ordinal))
        {
            return (plan.Pool is { } pool && FirewallPlanner.PoolBridge(pool, subnet) == name)
                || plan.Bridges.Any(b => b.Subnet.Equals(subnet) && b.Interface == name);
        }

        // A name some network asked for is that network's alone; other Docker bridge names are the ones the host gave.
        if (!plan.Bridges.Any(b => b.Subnet.Equals(subnet)))
        {
            return false;
        }

        return plan.Bridges.Any(b => b.Interface == name)
            ? plan.Bridges.Any(b => b.Interface == name && b.Subnet.Equals(subnet))
            : IsDockerName(name);
    }

    private static bool IsDockerName(string name) => DockerName().IsMatch(name);

    [GeneratedRegex(@"^(docker[a-zA-Z0-9_.-]*|br-[0-9a-f]{12})\z")]
    private static partial Regex DockerName();

    [GeneratedRegex(@"^-A PREROUTING -j (RIGGING-DIRECT-[0-9]+)\z")]
    private static partial Regex Jump();

    [GeneratedRegex(@"^-d ([0-9./]+) -j DROP\z")]
    private static partial Regex Drop();

    [GeneratedRegex(@"^-s ([0-9./]+) -d \1 -i (br-\+|docker\+) -j RETURN\z")]
    private static partial Regex Own();

    [GeneratedRegex(@"^-d ([0-9./]+) -i ([a-zA-Z0-9_.-]{1,15}) -j RETURN\z")]
    private static partial Regex Named();
}
