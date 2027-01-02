using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using Rigging.Agent.Docker;
using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>
/// The host firewall rule of docs/design-isolation.md §4, worked out from Docker's networks: a fresh chain in the raw
/// table's PREROUTING that lets through what's addressed to the host itself and what arrives from Docker's own bridges,
/// and drops everything else addressed to a container.
/// </summary>
/// <remarks>
/// It protects against devices outside the host's Docker networks, and claims nothing about one Docker network
/// reaching another: that needs an interface tied to each range, which changes whenever a network is made again.
/// Every value put into a script is checked first (subnets parsed, interface and network names matched), because the
/// script runs as root and network names and options are whatever made the network.
/// </remarks>
internal static partial class FirewallPlanner
{
    /// <summary>A bridge network the rule covers.</summary>
    /// <param name="Interface">Its interface, when it was given a name that isn't like Docker's own.</param>
    internal sealed record Bridge(string Name, IPNetwork Subnet, string? Interface);

    /// <summary>The few bridge options the rule turns on.</summary>
    private sealed record BridgeOptions(string? BridgeName, string? Masquerade, string? GatewayMode, string? TrustedInterfaces)
    {
        public static BridgeOptions From(IReadOnlyDictionary<string, string>? options)
        {
            string? Read(string name) => options?.GetValueOrDefault($"com.docker.network.bridge.{name}");
            return new(Read("name"), Read("enable_ip_masquerade"), Read("gateway_mode_ipv4"), Read("trusted_host_interfaces"));
        }
    }

    /// <param name="Named">Every interface name a bridge network asked for: they're all Docker's, covered or not.</param>
    internal sealed record Plan(
        bool Needed, IReadOnlyList<Bridge> Bridges, IReadOnlyList<FirewallLeftOut> LeftOut, IReadOnlyList<string> Named);

    public static FirewallReport Report(
        string? engine, IReadOnlyList<DockerNetwork> networks, FirewallEvidence.Reading evidence,
        string? evidenceHostFolder, DateTimeOffset now)
    {
        var plan = Build(engine, networks);
        var version = engine is { Length: > 0 and <= 40 } && Version().IsMatch(engine) ? engine : "unknown";
        var covered = plan.Bridges.Select(b => new FirewallNetwork(b.Name, b.Subnet.ToString())).ToList();
        var mounted = evidenceHostFolder is not null;
        if (!plan.Needed)
        {
            return new FirewallReport(FirewallState.NotNeeded,
                $"Docker Engine {version} drops direct routes to containers itself, so this host should need no rule. Rigging assumes that; it can't see Docker's own settings.",
                version, [], plan.LeftOut, null, null, UndoScript, mounted);
        }

        var (state, text) = FirewallCheck.Check(plan, evidence, now);
        return new FirewallReport(state, text, version, covered, plan.LeftOut,
            Script(plan, version, now), EvidenceScript(evidenceHostFolder), UndoScript, mounted);
    }

    internal static Plan Build(string? engine, IReadOnlyList<DockerNetwork> networks)
    {
        var bridges = new List<Bridge>();
        var leftOut = new List<FirewallLeftOut>();
        var named = new SortedSet<string>(StringComparer.Ordinal);
        var unprotected = false;

        // macvlan and ipvlan are on the LAN itself; host and none have no addresses of their own.
        foreach (var network in networks.Where(n => n?.Driver == "bridge").OrderBy(n => n.Name, StringComparer.Ordinal).ThenBy(n => n.Id, StringComparer.Ordinal))
        {
            var name = network.Name is { } text && SafeName().IsMatch(text) ? text : "(unnamed network)";
            var options = BridgeOptions.From(network.Options);
            unprotected |= options.GatewayMode == "nat-unprotected";
            if (options.BridgeName is { } bridge)
            {
                if (!InterfaceName().IsMatch(bridge))
                {
                    leftOut.Add(new FirewallLeftOut(name, "Its interface name is one Rigging won't put in a script."));
                    continue;
                }

                named.Add(bridge);
            }

            var reason = options switch
            {
                { Masquerade: "false" } => "Masquerading is off, so the rule would also drop the replies to its containers.",
                { GatewayMode: "routed" } => "It's set to be reached directly (routed mode).",
                { TrustedInterfaces.Length: > 0 } => "It trusts some of the host's interfaces to reach it directly.",
                _ => null,
            };
            if (reason is not null)
            {
                leftOut.Add(new FirewallLeftOut(name, reason));
                continue;
            }

            if (network.EnableIPv6)
            {
                leftOut.Add(new FirewallLeftOut(name, "Its IPv6 addresses aren't covered, only its IPv4 ones."));
            }

            var own = options.BridgeName is { } given && !IsDockerName(given) ? given : null;
            foreach (var config in network.IPAM?.Config ?? [])
            {
                if (config?.Subnet is not { Length: > 0 } text2 || text2.Contains(':', StringComparison.Ordinal))
                {
                    continue; // IPv6, said above
                }

                if (IPNetwork.TryParse(text2, out var subnet) && subnet.BaseAddress.AddressFamily == AddressFamily.InterNetwork)
                {
                    bridges.Add(new Bridge(name, subnet, own));
                }
                else
                {
                    leftOut.Add(new FirewallLeftOut(name, "Its address range isn't one Rigging can read."));
                }
            }
        }

        var major = int.TryParse(engine?.Split('.')[0], NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : 0;
        return new Plan(major < 28 || unprotected, [.. bridges.DistinctBy(b => b.Subnet)], leftOut, [.. named]);
    }

    private static bool IsDockerName(string name) => name.StartsWith("br-", StringComparison.Ordinal) || name.StartsWith("docker", StringComparison.Ordinal);

    /// <summary>
    /// The chain's rules, in order, as <c>iptables -S</c> prints them: what the script adds and all the check accepts.
    /// </summary>
    internal static IEnumerable<string> Rules(Plan plan) => ["-m addrtype --dst-type LOCAL -j RETURN", .. plan.Bridges.SelectMany(Rules)];

    private static IEnumerable<string> Rules(Bridge bridge)
    {
        foreach (var from in (string?[])["br-+", "docker+", bridge.Interface])
        {
            if (from is not null)
            {
                yield return $"-d {bridge.Subnet} -i {from} -j RETURN";
            }
        }

        yield return $"-d {bridge.Subnet} -j DROP";
    }

    // The start of every script: root, a raw table to work with, and iptables waiting for its lock where it can.
    private const string Preamble = """
        set -eu
        set -f
        PATH="$PATH:/usr/sbin:/sbin"
        stop() { echo "Rigging firewall: $1 Nothing was changed." >&2; exit 1; }
        [ "$(id -u)" = 0 ] || stop "run this as root."
        modprobe iptable_raw 2>/dev/null || insmod /lib/modules/iptable_raw.ko 2>/dev/null || true
        IPT="iptables -w"
        $IPT -t raw -S >/dev/null 2>&1 || IPT="iptables"
        $IPT -t raw -S >/dev/null 2>&1 || stop "iptables has no raw table on this machine."

        """;

    // Read on the host when the script runs: only there are the interfaces and routes known.
    private const string Guards = """
        number() { old=$IFS; IFS=.; set -- $1; IFS=$old; echo $(( $1 * 16777216 + $2 * 65536 + $3 * 256 + $4 )); }
        # Whether two ranges (address, or address/length) share any address.
        overlaps() {
          p=32; q=32
          case $1 in */*) p=${1#*/} ;; esac
          case $2 in */*) q=${2#*/} ;; esac
          if [ "$q" -lt "$p" ]; then p=$q; fi
          d=1; i=$p
          while [ "$i" -lt 32 ]; do d=$((d * 2)); i=$((i + 1)); done
          [ $(( $(number "${1%/*}") / d )) -eq $(( $(number "${2%/*}") / d )) ]
        }
        DUMP=$(ip -4 -o addr show) || stop "it couldn't read this machine's addresses."
        ADDRESSES=$(printf '%s\n' "$DUMP" | awk '{ a = $4; if (a !~ /\//) a = a "/32"; sub(/@.*/, "", $2); print $2, a; if ($5 == "peer") print $2, $6 }')
        [ -n "$ADDRESSES" ] || stop "it couldn't read this machine's addresses."
        DUMP=$(ip -4 route show table all) || stop "it couldn't read this machine's routes."
        [ -n "$DUMP" ] || stop "it couldn't read this machine's routes."
        ROUTES=$(printf '%s\n' "$DUMP" | awk '$1 !~ /^(local|broadcast|multicast|unreachable|blackhole|prohibit|throw|anycast|nat)$/ {
          dev = "-"; via = "-"
          for (i = 1; i < NF; i++) { if ($i == "dev") dev = $(i + 1); if ($i == "via") via = $(i + 1) }
          if ($1 == "default" || $1 == "nexthop" || $1 ~ /\/[01]$/) print "gateway", via, dev
          else { print "route", $1, dev; if (via != "-") print "route", via, dev } }')

        # Docker's own bridges: the names Docker gives them and the ones its networks ask for.
        is_docker() {
          case $1 in
            docker*|br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
          esac
          case " $NAMED " in *" $1 "*) return 0 ;; esac
          return 1
        }
        # The rule lets in whatever arrives on br-... and docker..., so no other interface may be called that.
        printf '%s\n' "$ADDRESSES" | while read -r name addr; do
          case $name in
            br-*|docker*) is_docker "$name" || stop "$name looks like a Docker bridge and isn't one." ;;
          esac
        done || exit 1
        # Never block a range this machine itself uses to reach anything: the LAN, a VPN or the default gateway.
        guard() {
          printf '%s\n' "$ADDRESSES" | while read -r name addr; do
            if [ "$name" != lo ] && ! is_docker "$name" && overlaps "$addr" "$1"; then
              stop "$1 overlaps $addr on $name, which isn't Docker's."
            fi
          done || exit 1
          printf '%s\n' "$ROUTES" | while read -r kind where dev; do
            if [ -z "$kind" ] || [ "$where" = - ]; then continue; fi
            if [ "$kind" = gateway ]; then
              if overlaps "$where" "$1"; then stop "$1 holds the gateway $where."; fi
            elif ! is_docker "$dev" && overlaps "$where" "$1"; then
              stop "$1 overlaps the route to $where."
            fi
          done || exit 1
        }

        """;

    internal static string Script(Plan plan, string engine, DateTimeOffset now)
    {
        var text = new StringBuilder();
        text.Append("#!/bin/sh\n")
            .Append("# Rigging: stop devices on your network routing straight to container addresses.\n")
            .Append("# It doesn't keep containers on different Docker networks apart.\n")
            .Append(CultureInfo.InvariantCulture, $"# Made {now.UtcDateTime:yyyy-MM-dd HH:mm} UTC for Docker Engine {engine}. Make it again when Rigging says it no longer matches.\n")
            .Append("# Run as root, after a backup. What's addressed to this machine itself is let through first, so its\n")
            .Append("# published ports, web pages and SSH keep working. Set DRY_RUN=1 to see the commands and change nothing.\n")
            .Append("DRY_RUN=0\n")
            .Append(Preamble)
            .Append("for c in ip awk sed date; do command -v \"$c\" >/dev/null || stop \"the $c command is missing.\"; done\n")
            .Append(CultureInfo.InvariantCulture, $"NAMED=\"{string.Join(' ', plan.Named)}\"\n")
            .Append(Guards);

        foreach (var bridge in plan.Bridges)
        {
            text.Append(CultureInfo.InvariantCulture, $"guard {bridge.Subnet}\n");
        }

        text.Append("\nrun() { if [ \"$DRY_RUN\" = 1 ]; then echo \"iptables -t raw $*\"; else $IPT -t raw \"$@\"; fi; }\n")
            .Append("NEW=\"RIGGING-DIRECT-$(date +%s)\"\n")
            .Append("run -N \"$NEW\"\n")
            .Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" {Rules(plan).First()}\n");
        foreach (var bridge in plan.Bridges)
        {
            text.Append(CultureInfo.InvariantCulture, $"# {bridge.Name}\n");
            foreach (var rule in Rules(bridge))
            {
                text.Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" {rule}\n");
            }
        }

        // The new chain is switched on before the old one goes, so there's never a moment without protection.
        text.Append("\nrun -I PREROUTING 1 -j \"$NEW\"\n")
            .Append("if [ \"$DRY_RUN\" = 1 ]; then echo \"Nothing was changed.\"; exit 0; fi\n")
            .Append("$IPT -t raw -S PREROUTING | sed -n 's/^-A PREROUTING -j \\(RIGGING-DIRECT-[0-9][0-9]*\\)$/\\1/p' | while read -r old; do\n")
            .Append("  [ \"$old\" = \"$NEW\" ] || $IPT -t raw -D PREROUTING -j \"$old\"\n")
            .Append("done\n")
            .Append("$IPT -t raw -S | sed -n 's/^-N \\(RIGGING-DIRECT-[0-9][0-9]*\\)$/\\1/p' | while read -r old; do\n")
            .Append("  [ \"$old\" = \"$NEW\" ] || { $IPT -t raw -F \"$old\"; $IPT -t raw -X \"$old\"; }\n")
            .Append("done\n")
            .Append("echo \"Rigging firewall: in place.\"\n");
        return text.ToString().ReplaceLineEndings("\n");
    }

    // A network that's made again gets a new interface name. These keep its containers talking to each other until the
    // script is made again: only traffic from the network's own range, arriving on a Docker bridge.
    private static void AppendOwnTraffic(StringBuilder text, string subnet)
    {
        foreach (var bridges in (string[])["br-+", "docker+"])
        {
            text.Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" -s {subnet} -d {subnet} -i {bridges} -j RETURN\n");
        }
    }

    internal static readonly string UndoScript = ("#!/bin/sh\n# Takes Rigging's firewall rule away again. Also remove the start-up task that puts it back.\n"
        + Preamble
        + """
        $IPT -t raw -S PREROUTING | sed -n 's/^-A PREROUTING -j \(RIGGING-DIRECT-[0-9][0-9]*\)$/\1/p' | while read -r old; do
          $IPT -t raw -D PREROUTING -j "$old"
        done
        $IPT -t raw -S | sed -n 's/^-N \(RIGGING-DIRECT-[0-9][0-9]*\)$/\1/p' | while read -r old; do
          $IPT -t raw -F "$old"; $IPT -t raw -X "$old"
        done
        echo "Rigging firewall: removed."

        """).ReplaceLineEndings("\n");

    /// <summary>
    /// The report for the agent to read, written where only root can change it; null until the agent says which host
    /// folder that is, since a script with a made-up path would write where nothing reads.
    /// </summary>
    internal static string? EvidenceScript(string? folder)
    {
        if (folder is not { Length: > 1 and <= 400 } || folder[0] != '/' || folder.Any(c => char.IsControl(c) || c == '\''))
        {
            return null;
        }

        // The folder's owner and mode are only ever read: changing them as root would follow whatever is there by then.
        return $$"""
            #!/bin/sh
            # Tells Rigging what the firewall really holds. Run as root every five minutes.
            set -eu
            set -f
            PATH="$PATH:/usr/sbin:/sbin"
            umask 022
            DIR='{{folder}}'
            stop() { echo "Rigging firewall report: $1" >&2; exit 1; }
            [ ! -L "$DIR" ] || stop "$DIR is a link."
            [ -d "$DIR" ] || mkdir -p "$DIR"
            cd "$DIR"
            set -- $(ls -ldn .)
            case "$3 $1" in
              0\ d????-??-?*) ;;
              *) stop "$DIR must be root's own. As root: chown root:root '$DIR' && chmod 755 '$DIR'" ;;
            esac
            TMP=".firewall.$$"
            rm -f "$TMP"
            RULES=$(iptables -t raw -S)
            printf '%s\n' "rigging-firewall 1" "boot $(cat /proc/sys/kernel/random/boot_id)" "time $(date +%s)" "$RULES" > "$TMP"
            chmod 644 "$TMP"
            mv -f "$TMP" {{FirewallEvidence.FileName}}

            """.ReplaceLineEndings("\n");
    }

    [GeneratedRegex(@"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\z")]
    private static partial Regex SafeName();

    [GeneratedRegex(@"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}\z")]
    private static partial Regex InterfaceName();

    [GeneratedRegex(@"^[0-9][0-9A-Za-z.+~-]*\z")]
    private static partial Regex Version();
}
