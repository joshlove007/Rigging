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
/// table's PREROUTING that lets through what's addressed to the host itself and each network's own traffic, and drops
/// everything else addressed to a container. The agent only writes it down; the owner runs it as root.
/// </summary>
/// <remarks>
/// Every value put into a script is checked first (subnets parsed, interface and network names matched), because the
/// script runs as root and network names and options are whatever made the network.
/// </remarks>
internal static partial class FirewallPlanner
{
    /// <summary>A bridge network the rule covers.</summary>
    /// <param name="Interface">Its interface, when Docker was told a name; otherwise the script finds it on the host.</param>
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

    /// <param name="Pool">The range Rigging's own networks come from, or null when something else uses it.</param>
    internal sealed record Plan(
        bool Needed, IReadOnlyList<Bridge> Bridges, IReadOnlyList<FirewallLeftOut> LeftOut, IPNetwork? Pool, string? PoolProblem);

    public static FirewallReport Report(
        string? engine, IReadOnlyList<DockerNetwork> networks, IPNetwork pool, FirewallEvidence.Reading evidence,
        string? evidenceHostFolder, DateTimeOffset now)
    {
        var plan = Build(engine, networks, pool);
        var version = engine is { Length: > 0 and <= 40 } && Version().IsMatch(engine) ? engine : "unknown";
        var covered = plan.Bridges.Select(b => new FirewallNetwork(b.Name, b.Subnet.ToString())).ToList();
        var mounted = evidenceHostFolder is not null;
        if (!plan.Needed)
        {
            return new FirewallReport(FirewallState.NotNeeded,
                $"Docker Engine {version} drops direct routes to containers itself, so this host needs no rule. Rigging assumes that; it can't see Docker's own settings.",
                version, pool.ToString(), [], plan.LeftOut, null, null, null, mounted);
        }

        var (state, text) = FirewallCheck.Check(plan, evidence, now);
        return new FirewallReport(state, text, version, pool.ToString(), covered, plan.LeftOut,
            Script(plan, version, now), EvidenceScript(evidenceHostFolder), UndoScript, mounted, plan.PoolProblem);
    }

    internal static Plan Build(string? engine, IReadOnlyList<DockerNetwork> networks, IPNetwork pool)
    {
        var bridges = new List<Bridge>();
        var fromPool = new List<Bridge>(); // the pool's own lines cover these, while there is a pool
        var leftOut = new List<FirewallLeftOut>();
        var unprotected = false;
        string? poolProblem = null;

        foreach (var network in networks.Where(n => n is not null).OrderBy(n => n.Name, StringComparer.Ordinal))
        {
            var name = network.Name is { } text && SafeName().IsMatch(text) ? text : "(unnamed network)";
            var subnets = (network.IPAM?.Config ?? [])
                .Select(c => IPNetwork.TryParse(c?.Subnet, out var parsed) ? parsed : (IPNetwork?)null)
                .OfType<IPNetwork>()
                .Where(s => s.BaseAddress.AddressFamily == AddressFamily.InterNetwork)
                .Distinct()
                .ToList();
            var options = BridgeOptions.From(network.Options);
            var isBridge = network.Driver == "bridge";
            var own = isBridge && subnets is [var only] && options.BridgeName is { } set && PoolBridge(pool, only) == set;

            // Anything else in the pool, a LAN-facing network included, means the pool isn't Rigging's alone.
            if (!own && subnets.Any(s => Overlap(s, pool)))
            {
                poolProblem = $"{name} already uses part of {pool}. Choose another range for Rigging's networks.";
            }

            if (!isBridge)
            {
                continue; // macvlan and ipvlan are on the LAN itself; host and none have no addresses of their own
            }

            unprotected |= options.GatewayMode == "nat-unprotected";
            if (options.BridgeName is { } bridge && !InterfaceName().IsMatch(bridge))
            {
                leftOut.Add(new FirewallLeftOut(name, "Its interface name is one Rigging won't put in a script."));
                continue;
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
                if (own)
                {
                    // The pool's drop would cover it all the same.
                    poolProblem = $"{name} is in {pool}, and the rule would cut it off. Choose another range for Rigging's networks.";
                }

                continue;
            }

            if (network.EnableIPv6)
            {
                leftOut.Add(new FirewallLeftOut(name, "Its IPv6 addresses aren't covered, only its IPv4 ones."));
            }

            (own ? fromPool : bridges).AddRange(subnets.Select(s => new Bridge(name, s, options.BridgeName)));
        }

        if (poolProblem is not null)
        {
            bridges.AddRange(fromPool);
        }

        var major = int.TryParse(engine?.Split('.')[0], NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : 0;
        return new Plan(major < 28 || unprotected, bridges, leftOut, poolProblem is null ? pool : null, poolProblem);
    }

    /// <summary>The bridge name of the pool's /24 that is exactly this subnet (<c>rg-s7</c> for the eighth), or null.</summary>
    internal static string? PoolBridge(IPNetwork pool, IPNetwork subnet)
    {
        if (subnet.PrefixLength != 24 || !pool.Contains(subnet.BaseAddress))
        {
            return null;
        }

        return string.Create(CultureInfo.InvariantCulture, $"rg-s{(Number(subnet.BaseAddress) - Number(pool.BaseAddress)) / 256}");
    }

    /// <summary>The pool's /24s with their bridge names.</summary>
    internal static IEnumerable<(IPNetwork Subnet, string Interface)> PoolLines(IPNetwork pool)
    {
        var first = Number(pool.BaseAddress);
        for (var i = 0u; i < 1u << (24 - pool.PrefixLength); i++)
        {
            var bytes = new byte[4];
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(bytes, first + (i * 256));
            yield return (new IPNetwork(new IPAddress(bytes), 24), string.Create(CultureInfo.InvariantCulture, $"rg-s{i}"));
        }
    }

    private static uint Number(IPAddress address) =>
        System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(address.GetAddressBytes());

    internal static bool Overlap(IPNetwork a, IPNetwork b) => a.Contains(b.BaseAddress) || b.Contains(a.BaseAddress);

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

        # Docker's own bridges, by the names Docker gives them and the ones its networks ask for.
        is_docker() {
          case $1 in
            docker*|rg-s[0-9]*|br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) return 0 ;;
          esac
          case " $NAMED " in *" $1 "*) return 0 ;; esac
          return 1
        }
        # The bridge with an address in this network's range; empty when there's none to be found.
        bridge_of() {
          printf '%s\n' "$ADDRESSES" | while read -r name addr; do
            if is_docker "$name" && overlaps "${addr%/*}" "$1"; then echo "$name"; break; fi
          done
        }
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
            .Append("# Rigging: stop devices routing straight to container addresses.\n")
            .Append(CultureInfo.InvariantCulture, $"# Made {now.UtcDateTime:yyyy-MM-dd HH:mm} UTC for Docker Engine {engine}. Make it again when Rigging says a network isn't covered.\n")
            .Append("# Run as root, after a backup. What's addressed to this machine itself is let through first, so its\n")
            .Append("# published ports, web pages and SSH keep working. Set DRY_RUN=1 to see the commands and change nothing.\n")
            .Append("DRY_RUN=0\n")
            .Append(Preamble)
            .Append("for c in ip awk sed date; do command -v \"$c\" >/dev/null || stop \"the $c command is missing.\"; done\n")
            .Append(CultureInfo.InvariantCulture, $"NAMED=\"{string.Join(' ', plan.Bridges.Select(b => b.Interface).OfType<string>().Distinct(StringComparer.Ordinal))}\"\n")
            .Append(Guards);

        foreach (var bridge in plan.Bridges)
        {
            text.Append(CultureInfo.InvariantCulture, $"guard {bridge.Subnet}\n");
        }

        if (plan.Pool is { } pool)
        {
            text.Append(CultureInfo.InvariantCulture, $"guard {pool}\n")
                // A rg-s interface anywhere but on its own /24 of the pool isn't one Rigging made.
                .Append("printf '%s\\n' \"$ADDRESSES\" | while read -r name addr; do\n")
                .Append("  case $name in rg-s*)\n")
                .Append(CultureInfo.InvariantCulture, $"    overlaps \"${{addr%/*}}\" {pool} || continue\n")
                .Append("    n=${name#rg-s}; case $n in ''|*[!0-9]*) stop \"$name isn't one of Rigging's interfaces.\" ;; esac\n")
                .Append(CultureInfo.InvariantCulture, $"    at=$(( ($(number \"${{addr%/*}}\") - $(number {pool.BaseAddress})) / 256 ))\n")
                .Append("    [ \"$at\" = \"$n\" ] || stop \"$name has the address $addr, which isn't its range.\" ;;\n")
                .Append("  esac\n")
                .Append("done || exit 1\n");
        }

        text.Append('\n');
        var index = 0;
        foreach (var bridge in plan.Bridges.Where(b => b.Interface is null))
        {
            text.Append(CultureInfo.InvariantCulture, $"B{index++}=$(bridge_of {bridge.Subnet})\n");
        }

        text.Append("\nrun() { if [ \"$DRY_RUN\" = 1 ]; then echo \"iptables -t raw $*\"; else $IPT -t raw \"$@\"; fi; }\n")
            .Append("NEW=\"RIGGING-DIRECT-$(date +%s)\"\n")
            .Append("run -N \"$NEW\"\n")
            .Append("run -A \"$NEW\" -m addrtype --dst-type LOCAL -j RETURN\n");

        index = 0;
        foreach (var bridge in plan.Bridges)
        {
            var subnet = bridge.Subnet.ToString();
            text.Append(CultureInfo.InvariantCulture, $"# {bridge.Name}\n");
            if (bridge.Interface is { } named)
            {
                text.Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" -d {subnet} -i {named} -j RETURN\n");
            }
            else
            {
                // Not found, as before Docker has started at boot: only the range's own traffic below gets in.
                var variable = string.Create(CultureInfo.InvariantCulture, $"B{index++}");
                text.Append(CultureInfo.InvariantCulture, $"[ -z \"${variable}\" ] || run -A \"$NEW\" -d {subnet} -i \"${variable}\" -j RETURN\n");
            }

            AppendOwnTraffic(text, subnet);
            text.Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" -d {subnet} -j DROP\n");
        }

        if (plan.Pool is { } range)
        {
            text.Append("# Rigging's own app networks, one line each ahead of time\n");
            foreach (var (subnet, name) in PoolLines(range))
            {
                text.Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" -d {subnet} -i {name} -j RETURN\n");
            }

            AppendOwnTraffic(text, range.ToString());
            text.Append(CultureInfo.InvariantCulture, $"run -A \"$NEW\" -d {range} -j DROP\n");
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
