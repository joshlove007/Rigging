using System.Diagnostics;
using Rigging.Agent.Docker;
using Rigging.Agent.Network;
using Rigging.Contracts;

namespace Rigging.Tests.Network;

/// <summary>
/// The host firewall helper (docs/design-isolation.md §4). The scripts are run in a real shell against stand-ins for
/// <c>ip</c> and <c>iptables</c>, laid out like a Synology NAS.
/// </summary>
public sealed class FirewallTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 8, 0, 0, TimeSpan.Zero);

    private const string Addresses = """
        1: lo    inet 127.0.0.1/8 scope host lo
        4: ovs_eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global ovs_eth0
        5: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
        7: docker-1a2b3c4d    inet 172.26.0.1/16 scope global docker-1a2b3c4d
        """;

    private const string Links = """
        1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN
        4: ovs_eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN
        5: docker0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP
        7: docker-1a2b3c4d: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP
        8: br-0123456789ab: <NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 qdisc noqueue state DOWN
        12: veth1a2b3c@if11: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue master docker0 state UP
        """;

    private const string Routes = """
        default via 192.168.1.1 dev ovs_eth0 src 192.168.1.10
        172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1
        172.26.0.0/16 dev docker-1a2b3c4d proto kernel scope link src 172.26.0.1
        192.168.1.0/24 dev ovs_eth0 proto kernel scope link src 192.168.1.10
        local 192.168.1.10 dev ovs_eth0 table local proto kernel scope host src 192.168.1.10
        broadcast 192.168.1.255 dev ovs_eth0 table local proto kernel scope link src 192.168.1.10
        """;

    private static Dictionary<string, string> Options(string? name = null, string? masquerade = null, string? gatewayMode = null) =>
        new[] { ("name", name), ("enable_ip_masquerade", masquerade), ("gateway_mode_ipv4", gatewayMode) }
            .Where(o => o.Item2 is not null).ToDictionary(o => $"com.docker.network.bridge.{o.Item1}", o => o.Item2!);

    private static DockerNetwork Net(
        string name, string subnet, string driver = "bridge", Dictionary<string, string>? options = null) =>
        new() { Id = "abc", Name = name, Driver = driver, Options = options, IPAM = new DockerIpam { Config = [new DockerIpamConfig { Subnet = subnet }] } };

    private static DockerNetwork[] Nas() =>
    [
        Net("bridge", "172.17.0.0/16", options: Options(name: "docker0")),
        Net("immich_default", "172.26.0.0/16"),
    ];

    private static string Script(params DockerNetwork[] networks) =>
        FirewallPlanner.Script(FirewallPlanner.Build("24.0.2", networks), "24.0.2", Now);

    // The chain's rules as the script adds them.
    private static List<string> Added(Shell run) =>
        [.. run.Calls.Where(c => c.StartsWith("-t raw -A RIGGING-DIRECT-1000 ", StringComparison.Ordinal)).Select(c => c["-t raw -A RIGGING-DIRECT-1000 ".Length..])];

    [Fact]
    public async Task The_script_adds_exactly_the_rules_and_switches_the_new_chain_on_before_the_old_one_goes()
    {
        var run = await ShellAsync(Script(Nas()));

        Assert.True(run.Exit == 0, run.Error);
        Assert.Equal(
            [
                // What's addressed to the host itself is let through before anything is dropped.
                "-m addrtype --dst-type LOCAL -j RETURN",
                "-d 172.17.0.0/16 -i br-+ -j RETURN",
                "-d 172.17.0.0/16 -i docker+ -j RETURN",
                "-d 172.17.0.0/16 -j DROP",
                "-d 172.26.0.0/16 -i br-+ -j RETURN",
                "-d 172.26.0.0/16 -i docker+ -j RETURN",
                "-d 172.26.0.0/16 -j DROP",
            ],
            Added(run));
        const string chain = "RIGGING-DIRECT-1000";
        var on = run.Calls.IndexOf($"-t raw -I PREROUTING 1 -j {chain}");
        Assert.True(on > run.Calls.FindLastIndex(c => c.Contains($" -A {chain} ", StringComparison.Ordinal)));
        Assert.True(run.Calls.IndexOf("-t raw -D PREROUTING -j RIGGING-DIRECT-1") > on);
        Assert.Contains("-t raw -X RIGGING-DIRECT-1", run.Calls);
    }

    [Fact]
    public async Task A_bridge_with_a_name_of_its_own_is_let_in_by_that_name()
    {
        var run = await ShellAsync(Script(Net("web", "172.29.0.0/16", options: Options(name: "web0"))));

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("-d 172.29.0.0/16 -i web0 -j RETURN", Added(run));
    }

    [Theory]
    // The LAN itself, and a wider range around it that also holds the default gateway.
    [InlineData("192.168.1.0/24", null)]
    [InlineData("192.168.0.0/16", null)]
    // A VPN's route, and a gateway inside a network, which only the host knows about.
    [InlineData("172.30.0.0/16", "172.16.0.0/12 dev tun0 scope link")]
    [InlineData("172.30.0.0/16", "10.99.0.0/16 via 172.30.0.5 dev tun0")]
    public async Task It_changes_nothing_when_a_range_is_also_how_the_host_reaches_something(string subnet, string? route)
    {
        var run = await ShellAsync(Script(Net("app_default", subnet)), route is null ? Routes : $"{Routes}\n{route}");

        Assert.Equal(1, run.Exit);
        Assert.Contains("Nothing was changed", run.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(run.Calls, c => !c.Contains(" -S", StringComparison.Ordinal));
    }

    [Fact]
    public async Task It_changes_nothing_when_the_routes_cannot_be_read()
    {
        var run = await ShellAsync(Script(Nas()), routes: "fail");

        Assert.Equal(1, run.Exit);
        Assert.Contains("couldn't read this machine's routes", run.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(run.Calls, c => !c.Contains(" -S", StringComparison.Ordinal));
    }

    [Theory]
    // With no address of their own too, as a bridge or tunnel often has.
    [InlineData("br-lan")]
    [InlineData("docker-lan")]
    public async Task It_changes_nothing_when_another_interface_is_named_like_a_Docker_bridge(string name)
    {
        var run = await ShellAsync(Script(Nas()), links: $"{Links}\n9: {name}: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500");

        Assert.Equal(1, run.Exit);
        Assert.Contains(name, run.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(run.Calls, c => !c.Contains(" -S", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_interface_a_network_asked_for_may_be_named_like_a_Docker_bridge()
    {
        var run = await ShellAsync(
            Script(Net("web", "172.29.0.0/16", options: Options(name: "br-web"))),
            links: $"{Links}\n9: br-web: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500");

        Assert.True(run.Exit == 0, run.Error);
    }

    [Fact]
    public async Task It_changes_nothing_when_the_interfaces_cannot_be_read()
    {
        var run = await ShellAsync(Script(Nas()), links: "fail");

        Assert.Equal(1, run.Exit);
        Assert.Contains("couldn't read this machine's interfaces", run.Error, StringComparison.Ordinal);
        Assert.DoesNotContain(run.Calls, c => !c.Contains(" -S", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_full_tunnel_VPN_does_not_stop_it()
    {
        var run = await ShellAsync(Script(Nas()), $"{Routes}\n0.0.0.0/1 via 10.8.0.1 dev tun0\n128.0.0.0/1 via 10.8.0.1 dev tun0");

        Assert.True(run.Exit == 0, run.Error);
    }

    [Fact]
    public async Task A_dry_run_changes_nothing()
    {
        var run = await ShellAsync(Script(Nas()).Replace("DRY_RUN=0\n", "DRY_RUN=1\n", StringComparison.Ordinal));

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("-I PREROUTING 1 -j RIGGING-DIRECT-1000", run.Output, StringComparison.Ordinal);
        Assert.All(run.Calls, c => Assert.Contains(" -S", c, StringComparison.Ordinal));
    }

    [Fact]
    public async Task The_undo_script_takes_the_rule_away()
    {
        var run = await ShellAsync(FirewallPlanner.UndoScript);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Equal(
            ["-t raw -D PREROUTING -j RIGGING-DIRECT-1", "-t raw -F RIGGING-DIRECT-1", "-t raw -X RIGGING-DIRECT-1"],
            run.Calls.Where(c => !c.Contains(" -S", StringComparison.Ordinal)));
    }

    [Fact]
    public void Nothing_from_a_network_reaches_the_script_unchecked()
    {
        var script = Script(
            Net("$(reboot)", "172.28.0.0/16"),
            Net("web", "172.29.0.0/16", options: Options(name: "x; reboot")),
            Net("odd", "not a subnet; reboot"));

        Assert.DoesNotContain("reboot", script, StringComparison.Ordinal);
        Assert.Contains("# (unnamed network)", script, StringComparison.Ordinal);
    }

    [Fact]
    public void What_a_rule_would_break_or_cannot_read_is_left_out_and_said()
    {
        var plan = FirewallPlanner.Build("24.0.2",
        [
            Net("nomasq", "172.28.0.0/16", options: Options(masquerade: "false")),
            Net("routed", "172.29.0.0/16", options: Options(gatewayMode: "routed")),
            Net("lan", "192.168.5.0/24", "macvlan"),
            Net("odd", "172.31.0.0/40"),
            Net("app", "172.30.0.0/16"),
        ]);

        Assert.Equal(["app"], plan.Bridges.Select(b => b.Name));
        Assert.Equal(["nomasq", "odd", "routed"], plan.LeftOut.Select(l => l.Name));
    }

    [Fact]
    public void A_range_is_written_the_way_iptables_prints_it() =>
        Assert.Contains(
            "-d 172.31.0.0/16 -j DROP", FirewallPlanner.Rules(FirewallPlanner.Build("24.0.2", [Net("app", "172.31.5.0/16")])));

    [Fact]
    public void Dockers_bridge_options_are_read_by_their_own_names()
    {
        const string json = """
            [{"Name":"odd","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.30.0.0/16"}]},
              "Options":{"com.docker.network.bridge.name":"br-web","com.docker.network.bridge.enable_ip_masquerade":"false",
                         "com.docker.network.bridge.gateway_mode_ipv4":"nat","com.docker.network.bridge.host_binding_ipv4":"0.0.0.0"}}]
            """;

        var network = Assert.Single(System.Text.Json.JsonSerializer.Deserialize(json, DockerJson.Default.IReadOnlyListDockerNetwork)!);

        // Read by those names: masquerading off leaves the network out.
        Assert.Equal("odd", Assert.Single(FirewallPlanner.Build("24.0.2", [network]).LeftOut).Name);
    }

    [Theory]
    [InlineData("24.0.2", null, true)]
    [InlineData("27.5.1", null, true)]
    [InlineData("28.0.0", null, false)]
    [InlineData("29.1.3", "nat-unprotected", true)]
    [InlineData(null, null, true)]
    public void Only_a_host_that_leaves_direct_routes_open_needs_it(string? engine, string? mode, bool needed) =>
        Assert.Equal(needed, FirewallPlanner.Build(engine, [Net("app", "172.30.0.0/16", options: Options(gatewayMode: mode))]).Needed);

    [Fact]
    public void A_host_that_no_longer_needs_the_rule_can_still_take_it_away()
    {
        var report = FirewallPlanner.Report("28.1.0", Nas(), FirewallEvidence.Reading.Failed(FirewallState.NotMounted, ""), null, Now);

        Assert.Equal(FirewallState.NotNeeded, report.State);
        Assert.Null(report.Script);
        Assert.Equal(FirewallPlanner.UndoScript, report.UndoScript);
    }

    [Fact]
    public async Task Only_the_report_of_exactly_the_scripts_rules_is_verified()
    {
        var plan = FirewallPlanner.Build("24.0.2", Nas());
        var added = Added(await ShellAsync(Script(Nas()))).Select(r => $"-A RIGGING-DIRECT-1000 {r}").ToList();
        // What iptables -S then prints: the policy, the jump and the chain's rules in the order they were added.
        List<string> rules = ["-P PREROUTING ACCEPT", "-A PREROUTING -j RIGGING-DIRECT-1000", .. added];

        FirewallState State(IEnumerable<string> seen, string boot = "b1", TimeSpan age = default, FirewallPlanner.Plan? against = null) =>
            FirewallCheck.Check(against ?? plan, new FirewallEvidence.Reading(null, null, boot, Now - age, [.. seen], "b1"), Now).State;

        Assert.Equal(FirewallState.Verified, State(rules));
        Assert.Equal(FirewallState.Stale, State(rules, boot: "b0"));
        Assert.Equal(FirewallState.Stale, State(rules, age: TimeSpan.FromMinutes(11)));
        Assert.Equal(FirewallState.NotCovering, State([]));
        // A rule ahead of the jump could let packets past it.
        Assert.Equal(FirewallState.NotCovering, State(rules.Prepend("-A PREROUTING -j ACCEPT")));
        // Missing, moved or added: any difference in the chain.
        for (var at = 2; at < rules.Count; at++)
        {
            Assert.Equal(FirewallState.NotCovering, State(rules.Where((_, i) => i != at)));
            Assert.Equal(FirewallState.NotCovering, State([.. rules.Take(at), "-A RIGGING-DIRECT-1000 -i ovs_eth0 -j ACCEPT", .. rules.Skip(at)]));
        }

        Assert.Equal(FirewallState.NotCovering, State([.. rules.Take(2), rules[^1], .. rules.Skip(2).SkipLast(1)]));
        // A network made since the script ran isn't covered.
        Assert.Equal(FirewallState.NotCovering,
            State(rules, against: FirewallPlanner.Build("24.0.2", [.. Nas(), Net("new_default", "172.27.0.0/16")])));
    }

    [Fact]
    public void The_report_script_is_offered_only_for_a_folder_the_agent_really_has()
    {
        Assert.Null(FirewallPlanner.EvidenceScript(null));
        Assert.Null(FirewallPlanner.EvidenceScript("/data/'; reboot; '"));
        Assert.Contains("DIR='/path/to/docker/rigging/host evidence'", FirewallPlanner.EvidenceScript("/path/to/docker/rigging/host evidence"),
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_report_script_writes_what_the_agent_reads()
    {
        var script = FirewallPlanner.EvidenceScript("/tmp/x")!.Replace("DIR='/tmp/x'", "DIR='out'", StringComparison.Ordinal)
            .Replace("/proc/sys/kernel/random/boot_id", "../boot", StringComparison.Ordinal);

        var run = await ShellAsync(script);

        Assert.True(run.Exit == 0, run.Error);
        Assert.Equal(["rigging-firewall 1", "boot b1", "time 1000", "-N RIGGING-DIRECT-1"], run.Report);
        // The folder's owner and mode are read, never changed.
        Assert.DoesNotContain(script.Split('\n'), l => l.StartsWith("chown ", StringComparison.Ordinal) || l.StartsWith("chmod 755", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("drwxr-xr-x 2 1026 100 4096 Jan 1 00:00 .")]
    [InlineData("drwxrwxr-x 2 0 0 4096 Jan 1 00:00 .")]
    [InlineData("drwxr-xrwx+ 2 0 0 4096 Jan 1 00:00 .")]
    public async Task The_report_script_writes_only_into_roots_own_folder(string listing)
    {
        var script = FirewallPlanner.EvidenceScript("/tmp/x")!.Replace("DIR='/tmp/x'", "DIR='out'", StringComparison.Ordinal);

        var run = await ShellAsync(script, listing: listing);

        Assert.Equal(1, run.Exit);
        Assert.Empty(run.Report);
    }

    [Fact]
    public void A_report_is_read_only_when_root_alone_can_write_it()
    {
        var folder = Directory.CreateTempSubdirectory("rigging-evidence-").FullName;
        try
        {
            var trusted = new FirewallEvidence(folder, () => "b1", (_, _) => true);
            Assert.Equal(FirewallState.Missing, trusted.Read().Problem);
            File.WriteAllText(Path.Combine(folder, FirewallEvidence.FileName), "rigging-firewall 1\nboot b1\ntime 1798012800\n-P PREROUTING ACCEPT\n");

            var read = trusted.Read();

            Assert.Null(read.Problem);
            Assert.Equal(["-P PREROUTING ACCEPT"], read.Rules);
            Assert.Equal(FirewallState.Unreadable, new FirewallEvidence(folder, () => "b1", (_, _) => false).Read().Problem);
            File.WriteAllText(Path.Combine(folder, FirewallEvidence.FileName), "anything else\n");
            Assert.Equal(FirewallState.Unreadable, trusted.Read().Problem);
            Assert.Equal(FirewallState.NotMounted, new FirewallEvidence(Path.Combine(folder, "none"), () => "b1", (_, _) => true).Read().Problem);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    private sealed record Shell(int Exit, string Output, string Error, List<string> Calls, string[] Report);

    // Shell functions stand in for the commands, so nothing on the machine running the test is read or changed.
    private static async Task<Shell> ShellAsync(
        string script, string routes = Routes, string addresses = Addresses,
        string listing = "drwxr-xr-x 2 0 0 4096 Jan 1 00:00 .", string links = Links)
    {
        var folder = Directory.CreateTempSubdirectory("rigging-firewall-").FullName;
        try
        {
            void Put(string name, string text) => File.WriteAllText(Path.Combine(folder, name), text.ReplaceLineEndings("\n") + "\n");
            Put("rule.sh", script);
            Put("addresses", addresses);
            Put("routes", routes);
            Put("links", links);
            Put("calls", "");
            Put("boot", "b1");
            Put("listing", listing);
            Put("run.sh", """
                id() { echo 0; }
                modprobe() { :; }
                insmod() { :; }
                ls() { cat ../listing; }
                date() { echo 1000; }
                ip() { case "$*" in "-4 -o addr show") cat addresses ;; "-4 route show table all") [ "$(cat routes)" != fail ] && cat routes ;; "-o link show") [ "$(cat links)" != fail ] && cat links ;; *) return 1 ;; esac; }
                iptables() {
                  if [ "$1" = -w ]; then shift; fi
                  echo "$*" >> calls
                  case "$*" in
                    "-t raw -S PREROUTING") echo "-A PREROUTING -j RIGGING-DIRECT-1" ;;
                    "-t raw -S") echo "-N RIGGING-DIRECT-1" ;;
                  esac
                }
                . ./rule.sh
                """);

            var start = new ProcessStartInfo("sh", "run.sh")
            {
                WorkingDirectory = folder,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            Process process;
            try
            {
                process = Process.Start(start)!;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                Assert.Skip("There's no POSIX shell here to run the script in.");
                throw;
            }

            using (process)
            {
                var output = process.StandardOutput.ReadToEndAsync(TestContext.Current.CancellationToken);
                var error = process.StandardError.ReadToEndAsync(TestContext.Current.CancellationToken);
                await process.WaitForExitAsync(TestContext.Current.CancellationToken);
                var calls = (await File.ReadAllLinesAsync(Path.Combine(folder, "calls"), TestContext.Current.CancellationToken))
                    .Where(l => l.Length > 0).ToList();
                var written = Path.Combine(folder, "out", FirewallEvidence.FileName);
                return new Shell(process.ExitCode, await output, await error, calls, File.Exists(written) ? File.ReadAllLines(written) : []);
            }
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
