using System.Diagnostics;
using System.Net;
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
    private static readonly IPNetwork Pool = IPNetwork.Parse("10.21.0.0/18");
    private static readonly DateTimeOffset Now = new(2026, 12, 22, 8, 0, 0, TimeSpan.Zero);

    private const string Addresses = """
        1: lo    inet 127.0.0.1/8 scope host lo
        4: ovs_eth0    inet 192.168.1.10/24 brd 192.168.1.255 scope global ovs_eth0
        5: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0
        7: docker-1a2b3c4d    inet 172.26.0.1/16 scope global docker-1a2b3c4d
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
        FirewallPlanner.Script(FirewallPlanner.Build("24.0.2", networks, Pool), "24.0.2", Now);

    [Fact]
    public async Task The_script_covers_each_network_and_switches_the_new_chain_on_before_the_old_one_goes()
    {
        var run = await ShellAsync(Script(Nas()));

        Assert.True(run.Exit == 0, run.Error);
        const string chain = "RIGGING-DIRECT-1000";
        var calls = run.Calls;
        Assert.Contains($"-t raw -A {chain} -d 172.17.0.0/16 -i docker0 -j RETURN", calls);
        // The bridge a network didn't name is found on the host by its address.
        Assert.Contains($"-t raw -A {chain} -d 172.26.0.0/16 -i docker-1a2b3c4d -j RETURN", calls);
        // And its own traffic still passes if the network is made again under another interface name.
        Assert.Contains($"-t raw -A {chain} -s 172.26.0.0/16 -d 172.26.0.0/16 -i br-+ -j RETURN", calls);
        Assert.Contains($"-t raw -A {chain} -d 172.26.0.0/16 -j DROP", calls);
        Assert.Contains($"-t raw -A {chain} -d 10.21.63.0/24 -i rg-s63 -j RETURN", calls);
        Assert.Contains($"-t raw -A {chain} -d 10.21.0.0/18 -j DROP", calls);
        // What's addressed to the host itself is let through before anything is dropped.
        Assert.Equal($"-t raw -A {chain} -m addrtype --dst-type LOCAL -j RETURN", calls.First(c => c.Contains(" -A ", StringComparison.Ordinal)));

        var on = calls.IndexOf($"-t raw -I PREROUTING 1 -j {chain}");
        Assert.True(on > calls.FindLastIndex(c => c.Contains($" -A {chain} ", StringComparison.Ordinal)));
        Assert.True(calls.IndexOf("-t raw -D PREROUTING -j RIGGING-DIRECT-1") > on);
        Assert.Contains("-t raw -X RIGGING-DIRECT-1", calls);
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
        Assert.DoesNotContain(run.Calls, c => c.Contains(" -N ", StringComparison.Ordinal) || c.Contains(" -I ", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Run_before_Docker_has_started_it_lets_in_only_each_ranges_own_traffic()
    {
        var run = await ShellAsync(
            Script(Nas()), "default via 192.168.1.1 dev ovs_eth0",
            "1: lo    inet 127.0.0.1/8 scope host lo\n4: ovs_eth0    inet 192.168.1.10/24 scope global ovs_eth0");

        Assert.True(run.Exit == 0, run.Error);
        // The default bridge's name is known; the other network's isn't yet.
        Assert.Contains("-t raw -A RIGGING-DIRECT-1000 -d 172.17.0.0/16 -i docker0 -j RETURN", run.Calls);
        Assert.Equal(
            [
                "-t raw -A RIGGING-DIRECT-1000 -s 172.26.0.0/16 -d 172.26.0.0/16 -i br-+ -j RETURN",
                "-t raw -A RIGGING-DIRECT-1000 -s 172.26.0.0/16 -d 172.26.0.0/16 -i docker+ -j RETURN",
            ],
            run.Calls.Where(c => c.Contains("-d 172.26.0.0/16", StringComparison.Ordinal) && c.EndsWith("-j RETURN", StringComparison.Ordinal)));
        var rules = run.Calls.Where(c => c.StartsWith("-t raw -A ", StringComparison.Ordinal)).Select(c => c["-t raw ".Length..])
            .Prepend("-A PREROUTING -j RIGGING-DIRECT-1000").ToList();
        var reading = new FirewallEvidence.Reading(null, null, "b1", Now, rules, "b1");
        Assert.Equal(FirewallState.Verified, FirewallCheck.Check(FirewallPlanner.Build("24.0.2", Nas(), Pool), reading, Now).State);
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
    public void Dockers_bridge_options_are_read_by_their_own_names()
    {
        const string json = """
            [{"Name":"odd","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.30.0.0/16"}]},
              "Options":{"com.docker.network.bridge.name":"br-web","com.docker.network.bridge.enable_ip_masquerade":"false",
                         "com.docker.network.bridge.gateway_mode_ipv4":"nat","com.docker.network.bridge.host_binding_ipv4":"0.0.0.0"}}]
            """;

        var network = Assert.Single(System.Text.Json.JsonSerializer.Deserialize(json, DockerJson.Default.IReadOnlyListDockerNetwork)!);

        // Read by those names: masquerading off leaves the network out.
        Assert.Equal("br-web", network.Options?["com.docker.network.bridge.name"]);
        Assert.Equal("odd", Assert.Single(FirewallPlanner.Build("24.0.2", [network], Pool).LeftOut).Name);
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
    public void What_a_rule_would_break_is_left_out_and_said()
    {
        var plan = FirewallPlanner.Build("24.0.2",
        [
            Net("nomasq", "172.28.0.0/16", options: Options(masquerade: "false")),
            Net("routed", "172.29.0.0/16", options: Options(gatewayMode: "routed")),
            Net("lan", "192.168.5.0/24", "macvlan"),
            Net("app", "172.30.0.0/16"),
        ], Pool);

        Assert.Equal(["app"], plan.Bridges.Select(b => b.Name));
        Assert.Equal(["nomasq", "routed"], plan.LeftOut.Select(l => l.Name));
        Assert.Equal(Pool, plan.Pool);
    }

    [Fact]
    public void A_pool_something_else_uses_is_not_covered()
    {
        var plan = FirewallPlanner.Build("24.0.2", [Net("mine", "10.21.3.0/24")], Pool);

        Assert.Null(plan.Pool);
        Assert.Contains("mine", plan.PoolProblem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_pool_network_keeps_its_cover_when_the_pool_cannot_be_covered()
    {
        var mine = Net("rg-app", "10.21.3.0/24", options: Options(name: "rg-s3"));

        var whole = FirewallPlanner.Build("24.0.2", [mine], Pool);
        var broken = FirewallPlanner.Build("24.0.2", [mine, Net("other", "10.21.9.0/24")], Pool);

        Assert.Empty(whole.Bridges);
        Assert.Null(broken.Pool);
        Assert.Equal(["other", "rg-app"], broken.Bridges.Select(b => b.Name).Order(StringComparer.Ordinal));
        // One set up in a way the rule would cut off takes the pool's drop with it.
        var routed = Net("rg-app", "10.21.3.0/24", options: Options(name: "rg-s3", gatewayMode: "routed"));
        Assert.Null(FirewallPlanner.Build("24.0.2", [routed], Pool).Pool);
    }

    [Fact]
    public async Task A_network_from_an_earlier_range_does_not_stop_the_script()
    {
        var pool = IPNetwork.Parse("10.22.0.0/18");
        var plan = FirewallPlanner.Build("24.0.2", [Net("rg-app", "10.21.3.0/24", options: Options(name: "rg-s3"))], pool);

        var run = await ShellAsync(
            FirewallPlanner.Script(plan, "24.0.2", Now), addresses: $"{Addresses}\n9: rg-s3    inet 10.21.3.1/24 scope global rg-s3");

        Assert.True(run.Exit == 0, run.Error);
        Assert.Contains("-t raw -A RIGGING-DIRECT-1000 -d 10.21.3.0/24 -i rg-s3 -j RETURN", run.Calls);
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
    [InlineData("24.0.2", null, true)]
    [InlineData("27.5.1", null, true)]
    [InlineData("28.0.0", null, false)]
    [InlineData("29.1.3", "nat-unprotected", true)]
    [InlineData(null, null, true)]
    public void Only_a_host_that_leaves_direct_routes_open_needs_it(string? engine, string? mode, bool needed) =>
        Assert.Equal(needed, FirewallPlanner.Build(
            engine, [Net("app", "172.30.0.0/16", options: Options(gatewayMode: mode))], Pool).Needed);

    [Fact]
    public async Task The_report_of_the_rule_the_script_makes_is_verified_and_anything_less_is_not()
    {
        var plan = FirewallPlanner.Build("24.0.2", Nas(), Pool);
        var run = await ShellAsync(Script(Nas()));
        // What iptables -S then prints: the chain's rules as they were added, and the jump.
        var rules = run.Calls.Where(c => c.StartsWith("-t raw -A ", StringComparison.Ordinal)).Select(c => c["-t raw ".Length..])
            .Prepend("-A PREROUTING -j RIGGING-DIRECT-1000").Prepend("-P PREROUTING ACCEPT").ToList();

        FirewallState State(IReadOnlyList<string> seen, string boot = "b1", TimeSpan age = default, FirewallPlanner.Plan? against = null) =>
            FirewallCheck.Check(against ?? plan, new FirewallEvidence.Reading(null, null, boot, Now - age, seen, "b1"), Now).State;

        Assert.Equal(FirewallState.Verified, State(rules));
        Assert.Equal(FirewallState.Stale, State(rules, boot: "b0"));
        Assert.Equal(FirewallState.Stale, State(rules, age: TimeSpan.FromMinutes(11)));
        Assert.Equal(FirewallState.NotCovering, State([]));
        Assert.Equal(FirewallState.NotCovering, State([.. rules.Where(r => !r.EndsWith("172.26.0.0/16 -j DROP", StringComparison.Ordinal))]));
        Assert.Equal(FirewallState.NotCovering, State([.. rules, "-A RIGGING-DIRECT-1000 -i ovs_eth0 -j ACCEPT"]));
        Assert.Equal(FirewallState.NotCovering, State([.. rules, "-A RIGGING-DIRECT-1000 -d 172.26.0.0/16 -i ovs_eth0 -j RETURN"]));
        foreach (var other in (string[])["br-+", "docker+", "docker0"])
        {
            Assert.Equal(FirewallState.NotCovering,
                State([.. rules.Take(3), $"-A RIGGING-DIRECT-1000 -d 172.26.0.0/16 -i {other} -j RETURN", .. rules.Skip(3)]));
        }
        // Own traffic is only for a range that is one of this host's networks, or the pool.
        Assert.Equal(FirewallState.NotCovering,
            State([.. rules.Take(3), "-A RIGGING-DIRECT-1000 -s 0.0.0.0/0 -d 0.0.0.0/0 -i br-+ -j RETURN", .. rules.Skip(3)]));
        // A rule ahead of the jump could let packets past it.
        Assert.Equal(FirewallState.NotCovering, State([.. rules.Prepend("-A PREROUTING -j ACCEPT")]));
        // A network made since the script ran isn't covered, and the report says so.
        Assert.Equal(FirewallState.NotCovering,
            State(rules, against: FirewallPlanner.Build("24.0.2", [.. Nas(), Net("new_default", "172.27.0.0/16")], Pool)));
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
        string listing = "drwxr-xr-x 2 0 0 4096 Jan 1 00:00 .")
    {
        var folder = Directory.CreateTempSubdirectory("rigging-firewall-").FullName;
        try
        {
            void Put(string name, string text) => File.WriteAllText(Path.Combine(folder, name), text.ReplaceLineEndings("\n") + "\n");
            Put("rule.sh", script);
            Put("addresses", addresses);
            Put("routes", routes);
            Put("calls", "");
            Put("boot", "b1");
            Put("listing", listing);
            Put("run.sh", """
                id() { echo 0; }
                modprobe() { :; }
                insmod() { :; }
                ls() { cat ../listing; }
                date() { echo 1000; }
                ip() { case "$*" in "-4 -o addr show") cat addresses ;; "-4 route show table all") [ "$(cat routes)" != fail ] && cat routes ;; *) return 1 ;; esac; }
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
