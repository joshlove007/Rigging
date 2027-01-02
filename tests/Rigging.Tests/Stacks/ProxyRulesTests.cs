using System.Text.RegularExpressions;
using Rigging.Agent.Docker;
using Rigging.Contracts;
using Rigging.Tests.AgentInventory;

namespace Rigging.Tests.Stacks;

/// <summary>
/// One list of socket proxy rules (<see cref="SocketProxyRules"/>): what CI runs the real proxy with, what the commands
/// start and add, and everything the agent asks Docker for, so a new call can't ship with no rule for it.
/// </summary>
public sealed class ProxyRulesTests
{
    private static string[] Rules(string file) =>
        [.. File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "proxy-rules", file)).Where(l => l.StartsWith("-allow", StringComparison.Ordinal))];

    private static string Root()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        return root?.FullName ?? throw new InvalidOperationException("Rigging.slnx not found above the test folder.");
    }

    // As the proxy does: per method, each rule anchored, against the path without its query.
    private static bool Allows(IEnumerable<string> rules, HttpMethod method, string path) => rules.Any(rule =>
        rule.StartsWith($"-allow{method.Method}=", StringComparison.Ordinal)
        && Regex.IsMatch(path.Split('?')[0], $"^{rule[(rule.IndexOf('=', StringComparison.Ordinal) + 1)..]}$"));

    [Fact]
    public void CI_proves_the_same_rules_the_commands_use()
    {
        Assert.Equal(Rules("read.rules"), SocketProxyRules.Read);
        Assert.Equal(Rules("stage2.rules"), SocketProxyRules.Write);
        Assert.Equal(Rules("stage2.rules"), DockerWriteClient.ProxyLines.Select(l => l.TrimStart('-', ' ').Trim('\'')));
        Assert.Contains($"proxy_image='{SocketProxyRules.Image}'",
            File.ReadAllText(Path.Combine(Root(), "tests", "proxy-rules", "run.sh")), StringComparison.Ordinal);
    }

    [Fact]
    public void The_agents_compose_file_starts_the_proxy_with_the_read_rules()
    {
        var compose = File.ReadAllText(Path.Combine(Root(), "deploy", "agent.compose.yaml"));
        Assert.Contains($"image: {SocketProxyRules.Image}", compose, StringComparison.Ordinal);
        Assert.Equal(SocketProxyRules.Read,
            Regex.Matches(compose, @"^ +- '(-allow[^']+)'\r?$", RegexOptions.Multiline).Select(m => m.Groups[1].Value));
    }

    // Every path written in the agent, whichever branch asks for it.
    [Fact]
    public void Every_path_the_agents_reads_name_has_a_rule()
    {
        var sources = Directory.GetFiles(Path.Combine(Root(), "src", "Rigging.Agent"), "*.cs", SearchOption.AllDirectories)
            .Where(f => Path.GetFileName(f) != "DockerClient.cs").Select(File.ReadAllText).ToList();
        var calls = sources.Sum(s => Regex.Count(s, @"\bGetJsonAsync\("));
        var paths = sources.SelectMany(s => Regex.Matches(s, @"\bGetJsonAsync\(\$?""([^""]+)""").Select(m => m.Groups[1].Value)).ToList();

        // A path built some other way would slip past this: write it where it's asked for.
        Assert.Equal(calls, paths.Count);
        Assert.NotEmpty(paths);
        Assert.All(paths.Append("/_ping"), path =>
        {
            // Images and stats are only asked for by their full id.
            var filled = Regex.Replace(path, @"\{[^}]*\}", path.StartsWith("/images/", StringComparison.Ordinal) ? "sha256:" + new string('a', 64)
                : path.Contains("/stats", StringComparison.Ordinal) ? new string('a', 64) : "x");
            Assert.True(Allows(SocketProxyRules.Read, HttpMethod.Get, filled), $"No read rule lets GET {path} through.");
        });
    }

    [Fact]
    public async Task Every_call_an_inventory_makes_gets_through_the_read_rules()
    {
        var ct = TestContext.Current.CancellationToken;
        var (operations, docker) = Samples.Operations();
        using (operations)
        {
            await operations.HostFactsAsync(ct);
            await operations.InventoryListAsync(ct);
            await operations.InventoryGetAsync("sonarr", ct);
            await operations.WritableLayerAsync("sonarr", ct);
            await operations.ProjectNetworksAsync("arr", ct);
            await operations.AppStatsAsync(new AppStatsArgs(Container: "sonarr"), ct);
            await operations.DiskUsageAsync(false, ct);
        }

        Assert.Contains(docker.Requests, r => r.PathAndQuery.Contains("/stats?", StringComparison.Ordinal));

        Assert.All(docker.Requests, r => Assert.True(Allows(SocketProxyRules.Read, r.Method, r.PathAndQuery),
            $"No read rule lets {r.Method} {r.PathAndQuery} through."));
    }

    [Theory]
    [InlineData("/containers/sonarr/stats")]
    [InlineData("/containers/abc123abc123/stats")]
    [InlineData("/containers/{id}/top")]
    [InlineData("/containers/{id}/logs")]
    [InlineData("/containers/{id}/stats/more")]
    public void The_stats_rule_is_only_for_a_full_ids_stats(string path) =>
        Assert.False(Allows([SocketProxyRules.Stats], HttpMethod.Get, path.Replace("{id}", new string('a', 64), StringComparison.Ordinal)));

    [Fact]
    public void Every_write_the_agent_sends_needs_and_has_a_write_rule()
    {
        Assert.All(DockerWriteClient.Calls, call =>
        {
            var path = string.Format(System.Globalization.CultureInfo.InvariantCulture, call.Path, "abc");
            Assert.False(Allows(SocketProxyRules.Read, call.Method, path), call.Call);
            Assert.True(Allows(SocketProxyRules.Write, call.Method, path), call.Call);
        });
    }
}
