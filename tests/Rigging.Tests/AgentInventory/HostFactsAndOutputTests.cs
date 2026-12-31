using System.Text.Json;
using Rigging.Agent;
using Rigging.Contracts;

namespace Rigging.Tests.AgentInventory;

public sealed class HostFactsAndOutputTests
{
    [Fact]
    public async Task Host_facts_come_from_the_daemon_not_the_agents_container()
    {
        var (operations, _) = Samples.Operations();
        using (operations)
        {
            var facts = await operations.HostFactsAsync(TestContext.Current.CancellationToken);

            Assert.Equal("Ubuntu 24.04.1 LTS", facts.OperatingSystem);
            Assert.Equal("x86_64", facts.Architecture);
            Assert.Equal("27.4.0", facts.DockerVersion);
            Assert.DoesNotContain("CANARY", JsonSerializer.Serialize(facts, RiggingJson.Options), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task The_inventory_table_replaces_terminal_control_characters()
    {
        var snapshot = new InventorySnapshot(DateTimeOffset.UnixEpoch,
        [
            Container("a", "evil\u001b[31mred", "example/app:1\u001b]0;pwned\u0007"),
            Container("b", "two\nlines", "example/app:1"),
            Container("c", "Monitor\u202Egnp.exe", "example/\u2066app\u2069:1"),
        ]);
        using var output = new StringWriter();

        var exit = await ReadCommands.InventoryAsync(new FixedOperations(snapshot), json: false, output, TestContext.Current.CancellationToken);

        var text = output.ToString();
        var lines = text.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(0, exit);
        Assert.Equal(4, lines.Length);
        Assert.All(text.Replace(Environment.NewLine, "", StringComparison.Ordinal), c => Assert.False(char.IsControl(c), $"control character U+{(int)c:X4}"));
        Assert.DoesNotContain('\u202E', text);
        Assert.DoesNotContain('\u2066', text);
        Assert.Contains("evil?[31mred", text, StringComparison.Ordinal);
        Assert.Contains("two?lines", text, StringComparison.Ordinal);
        Assert.Contains("Monitor?gnp.exe", text, StringComparison.Ordinal);
        Assert.Contains("example/app:1?]0;pwned?", text, StringComparison.Ordinal);
    }

    private static ContainerInfo Container(string id, string name, string image) => new(
        id, name, ContainerState.Running, HealthState.None, "no", DateTimeOffset.UnixEpoch,
        new ImageInfo(image, null), null, [], [], [], [], new Dictionary<string, string>(),
        new RiskFlags(false, false, false, false, false, []));

    private sealed class FixedOperations(InventorySnapshot snapshot) : IAgentOperations
    {
        public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct) => Task.FromResult(snapshot);

        public Task<HostFacts> HostFactsAsync(CancellationToken ct) => throw new NotSupportedException();

        public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct) => throw new NotSupportedException();

        public Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct) => throw new NotSupportedException();

        public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) => throw new NotSupportedException();
    }
}
