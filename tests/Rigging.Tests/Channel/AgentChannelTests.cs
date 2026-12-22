using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Channel;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;

namespace Rigging.Tests.Channel;

public sealed class AgentChannelTests
{
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);

    [Fact]
    public async Task A_paired_agent_connects_and_answers_read_calls()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, output) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();

        // Both sides show the same words.
        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync());
        Assert.Equal(host.Fingerprint, pairing.Fingerprint);
        Assert.Contains(host.Fingerprint, output, StringComparison.Ordinal);

        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);

        var facts = await connections.CallAsync<HostFacts>(pairing.HostId, AgentOps.HostFacts, null, cts.Token);
        var container = await connections.CallAsync<ContainerInfo?>(
            pairing.HostId, AgentOps.InventoryGet, new InventoryGetArgs("missing"), cts.Token);
        var refused = await Assert.ThrowsAsync<AgentCallException>(() =>
            connections.CallAsync<JsonElement>(pairing.HostId, "stack.remove", null, cts.Token));

        Assert.Equal("fake-docker 1.0", facts.DockerVersion);
        Assert.Null(container);
        Assert.Equal(ChannelErrors.OpNotAllowed, refused.Code);

        // The hello recorded the agent, and the refresh stored its inventory.
        await WaitUntilAsync(() => AgentTestHost.WithDbAsync(app, db => db.Inventories.AnyAsync()), cts.Token);
        host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync());
        Assert.NotNull(host.LastSeenAt);
        Assert.Equal(AgentVersionForTests, host.AgentVersion);
        var record = await AgentTestHost.WithDbAsync(app, db => db.Inventories.SingleAsync());
        Assert.Contains("\"name\":\"sonarr\"", record.SnapshotJson, StringComparison.Ordinal);

        connections.Disconnect(pairing.HostId);
        Assert.True(await session.WaitAsync(cts.Token));
    }

    [Fact]
    public async Task The_agent_refuses_operations_outside_the_read_only_set()
    {
        using var controlPlane = SigningKey.Create();
        using var agentKey = SigningKey.Create();
        Assert.True(PeerKey.TryImport(controlPlane.PublicKey, out var peer));
        using (peer)
        {
            var pairing = new PairingInfo("host1", controlPlane.PublicKey, "http://localhost", "", DateTimeOffset.UtcNow);
            var fake = new FakeOperations();
            var channel = new AgentChannel(pairing, agentKey, peer!, fake, TimeProvider.System, TextWriter.Null);

            foreach (var op in new[] { "stack.remove", "docker.exec", "HOST.FACTS" })
            {
                var request = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r1", op,
                    JsonSerializer.SerializeToElement(new { }), DateTimeOffset.UtcNow);
                var response = ChannelMessages.ReadBody<ChannelResponse>((await channel.HandleAsync(request, CancellationToken.None)).Body);

                Assert.False(response!.Ok);
                Assert.Equal(ChannelErrors.OpNotAllowed, response.Error);
            }

            var badArgs = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r2", AgentOps.CertStatus,
                JsonSerializer.SerializeToElement(new { host = "example.com", port = 70000 }), DateTimeOffset.UtcNow);
            var badArgsResponse = ChannelMessages.ReadBody<ChannelResponse>((await channel.HandleAsync(badArgs, CancellationToken.None)).Body);
            Assert.Equal(ChannelErrors.BadArgs, badArgsResponse!.Error);
            Assert.Equal(0, fake.Calls);
        }
    }

    [Fact]
    public async Task A_removed_host_is_disconnected_and_cannot_connect_again()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);

        var removed = await AgentTestHost.WithDbAsync(app, db =>
            app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, pairing.HostId, cts.Token));

        Assert.True(removed);
        Assert.True(await session.WaitAsync(cts.Token));
        Assert.False(connections.IsConnected(pairing.HostId));
        Assert.False(await channel.RunOnceAsync(Connect(app), cts.Token));
        Assert.False(connections.IsConnected(pairing.HostId));
        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => app.Services.GetRequiredService<Hosts>().ListAsync(db, cts.Token)));
    }

    private static readonly string AgentVersionForTests =
        typeof(AgentChannel).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    private static async Task<(AgentChannel Channel, PairingInfo Pairing, string Output)> PairAgentAsync(
        WebApplicationFactory<Program> app, RiggingFactory factory, CancellationToken ct)
    {
        var code = await AgentTestHost.NewCodeAsync(app);
        var state = new AgentState(Path.Combine(factory.DataPath, "agent-state"));
        using var output = new StringWriter();
        var exit = await AgentPairing.PairAsync(
            app.CreateClient(), new Uri("http://localhost"), code.Code, state, TimeProvider.System, output, ct);
        Assert.Equal(0, exit);

        var pairing = state.ReadPairing()!;
        Assert.True(File.Exists(state.PairingJournalPath));
        if (!OperatingSystem.IsWindows())
        {
            var ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            Assert.Equal(ownerOnly, File.GetUnixFileMode(state.SigningKeyPath));
            Assert.Equal(ownerOnly, File.GetUnixFileMode(state.PairingPath));
            Assert.Equal(ownerOnly, File.GetUnixFileMode(Path.Combine(factory.DataPath, "keys", "control-plane.key")));
        }
        Assert.True(PeerKey.TryImport(pairing.ControlPlaneKey, out var controlPlane));
        var channel = new AgentChannel(pairing, state.LoadSigningKey(), controlPlane!, new FakeOperations(), TimeProvider.System, TextWriter.Null);
        return (channel, pairing, output.ToString());
    }

    private static Func<Uri, CancellationToken, Task<System.Net.WebSockets.WebSocket>> Connect(WebApplicationFactory<Program> app)
    {
        var client = app.Server.CreateWebSocketClient();
        return (uri, ct) => client.ConnectAsync(uri, ct);
    }

    private static Task WaitUntilAsync(Func<bool> condition, CancellationToken ct) =>
        WaitUntilAsync(() => Task.FromResult(condition()), ct);

    private static async Task WaitUntilAsync(Func<Task<bool>> condition, CancellationToken ct)
    {
        while (!await condition())
        {
            await Task.Delay(20, ct);
        }
    }

    private sealed class FakeOperations : IAgentOperations
    {
        public int Calls { get; private set; }

        public Task<HostFacts> HostFactsAsync(CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new HostFacts("0.1.0", "Linux", "x64", "fake-docker 1.0", null, 1000, DateTimeOffset.UtcNow));
        }

        public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct)
        {
            Calls++;
            var sonarr = new ContainerInfo(
                "abc", "sonarr", ContainerState.Running, HealthState.Healthy, "unless-stopped", DateTimeOffset.UnixEpoch,
                new ImageInfo("lscr.io/linuxserver/sonarr:latest", null), null, [], [], [], [],
                new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []));
            return Task.FromResult(new InventorySnapshot(DateTimeOffset.UtcNow, [sonarr]));
        }

        public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult<ContainerInfo?>(null);
        }

        public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new CertificateStatus(host, port, false, null, [], null, false, null));
        }
    }
}
