using System.Text.Json;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Channel;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Status;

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
    public async Task Rigging_knows_how_far_off_a_hosts_clock_is_even_when_it_refuses_it()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var (good, goodPairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var (ahead, aheadPairing, _) = await PairAgentAsync(app, factory, cts.Token, hostName: "pc",
            agentTime: new OffsetTime(TimeSpan.FromMinutes(3)));

        var session = good.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(goodPairing.HostId), cts.Token);
        await ahead.RunOnceAsync(Connect(app), cts.Token);

        Assert.True(connections.Clock(goodPairing.HostId)!.Offset.Duration() < TimeSpan.FromSeconds(10));
        Assert.False(connections.IsConnected(aheadPairing.HostId));
        var offset = connections.Clock(aheadPairing.HostId)!.Offset;
        Assert.InRange(offset, TimeSpan.FromMinutes(3) - TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(3) + TimeSpan.FromSeconds(10));
        connections.Disconnect(goodPairing.HostId);
        await session.WaitAsync(cts.Token);
    }

    [Fact]
    public async Task An_old_or_refused_message_never_moves_the_clock_reading_over_an_accepted_one()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var (good, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var session = good.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var minutes = (int m) => now + (long)TimeSpan.FromMinutes(m).TotalMilliseconds;

        // Connected: a refused message (someone resending an old hello, say) says nothing about the clock.
        connections.NoteClock(pairing.HostId, minutes(-5), accepted: false);
        Assert.True(connections.Clock(pairing.HostId)!.Offset.Duration() < TimeSpan.FromSeconds(10));

        connections.Disconnect(pairing.HostId);
        await session.WaitAsync(cts.Token);
        // Gone, but sent before the last accepted message: an old one resent.
        connections.NoteClock(pairing.HostId, minutes(-5), accepted: false);
        Assert.True(connections.Clock(pairing.HostId)!.Offset.Duration() < TimeSpan.FromSeconds(10));

        // Gone, and sent after it: the host's clock really is off, and that's why it can't connect.
        connections.NoteClock(pairing.HostId, minutes(4), accepted: false);
        Assert.InRange(connections.Clock(pairing.HostId)!.Offset, TimeSpan.FromMinutes(4) - TimeSpan.FromSeconds(10), TimeSpan.FromMinutes(4) + TimeSpan.FromSeconds(10));
    }

    private sealed class OffsetTime(TimeSpan offset) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + offset;
    }

    [Fact]
    public async Task Pairing_the_first_inventory_and_removal_show_in_the_status_report_at_once()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        // Well under StatusService.Interval: without the changes marking the report stale, it would still be cached.
        using var cts = new CancellationTokenSource(Patience);
        var status = app.Services.GetRequiredService<StatusService>();
        Assert.Equal(0, (await status.GetAsync(cts.Token)).HostCount);

        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var paired = await status.GetAsync(cts.Token);
        Assert.Equal(1, paired.HostCount);
        Assert.Empty(paired.Apps);

        // Connecting makes one report (no inventory yet, perhaps); the first stored inventory makes the next.
        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(async () => (await status.GetAsync(cts.Token)).Apps.Any(a => a.HostName == "nas"), cts.Token);

        Assert.True(await AgentTestHost.WithDbAsync(app,
            db => app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, pairing.HostId, null, cts.Token)));
        var removed = await status.GetAsync(cts.Token);
        Assert.Equal(0, removed.HostCount);
        Assert.Empty(removed.Apps);
        Assert.True(await session.WaitAsync(cts.Token));
    }

    [Fact]
    public async Task Cert_issue_is_answered_once_the_ACME_client_is_wired_and_refused_before()
    {
        using var controlPlane = SigningKey.Create();
        using var agentKey = SigningKey.Create();
        Assert.True(PeerKey.TryImport(controlPlane.PublicKey, out var peer));
        using (peer)
        using (var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
        {
            var pairing = new PairingInfo("host1", controlPlane.PublicKey, "http://localhost", "", DateTimeOffset.UtcNow);
            var csr = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=example.com", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
            var san = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
            san.AddDnsName("example.com");
            csr.CertificateExtensions.Add(san.Build());
            var args = JsonSerializer.SerializeToElement(
                new CertIssueArgs(Convert.ToBase64String(csr.CreateSigningRequest()), ["example.com"], CertIssueArgs.Dns01, "example.com"), RiggingJson.Options);

            async Task<ChannelResponse> AskAsync(AgentChannel channel) =>
                ChannelMessages.ReadBody<ChannelResponse>((await channel.HandleAsync(
                    ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r1", AgentOps.CertIssue, args, DateTimeOffset.UtcNow),
                    CancellationToken.None)).Body)!;

            var before = await AskAsync(new AgentChannel(pairing, agentKey, peer!, new FakeOperations(), TimeProvider.System, TextWriter.Null));
            Assert.Equal(ChannelErrors.OpNotAllowed, before.Error);

            var issuer = new Rigging.Agent.Acme.CertIssueOperation(new OkIssuer(), (_, _) => new NoSolver(), Rigging.Agent.Acme.AcmeDirectories.LetsEncryptStaging);
            var after = await AskAsync(new AgentChannel(pairing, agentKey, peer!, new FakeOperations(), TimeProvider.System, TextWriter.Null) { Certs = issuer });

            Assert.True(after.Ok, after.Error);
            Assert.True(ChannelMessages.ReadBody<CertIssueResult>(after.Result!.Value)!.Ok);
        }
    }

    [Theory]
    [InlineData(null, AgentOps.CertIssue, CertIssueCodes.NamesMismatch)]
    [InlineData(null, AgentOps.CertIssueTest, CertIssueCodes.NamesMismatch)]
    [InlineData("staging", AgentOps.CertIssueTest, CertIssueCodes.NamesMismatch)]
    [InlineData("staging", AgentOps.CertIssue, CertIssueCodes.OldStagingSetting)]
    public async Task The_run_command_wires_cert_issue_into_the_agent(string? oldSetting, string op, string code)
    {
        // Built the way `run` builds it (ChannelCommands.CertIssueFor), not by hand.
        var state = Directory.CreateTempSubdirectory("rigging-agent-").FullName;
        try
        {
            string? Environment(string name) => name == "RIGGING_ACME_DIRECTORY" ? oldSetting : null;
            var secrets = new Rigging.Agent.Secrets.SecretStore(state, TimeProvider.System);
            var settings = new Rigging.Agent.Settings.AgentSettings(state, Environment, secrets);
            using var dns = new Rigging.Agent.Dns.DnsRecords(settings, state, Rigging.Agent.Dns.DnsRecords.CreateHandler(), TimeProvider.System);
            var (certs, handler) = Rigging.Agent.Channel.ChannelCommands.CertIssueFor(secrets, dns, Environment, TextWriter.Null);
            using var acmeHttp = handler;
            Assert.Equal(new Uri("https://acme-v02.api.letsencrypt.org/directory"), certs.Directory);
            Assert.Equal(new Uri("https://acme-staging-v02.api.letsencrypt.org/directory"), certs.StagingDirectory);

            using var controlPlane = SigningKey.Create();
            using var agentKey = SigningKey.Create();
            Assert.True(PeerKey.TryImport(controlPlane.PublicKey, out var peer));
            using (peer)
            using (var key = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256))
            {
                var pairing = new PairingInfo("host1", controlPlane.PublicKey, "http://localhost", "", DateTimeOffset.UtcNow);
                var csr = new System.Security.Cryptography.X509Certificates.CertificateRequest("CN=example.com", key, System.Security.Cryptography.HashAlgorithmName.SHA256);
                var san = new System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder();
                san.AddDnsName("example.com");
                csr.CertificateExtensions.Add(san.Build());
                // Names the CSR doesn't list: the agent refuses with its own code before any network call.
                var args = JsonSerializer.SerializeToElement(
                    new CertIssueArgs(Convert.ToBase64String(csr.CreateSigningRequest()), ["other.example.com"]), RiggingJson.Options);
                var channel = new AgentChannel(pairing, agentKey, peer!, new FakeOperations(), TimeProvider.System, TextWriter.Null) { Certs = certs };
                var response = ChannelMessages.ReadBody<ChannelResponse>((await channel.HandleAsync(
                    ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r1", op, args, DateTimeOffset.UtcNow),
                    CancellationToken.None)).Body)!;

                Assert.True(response.Ok, response.Error);
                Assert.Equal(code, ChannelMessages.ReadBody<CertIssueResult>(response.Result!.Value)!.Code);
            }
        }
        finally
        {
            Directory.Delete(state, recursive: true);
        }

        // And `run` hands that operation to its channel.
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        var source = await File.ReadAllTextAsync(Path.Combine(root!.FullName, "src", "Rigging.Agent", "Channel", "ChannelCommands.cs"), CancellationToken.None);
        Assert.Contains("CertIssueFor(secrets, dns, Environment.GetEnvironmentVariable, Console.Out)", source, StringComparison.Ordinal);
        Assert.Contains("Certs = certs,", source, StringComparison.Ordinal);
    }

    private sealed class OkIssuer : Rigging.Agent.Acme.IAcmeIssuer
    {
        public Task<Rigging.Agent.Acme.AcmeResult> IssueAsync(Rigging.Agent.Acme.AcmeOrder order, Rigging.Agent.Acme.IDnsChallengeSolver dns, CancellationToken ct) =>
            Task.FromResult(new Rigging.Agent.Acme.AcmeResult(true, "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", DateTimeOffset.UtcNow.AddDays(90), null, null));
    }

    private sealed class NoSolver : Rigging.Agent.Acme.IDnsChallengeSolver
    {
        public Task<IAsyncDisposable> PresentAsync(string name, string txtValue, CancellationToken ct) => throw new NotSupportedException();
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

            foreach (var (host, port) in new[] { ("example.com", 70000), ("bad/host", 443), ("", 443), ("a b", 443) })
            {
                var badArgs = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r2", AgentOps.CertStatus,
                    JsonSerializer.SerializeToElement(new { host, port }), DateTimeOffset.UtcNow);
                var badArgsResponse = ChannelMessages.ReadBody<ChannelResponse>((await channel.HandleAsync(badArgs, CancellationToken.None)).Body);
                Assert.Equal(ChannelErrors.BadArgs, badArgsResponse!.Error);
            }

            Assert.Equal(0, fake.Calls);

            // probe.http takes containers, ports and paths: never an address or a URL.
            var probing = new AgentChannel(pairing, agentKey, peer!, fake, TimeProvider.System, TextWriter.Null)
            {
                Http = new Rigging.Agent.Health.HttpProbe(() => fake, () => []),
            };
            object[] bad =
            [
                new { },
                new { targets = Array.Empty<object>() },
                new { targets = new object?[] { null } },
                new { targets = new[] { new { container = "abc", port = 0, path = "/" } } },
                new { targets = new[] { new { container = "", port = 80, path = "/" } } },
                new { targets = new[] { new { container = "abc", port = 80, path = "http://example.com/" } } },
                new { targets = new[] { new { container = "abc", port = 80, path = "//example.com/" } } },
                new { targets = Enumerable.Repeat(new { container = "abc", port = 80, path = "/" }, ProbeHttpArgs.MaxTargets + 1) },
            ];
            foreach (var args in bad)
            {
                var request = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r3", AgentOps.ProbeHttp,
                    JsonSerializer.SerializeToElement(args), DateTimeOffset.UtcNow);
                var response = ChannelMessages.ReadBody<ChannelResponse>((await probing.HandleAsync(request, CancellationToken.None)).Body);
                Assert.Equal(ChannelErrors.BadArgs, response!.Error);
            }

            // A good one comes back as the control plane reads it.
            var wanted = new HttpProbeTarget("abc", 80, "/health");
            var good = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r4", AgentOps.ProbeHttp,
                JsonSerializer.SerializeToElement(new ProbeHttpArgs([wanted]), RiggingJson.Options), DateTimeOffset.UtcNow);
            var answered = ChannelMessages.ReadBody<ChannelResponse>((await probing.HandleAsync(good, CancellationToken.None)).Body);
            var report = answered!.Result!.Value.Deserialize<HttpProbeReport>(RiggingJson.Options);
            Assert.Equal(new HttpProbeAnswer(wanted, HttpProbeOutcome.NotPublished), Assert.Single(report!.Answers));
        }
    }

    [Fact]
    public async Task A_dropped_connection_does_not_wait_for_slow_operations()
    {
        using var cts = new CancellationTokenSource(Patience);
        using var controlPlane = SigningKey.Create();
        using var agentKey = SigningKey.Create();
        Assert.True(PeerKey.TryImport(controlPlane.PublicKey, out var peer));
        using (peer)
        {
            var pairing = new PairingInfo("host1", controlPlane.PublicKey, "http://localhost", "", DateTimeOffset.UtcNow);
            var slow = new FakeOperations { Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
            var agent = new AgentChannel(pairing, agentKey, peer!, slow, TimeProvider.System, TextWriter.Null);
            var hello = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Hello, "h", null,
                new Dictionary<string, string>(), DateTimeOffset.UtcNow);
            var request = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, "r1", AgentOps.HostFacts,
                new Dictionary<string, string>(), DateTimeOffset.UtcNow);
            var socket = new ScriptedWebSocket(
                System.Text.Encoding.UTF8.GetString(ChannelMessages.Serialize(hello)),
                System.Text.Encoding.UTF8.GetString(ChannelMessages.Serialize(request)));

            var session = agent.RunOnceAsync((_, _) => Task.FromResult<System.Net.WebSockets.WebSocket>(socket), cts.Token);
            await slow.Entered.Task.WaitAsync(cts.Token);
            socket.Hangup();

            // The op never finishes on its own; the session must cancel it rather than wait.
            Assert.True(await session.WaitAsync(cts.Token));
        }
    }

    [Fact]
    public async Task A_cancel_from_the_control_plane_stops_that_request_without_an_answer()
    {
        using var cts = new CancellationTokenSource(Patience);
        var (agent, socket, slow, controlPlane, disposables) = ScriptedAgent(
            frames: cp => [Request(cp, "r1"), Event(cp, "r1", ChannelEvents.Cancel)]);
        using (disposables)
        {
            var session = agent.RunOnceAsync((_, _) => Task.FromResult<System.Net.WebSockets.WebSocket>(socket), cts.Token);

            await slow.Cancelled.Task.WaitAsync(cts.Token);
            socket.Hangup();
            Assert.True(await session.WaitAsync(cts.Token));
            Assert.Single(socket.Sent);
        }
    }

    [Fact]
    public async Task Requests_beyond_the_cap_are_answered_busy()
    {
        using var cts = new CancellationTokenSource(Patience);
        var ids = Enumerable.Range(1, AgentChannel.MaxConcurrentRequests + 1).Select(i => $"r{i}").ToList();
        var (agent, socket, _, _, disposables) = ScriptedAgent(frames: cp => [.. ids.Select(id => Request(cp, id))]);
        using (disposables)
        {
            var session = agent.RunOnceAsync((_, _) => Task.FromResult<System.Net.WebSockets.WebSocket>(socket), cts.Token);
            while (socket.Sent.Count < 2)
            {
                await Task.Delay(10, cts.Token);
            }

            var busy = ChannelMessages.TryParse(System.Text.Encoding.UTF8.GetBytes(socket.Sent[1]))!;
            Assert.Equal(ids[^1], busy.Id);
            Assert.Equal(ChannelErrors.Busy, ChannelMessages.ReadBody<ChannelResponse>(busy.Body)!.Error);
            socket.Hangup();
            Assert.True(await session.WaitAsync(cts.Token));
        }
    }

    [Fact]
    public async Task The_control_plane_cancels_a_request_it_gave_up_on()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory).WithWebHostBuilder(b => b.UseSetting("Rigging:Agents:CallTimeout", "00:00:03"));
        using var cts = new CancellationTokenSource(Patience);
        var slow = new FakeOperations { Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token, operations: slow);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);

        var timedOut = await Assert.ThrowsAsync<AgentCallException>(
            () => connections.CallAsync<HostFacts>(pairing.HostId, AgentOps.HostFacts, null, cts.Token));

        Assert.Equal(ChannelErrors.Timeout, timedOut.Code);
        await slow.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(10), cts.Token);
        connections.Disconnect(pairing.HostId);
        await session.WaitAsync(cts.Token);
    }

    [Fact]
    public async Task A_connect_that_never_completes_times_out_and_is_retried()
    {
        using var cts = new CancellationTokenSource(Patience);
        var (agent, _, _, _, disposables) = ScriptedAgent(frames: _ => [], connectTimeout: TimeSpan.FromMilliseconds(200));
        using (disposables)
        {
            var attempts = 0;
            async Task<System.Net.WebSockets.WebSocket> Stall(Uri uri, CancellationToken ct)
            {
                Interlocked.Increment(ref attempts);
                await Task.Delay(Timeout.Infinite, ct);
                throw new InvalidOperationException("unreachable");
            }

            await Assert.ThrowsAsync<TimeoutException>(() => agent.RunOnceAsync(Stall, cts.Token));

            using var stop = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            var running = agent.RunAsync(Stall, stop.Token);
            await WaitUntilAsync(() => Volatile.Read(ref attempts) >= 3, cts.Token);
            await stop.CancelAsync();
            await running.WaitAsync(cts.Token);
        }
    }

    [Fact]
    public async Task A_busy_database_ends_the_handshake_and_frees_its_slot()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory).WithWebHostBuilder(b => b.UseSetting("Rigging:Agents:HandshakeTimeout", "00:00:02"));
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();

        // Another writer holds the database: the hello's writes can't go through.
        await using (var writer = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(factory.DataPath, "rigging.db")}"))
        {
            await writer.OpenAsync(cts.Token);
            await using (var begin = writer.CreateCommand())
            {
                begin.CommandText = "BEGIN IMMEDIATE";
                await begin.ExecuteNonQueryAsync(cts.Token);
            }

            var started = System.Diagnostics.Stopwatch.StartNew();
            Assert.False(await channel.RunOnceAsync(Connect(app), cts.Token));
            Assert.True(started.Elapsed < TimeSpan.FromSeconds(10), $"The handshake took {started.Elapsed}.");
            Assert.Equal(0, connections.PendingHandshakes);
            Assert.False(connections.IsConnected(pairing.HostId));
        }

        // Once the database is free again the agent gets in. The handshake is kept short here, so a loaded machine may
        // need more than one try.
        Task<bool> session;
        do
        {
            session = channel.RunOnceAsync(Connect(app), cts.Token);
            await WaitUntilAsync(() => connections.IsConnected(pairing.HostId) || session.IsCompleted, cts.Token);
        }
        while (!connections.IsConnected(pairing.HostId));

        connections.Disconnect(pairing.HostId);
        await session.WaitAsync(cts.Token);
    }

    [Fact]
    public async Task A_late_hello_leaves_the_database_only_what_is_left_of_the_handshake()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory).WithWebHostBuilder(b =>
        {
            b.UseSetting("Rigging:Agents:HandshakeTimeout", "00:00:10");
            b.UseSetting("Rigging:Agents:HelloTimeout", "00:00:09");
        });
        using var cts = new CancellationTokenSource(Patience);
        var (_, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        using var agentKey = new AgentState(Path.Combine(factory.DataPath, "agent-state-nas")).LoadSigningKey();
        var connections = app.Services.GetRequiredService<AgentConnections>();

        await using var writer = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={Path.Combine(factory.DataPath, "rigging.db")}");
        await writer.OpenAsync(cts.Token);
        await using (var begin = writer.CreateCommand())
        {
            begin.CommandText = "BEGIN IMMEDIATE";
            await begin.ExecuteNonQueryAsync(cts.Token);
        }

        // The hello comes 5 s into a 10 s handshake, and the database is busy: only the 5 s left may go to waiting on it.
        // A fresh wait would end at 15 s at the soonest. The gaps leave a loaded machine a few seconds either way.
        var started = System.Diagnostics.Stopwatch.StartNew();
        using var socket = await app.Server.CreateWebSocketClient().ConnectAsync(new Uri("ws://localhost/agent/v1"), cts.Token);
        await Task.Delay(TimeSpan.FromSeconds(5), cts.Token);
        var hello = ChannelMessages.Create(agentKey, pairing.HostId, ChannelKinds.Hello, "h", null,
            new AgentHello("0.1.0"), DateTimeOffset.UtcNow);
        await socket.SendAsync(ChannelMessages.Serialize(hello), System.Net.WebSockets.WebSocketMessageType.Text, true, cts.Token);
        try
        {
            Assert.Null(await ChannelSocket.ReceiveAsync(socket, 64 * 1024, cts.Token));
        }
        catch (IOException)
        {
            // Aborted rather than closed: just as refused.
        }

        Assert.True(started.Elapsed < TimeSpan.FromSeconds(14), $"The handshake held its slot for {started.Elapsed}.");
        Assert.Equal(0, connections.PendingHandshakes);
        Assert.False(connections.IsConnected(pairing.HostId));
    }

    [Fact]
    public async Task A_last_write_that_finishes_after_the_deadline_fails_the_handshake()
    {
        // The handshake deadline reads the clock's timestamp; this clock jumps past the whole budget the moment the
        // handshake's last write (the AgentVersion update) has run, as if that write had finished late.
        await using var factory = new RiggingFactory();
        var clock = new SteppingTime();
        var app = AgentTestHost.Create(factory, clock).WithWebHostBuilder(b => b.ConfigureTestServices(services =>
            services.ConfigureDbContext<Rigging.Web.Data.RiggingDb>(o => o.AddInterceptors(
                new AfterCommand("SET \"AgentVersion\"", () => clock.Advance(TimeSpan.FromSeconds(11)))))));
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();

        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await Task.WhenAny(session, WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token));

        Assert.False(connections.IsConnected(pairing.HostId));
        Assert.False(await session.WaitAsync(cts.Token));
        Assert.Equal(0, connections.PendingHandshakes);
        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(cts.Token));
        // Pairing already sets AgentVersion, so prove the late write ran: the interceptor moved the clock, and the
        // handshake's earlier LastSeenAt write (which pairing never makes) landed.
        Assert.Equal(TimeSpan.FromSeconds(11), clock.Advanced);
        Assert.NotNull(host.LastSeenAt);
    }

    /// <summary>A clock whose timestamp can be moved forward; the wall-clock time stays real.</summary>
    private sealed class SteppingTime : TimeProvider
    {
        private long _offset;

        public TimeSpan Advanced => TimeSpan.FromSeconds((double)Interlocked.Read(ref _offset) / TimestampFrequency);

        public override long GetTimestamp() => base.GetTimestamp() + Interlocked.Read(ref _offset);

        public void Advance(TimeSpan by) => Interlocked.Add(ref _offset, (long)(by.TotalSeconds * TimestampFrequency));
    }

    /// <summary>Runs an action once, after the first non-query command whose SQL contains a marker.</summary>
    private sealed class AfterCommand(string marker, Action action) : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
    {
        private int _done;

        public override ValueTask<int> NonQueryExecutedAsync(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandExecutedEventData eventData,
            int result, CancellationToken cancellationToken = default)
        {
            Run(command);
            return base.NonQueryExecutedAsync(command, eventData, result, cancellationToken);
        }

        public override int NonQueryExecuted(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandExecutedEventData eventData, int result)
        {
            Run(command);
            return base.NonQueryExecuted(command, eventData, result);
        }

        private void Run(System.Data.Common.DbCommand command)
        {
            if (command.CommandText.Contains(marker, StringComparison.Ordinal) && Interlocked.Exchange(ref _done, 1) == 0)
            {
                action();
            }
        }
    }
    private static ChannelEnvelope Request(SigningKey controlPlane, string id) =>
        ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Request, id, AgentOps.HostFacts,
            new Dictionary<string, string>(), DateTimeOffset.UtcNow);

    private static ChannelEnvelope Event(SigningKey controlPlane, string id, string op) =>
        ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Event, id, op, new Dictionary<string, string>(), DateTimeOffset.UtcNow);

    /// <summary>An agent for "host1" talking to a scripted control plane: its hello, then <paramref name="frames"/>.</summary>
    private static (AgentChannel Agent, ScriptedWebSocket Socket, FakeOperations Operations, SigningKey ControlPlane, IDisposable Disposables)
        ScriptedAgent(Func<SigningKey, ChannelEnvelope[]> frames, TimeSpan? connectTimeout = null)
    {
        var controlPlane = SigningKey.Create();
        var agentKey = SigningKey.Create();
        Assert.True(PeerKey.TryImport(controlPlane.PublicKey, out var peer));
        var pairing = new PairingInfo("host1", controlPlane.PublicKey, "http://localhost", "", DateTimeOffset.UtcNow);
        var operations = new FakeOperations { Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var agent = new AgentChannel(pairing, agentKey, peer!, operations, TimeProvider.System, TextWriter.Null)
        {
            ConnectTimeout = connectTimeout ?? TimeSpan.FromSeconds(15),
        };
        var hello = ChannelMessages.Create(controlPlane, "host1", ChannelKinds.Hello, "h", null,
            new Dictionary<string, string>(), DateTimeOffset.UtcNow);
        var socket = new ScriptedWebSocket(
            [.. new[] { hello }.Concat(frames(controlPlane)).Select(m => System.Text.Encoding.UTF8.GetString(ChannelMessages.Serialize(m)))]);
        return (agent, socket, operations, controlPlane, new Disposables(controlPlane, agentKey, peer!));
    }

    private sealed class Disposables(params IDisposable[] items) : IDisposable
    {
        public void Dispose()
        {
            foreach (var item in items)
            {
                item.Dispose();
            }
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
            app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, pairing.HostId, null, cts.Token));

        Assert.True(removed);
        Assert.True(await session.WaitAsync(cts.Token));
        Assert.False(connections.IsConnected(pairing.HostId));
        Assert.False(await channel.RunOnceAsync(Connect(app), cts.Token));
        Assert.False(connections.IsConnected(pairing.HostId));
        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => app.Services.GetRequiredService<Hosts>().ListAsync(db, cts.Token)));
    }

    [Fact]
    public async Task A_hello_verified_with_a_replaced_key_is_not_registered()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        using var cts = new CancellationTokenSource(Patience);
        using var agent = SigningKey.Create();
        Assert.True(PeerKey.TryImport(agent.PublicKey, out var peer));
        using (peer)
        {
            // A re-pair lands between the hello's key lookup and its registration.
            connections.Repin("h1", "new-key");
            Assert.False(await connections.RunAsync("h1", "old-key", new ScriptedWebSocket(), peer!, cts.Token));
            Assert.False(connections.IsConnected("h1"));

            // The current key registers; removing the host drops it and refuses it from then on.
            var session = connections.RunAsync("h1", "new-key", new ScriptedWebSocket(), peer!, cts.Token);
            await WaitUntilAsync(() => connections.IsConnected("h1"), cts.Token);
            connections.Revoke("h1");
            Assert.True(await session.WaitAsync(cts.Token));
            Assert.False(connections.IsConnected("h1"));
            Assert.False(await connections.RunAsync("h1", "new-key", new ScriptedWebSocket(), peer!, cts.Token));
        }
    }

    [Fact]
    public async Task A_re_pair_drops_a_connection_made_with_the_old_key()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);

        using var repaired = await AgentTestHost.PairAsync(
            app.CreateClient(), AgentTestHost.NewRequest((await AgentTestHost.NewCodeAsync(app)).Code) with { AgentVersion = "9.9.9" });

        Assert.True(await session.WaitAsync(cts.Token));
        Assert.False(connections.IsConnected(pairing.HostId));
        Assert.False(await channel.RunOnceAsync(Connect(app), cts.Token));
        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync());
        Assert.Equal("9.9.9", host.AgentVersion);
    }

    [Fact]
    public async Task A_lone_surrogate_frame_is_refused_on_both_sides_without_crashing()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        // Well-formed except for lone surrogate escapes, in fields that are read as text.
        static string Poison(string hostId, string kind, string id) =>
            $$"""{"v":1,"hostId":"{{hostId}}","kind":"{{kind}}","id":"{{id}}","op":"host.facts","body":{"a":"\udfff"},"ts":0,"nonce":"AAAAAAAAAAAAAAAAAAAAAA","sig":"{{new string('A', 86)}}"}""";

        // Control plane: the frame closes that socket, and a real agent still gets in afterwards.
        using (var raw = await app.Server.CreateWebSocketClient().ConnectAsync(new Uri("ws://localhost/agent/v1"), cts.Token))
        {
            await raw.SendAsync(System.Text.Encoding.UTF8.GetBytes(Poison("\\ud800", "hello", "x")), System.Net.WebSockets.WebSocketMessageType.Text, true, cts.Token);
            Assert.Null(await ChannelSocket.ReceiveAsync(raw, 1024, cts.Token));
        }

        var session = channel.RunOnceAsync(Connect(app), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);
        connections.Disconnect(pairing.HostId);
        await session.WaitAsync(cts.Token);

        // Agent: after a good hello from the control plane, the same frame closes the connection instead of throwing.
        using var controlPlane = SigningKey.Create();
        using var agentKey = SigningKey.Create();
        Assert.True(PeerKey.TryImport(controlPlane.PublicKey, out var peer));
        using (peer)
        {
            var agent = new AgentChannel(pairing with { ControlPlaneKey = controlPlane.PublicKey }, agentKey, peer!,
                new FakeOperations(), TimeProvider.System, TextWriter.Null);
            var hello = ChannelMessages.Create(controlPlane, pairing.HostId, ChannelKinds.Hello, "h", null,
                new Dictionary<string, string>(), DateTimeOffset.UtcNow);
            var socket = new ScriptedWebSocket(
                System.Text.Encoding.UTF8.GetString(ChannelMessages.Serialize(hello)),
                Poison(pairing.HostId, "request", "\\ud800"));

            Assert.True(await agent.RunOnceAsync((_, _) => Task.FromResult<System.Net.WebSockets.WebSocket>(socket), cts.Token));
            Assert.Equal(System.Net.WebSockets.WebSocketCloseStatus.PolicyViolation, socket.ClosedWith);
            Assert.Single(socket.Sent);
        }
    }

    [Fact]
    public async Task Unauthenticated_sockets_share_a_small_global_budget()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory).WithWebHostBuilder(b => b.UseSetting("Rigging:Agents:MaxPendingHandshakes", "1"));
        using var cts = new CancellationTokenSource(Patience);
        var client = app.Server.CreateWebSocketClient();
        var uri = new Uri("ws://localhost/agent/v1");

        var silent = await client.ConnectAsync(uri, cts.Token);
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(uri, cts.Token));

        // Once the silent socket goes away its slot is free again.
        await silent.CloseOutputAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, null, cts.Token);
        silent.Dispose();
        System.Net.WebSockets.WebSocket? next = null;
        while (next is null)
        {
            try
            {
                next = await client.ConnectAsync(uri, cts.Token);
            }
            catch (InvalidOperationException)
            {
                await Task.Delay(20, cts.Token);
            }
        }

        next.Dispose();
    }

    [Fact]
    public async Task One_IPv6_64_cannot_fill_the_handshake_slots_and_agents_elsewhere_still_connect()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory).WithWebHostBuilder(b =>
        {
            // A long hello timeout keeps the attack's sockets pending for the whole test, and a small backstop shows
            // the per-client quota is what stops it.
            b.UseSetting("Rigging:Agents:HelloTimeout", "00:00:30");
            b.UseSetting("Rigging:Agents:MaxPendingHandshakes", "8");
        });
        using var cts = new CancellationTokenSource(Patience);
        var (channel, pairing, _) = await PairAgentAsync(app, factory, cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var uri = new Uri("ws://localhost/agent/v1");

        var attacker = app.Server.CreateWebSocketClient();
        var from = System.Net.IPAddress.None;
        attacker.ConfigureRequest = request => request.HttpContext.Connection.RemoteIpAddress = from;
        var held = new List<System.Net.WebSockets.WebSocket>();
        var refused = 0;
        for (var i = 1; i <= 12; i++)
        {
            from = System.Net.IPAddress.Parse($"2001:db8:1:2::{i:x}");
            try
            {
                held.Add(await attacker.ConnectAsync(uri, cts.Token));
            }
            catch (InvalidOperationException)
            {
                refused++;
            }
        }

        Assert.Equal(4, held.Count);
        Assert.Equal(8, refused);

        var session = channel.RunOnceAsync(Connect(app, System.Net.IPAddress.Parse("198.51.100.7")), cts.Token);
        await WaitUntilAsync(() => connections.IsConnected(pairing.HostId), cts.Token);

        foreach (var socket in held)
        {
            await socket.CloseOutputAsync(System.Net.WebSockets.WebSocketCloseStatus.NormalClosure, null, cts.Token);
            socket.Dispose();
        }

        connections.Disconnect(pairing.HostId);
        await session.WaitAsync(cts.Token);
    }

    [Fact]
    public async Task A_slow_agent_does_not_hold_up_other_hosts_inventory()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        using var cts = new CancellationTokenSource(Patience);
        var slowOps = new FakeOperations { Gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously) };
        var (slow, slowPairing, _) = await PairAgentAsync(app, factory, cts.Token, "slow", slowOps);
        var (fast, fastPairing, _) = await PairAgentAsync(app, factory, cts.Token, "fast");

        var slowSession = slow.RunOnceAsync(Connect(app), cts.Token);
        await slowOps.Entered.Task.WaitAsync(cts.Token);
        var fastSession = fast.RunOnceAsync(Connect(app), cts.Token);

        // The call timeout is 30 s; the fast host must not wait for the slow one's call to give up.
        using var soon = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
        soon.CancelAfter(TimeSpan.FromSeconds(10));
        await WaitUntilAsync(
            () => AgentTestHost.WithDbAsync(app, db => db.Inventories.AnyAsync(i => i.HostId == fastPairing.HostId)), soon.Token);
        Assert.False(await AgentTestHost.WithDbAsync(app, db => db.Inventories.AnyAsync(i => i.HostId == slowPairing.HostId)));

        slowOps.Gate.SetResult();
        await WaitUntilAsync(
            () => AgentTestHost.WithDbAsync(app, db => db.Inventories.AnyAsync(i => i.HostId == slowPairing.HostId)), cts.Token);
        var connections = app.Services.GetRequiredService<AgentConnections>();
        connections.Disconnect(slowPairing.HostId);
        connections.Disconnect(fastPairing.HostId);
        await Task.WhenAll(slowSession, fastSession).WaitAsync(cts.Token);
    }

    private static readonly string AgentVersionForTests =
        typeof(AgentChannel).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    private static async Task<(AgentChannel Channel, PairingInfo Pairing, string Output)> PairAgentAsync(
        WebApplicationFactory<Program> app, RiggingFactory factory, CancellationToken ct,
        string hostName = "nas", IAgentOperations? operations = null, TimeProvider? agentTime = null)
    {
        var code = await AgentTestHost.NewCodeAsync(app, hostName);
        var state = new AgentState(Path.Combine(factory.DataPath, "agent-state-" + hostName));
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
        var channel = new AgentChannel(
            pairing, state.LoadSigningKey(), controlPlane!, operations ?? new FakeOperations(), agentTime ?? TimeProvider.System, TextWriter.Null);
        return (channel, pairing, output.ToString());
    }

    private static Func<Uri, CancellationToken, Task<System.Net.WebSockets.WebSocket>> Connect(
        WebApplicationFactory<Program> app, System.Net.IPAddress? from = null)
    {
        var client = app.Server.CreateWebSocketClient();
        if (from is not null)
        {
            client.ConfigureRequest = request => request.HttpContext.Connection.RemoteIpAddress = from;
        }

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

        /// <summary>When set, host.facts waits for it, like an agent that's slow to answer.</summary>
        public TaskCompletionSource? Gate { get; init; }

        public TaskCompletionSource Entered { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Set when a gated host.facts was cancelled.</summary>
        public TaskCompletionSource Cancelled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public async Task<HostFacts> HostFactsAsync(CancellationToken ct)
        {
            Calls++;
            Entered.TrySetResult();
            if (Gate is not null)
            {
                try
                {
                    await Gate.Task.WaitAsync(ct);
                }
                catch (OperationCanceledException)
                {
                    Cancelled.TrySetResult();
                    throw;
                }
            }

            return new HostFacts("0.1.0", "Linux", "x64", "fake-docker 1.0", null, 1000, DateTimeOffset.UtcNow);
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

        public Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult<WritableLayer?>(null);
        }

        public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct)
        {
            Calls++;
            return Task.FromResult(new CertificateStatus(host, port, false, null, [], null, false, null));
        }
    }
}
