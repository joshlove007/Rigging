using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Azure;
using Rigging.Agent.Channel;
using Rigging.Agent.Dns;
using Rigging.Agent.Edge;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Agent.Network;
using Rigging.Agent.Proxy;
using Rigging.Agent.Settings;
using Rigging.Agent.Vpn;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Network;
using Rigging.Web.Agents;
using Rigging.Web.Engine;

namespace Rigging.Tests.Engine;

/// <summary>A control plane with one paired, connected agent whose Azure, Arcane and Docker are fakes.</summary>
internal sealed class EngineHarness : IAsyncDisposable
{
    // The agent's alerts go nowhere here; a test that reads them uses AgentAlerts.
    private sealed class NoMail : Rigging.Agent.Alerts.IAlertTransport
    {
        public Task<Rigging.Agent.Alerts.AlertResult> SendAsync(
            Rigging.Agent.Alerts.AlertTarget target, Rigging.Agent.Alerts.AgentAlert alert, CancellationToken ct) =>
            throw new NotSupportedException();
    }

    private readonly RiggingFactory _factory = new();
    private readonly CancellationTokenSource _stop = new(TimeSpan.FromSeconds(60));
    private readonly List<IDisposable> _owned = [];
    private Task _session = Task.CompletedTask;

    public WebApplicationFactory<Program> App { get; private set; } = null!;

    public FakeAzure Azure { get; } = new();

    public FakeArcane Arcane { get; } = new();

    public FakeSynology Synology { get; } = new();

    public FakeDuckDns DuckDns { get; } = new();

    public FakeDocker Docker { get; } = new();

    /// <summary>Every gluetun control server the agent can reach.</summary>
    public FakeGluetun Gluetun { get; } = new();

    /// <summary>The agent's Caddy: its admin socket, the ports taken on the host and the certificates it gets.</summary>
    public FakeCaddy Caddy { get; } = new();

    internal EdgeOperations Edge { get; private set; } = null!;

    /// <summary>The agent's reverse proxy ops, for a test that ends a request part way.</summary>
    internal ProxyOperations Proxy { get; private set; } = null!;

    /// <summary>The agent's project registry, when started with stacks.</summary>
    internal Rigging.Agent.Stacks.ProjectRegistry? Projects { get; private set; }

    /// <summary>The agent's secret store, which also keeps its container settings.</summary>
    internal Rigging.Agent.Secrets.SecretStore? AgentSecrets { get; private set; }

    public FakeUniFi UniFi { get; } = new();

    /// <summary>Registries as the agent's update check sees them: every manifest HEAD answers with <see cref="FakeRegistry.Digest"/>.</summary>
    public FakeRegistry Registry { get; } = new();

    public StringWriter AgentLog { get; } = new();

    /// <summary>The agent's DNS records, for what only runs inside an operation (ACME challenges).</summary>
    public DnsRecords Dns { get; private set; } = null!;

    public string HostId { get; private set; } = "";

    /// <summary>The agent's state folder.</summary>
    public string StateDirectory { get; private set; } = "";

    /// <summary>The agent's DNS operations, for tests that change its dynamic DNS wait.</summary>
    internal Rigging.Agent.Dns.DnsRecords AgentDns { get; private set; } = null!;

    /// <summary>Whether the agent counts its own alerts as working (on by default here).</summary>
    public bool AgentAlertsWorking { get; set; } = true;

    /// <summary>What the agent sent to its own alert target.</summary>
    internal System.Collections.Concurrent.ConcurrentQueue<Rigging.Agent.Alerts.AgentAlert> AgentAlerts { get; } = new();

    /// <summary>What the agent's own address services answer: one for all, or each by host name (null is no answer).</summary>
    public string HomeIp { get; set; } = "203.0.113.7";

    internal Dictionary<string, string?> HomeIpByService { get; } = new(StringComparer.Ordinal);

    private sealed class AddressServices(EngineHarness h) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var answer = h.HomeIpByService.TryGetValue(request.RequestUri!.Host, out var own) ? own : h.HomeIp;
            return Task.FromResult(answer is null
                ? new HttpResponseMessage(System.Net.HttpStatusCode.ServiceUnavailable)
                : new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(answer + "\n") });
        }
    }

    public Dictionary<string, string> AgentEnvironment { get; } = new(StringComparer.Ordinal);

    public CancellationToken Ct => _stop.Token;

    public static Actor Admin { get; } = new("admin alex", "192.168.1.5");

    public T Get<T>() where T : notnull => App.Services.GetRequiredService<T>();

    public static async Task<EngineHarness> StartAsync(Action<IServiceCollection>? services = null, bool stacks = false)
    {
        var h = new EngineHarness();
        h.App = AgentTestHost.Create(h._factory).WithWebHostBuilder(b =>
        {
            if (services is not null)
            {
                b.ConfigureTestServices(services);
            }
        });

        var code = await AgentTestHost.NewCodeAsync(h.App);
        var state = new AgentState(Path.Combine(h._factory.DataPath, "agent-state"));
        using var output = new StringWriter();
        Assert.Equal(0, await AgentPairing.PairAsync(
            h.App.CreateClient(), new Uri("http://localhost"), code.Code, state, TimeProvider.System, output, h.Ct));
        var pairing = state.ReadPairing()!;
        h.HostId = pairing.HostId;
        h.StateDirectory = state.Directory;
        Assert.True(PeerKey.TryImport(pairing.ControlPlaneKey, out var controlPlane));
        var log = TextWriter.Synchronized(h.AgentLog);
        var settings = new AgentSettings(state.Directory, name => h.AgentEnvironment.GetValueOrDefault(name));
        var jobs = new AgentJobs(log, TimeProvider.System);
        var store = new ConnectionStore(state.Directory, settings);
        var duck = new DuckDns(h.DuckDns, h.DuckDns.ResolveAsync);
        var dns = new DnsRecords(settings, state.Directory, h.Azure, TimeProvider.System)
        {
            Connections = store, Duck = duck, Home = new HomeAddress(new AddressServices(h), TimeProvider.System) { CacheFor = TimeSpan.Zero },
            AlertsWorking = () => h.AgentAlertsWorking, Alert = h.AgentAlerts.Enqueue, KeepDelay = TimeSpan.Zero,
        };
        h.AgentDns = dns;
        h.Dns = dns;
        var settingsOps = new SettingsOperations(settings, dns, h.Arcane, pairing.HostId, state.SealingKeyPath);
        h.Edge = new EdgeOperations(state.Directory, store.Arcane, () => h.Docker, h.Arcane, h.Caddy.IssueAsync, jobs, TimeProvider.System, log)
        {
            AdminHandler = () => h.Caddy,
            Listening = (_, port, _) => Task.FromResult(h.Caddy.Listening.Contains(port)),
            Gateways = () => ["172.17.0.1"],
            InContainer = false,
            VerifyDelay = TimeSpan.Zero,
            CertificateWait = TimeSpan.FromSeconds(30),
            CanFront = () => store.List(Rigging.Contracts.ConnectionKind.ReverseProxy).Count > 0,
        };
        var proxy = new ProxyOperations(store, state.Directory, _ => h.Synology) { Edge = h.Edge };
        h.Proxy = proxy;
        var images = new Rigging.Agent.Inventory.RegistryChecker(h.Registry, TimeProvider.System, store.RegistryLogin);
        var vpn = new GluetunReader(() => h.Docker, () => store.List(Rigging.Contracts.ConnectionKind.Vpn),
            new HomeAddress(new AddressServices(h), TimeProvider.System) { CacheFor = TimeSpan.Zero }, () => ["192.168.1.10"],
            h.Gluetun, TimeProvider.System);
        var connectionOps = new ConnectionOperations(store, settings,
            [new AzureDnsTest(dns), duck, new ArcaneTest(h.Arcane), proxy, new UniFiTest(), new RegistryTest(images), h.Edge, vpn],
            pairing.HostId, state.SealingKeyPath)
        {
            Edge = h.Edge.Connection,
        };
        var library = new LibraryInstaller(store.Arcane, () => h.Docker, h.Arcane, jobs, log)
        {
            VerifyDelay = TimeSpan.Zero,
            DirectoryApp = h.App.Services.GetRequiredService<Rigging.Contracts.DirectoryRecipe>(),
            Unseal = box => SealedSecrets.Open(File.ReadAllText(state.SealingKeyPath), box, Rigging.Contracts.ComposeArgs.Context(pairing.HostId)),
            AlertsWorking = () => h.AgentAlertsWorking,
        };
        var apps = new AppActions(store.Arcane, () => h.Docker, h.Arcane, jobs, log);
        var cleanup = new DiskCleanup(store.Arcane, () => h.Docker, h.Arcane, jobs, log);
        var backups = new AppBackupOperations(store.Arcane, () => h.Docker, h.Arcane, jobs, log, TimeProvider.System)
        {
            PollEvery = TimeSpan.FromMilliseconds(5),
        };
        var azureSetup = new AzureSetup(h.Azure, store, settings, new AzureDnsTest(dns),
            name => h.AgentEnvironment.GetValueOrDefault(name), TimeProvider.System, log)
        {
            RetryDelay = TimeSpan.Zero,
        };
        Rigging.Agent.Stacks.StackOperations? stackOps = null;
        if (stacks)
        {
            var alerts = new Rigging.Agent.Alerts.AgentAlerts(settings.Secrets, new NoMail(), pairing.HostId,
                Path.Combine(state.Directory, "none"), TimeProvider.System, log);
            h._owned.Add(alerts);
            h.Projects = new(state.Directory, settings.Secrets);
            h.AgentSecrets = settings.Secrets;
            stackOps = new(h.Docker, ct => apps.ProjectsAsync(ct), h.Projects,
                new Rigging.Agent.Stacks.HostControlSettings(settings.Secrets, alerts, TimeProvider.System), settings.Secrets, alerts,
                _ => Task.FromResult<IReadOnlyList<Rigging.Contracts.WriteCall>>([]), TimeProvider.System)
            {
                ArcaneCompose = apps.RawComposeAsync,
            };
        }

        var key = state.LoadSigningKey();
        var router = h.UniFi.Operations(store, state.Directory);
        var channel = new AgentChannel(pairing, key, controlPlane!, h.Docker, TimeProvider.System, log)
        {
            Dns = dns,
            Settings = settingsOps,
            Connections = connectionOps,
            Azure = azureSetup,
            Proxy = proxy,
            Edge = h.Edge,
            Library = library,
            Apps = apps,
            Cleanup = cleanup,
            Backups = backups,
            Jobs = jobs,
            Router = router,
            Images = images,
            Stacks = stackOps,
            Store = new Rigging.Agent.Secrets.StoreOperations(settings.Secrets, pairing.HostId, state.SealingKeyPath),
            Vpn = vpn,
            VpnRestart = new VpnRestart(store.Arcane, () => h.Docker, h.Arcane, jobs, log, TimeProvider.System)
            {
                Poll = TimeSpan.FromMilliseconds(5),
                WaitForVpn = TimeSpan.FromSeconds(1),
                ConfirmFor = TimeSpan.FromMilliseconds(200),
            },
        };
        h._owned.AddRange([jobs, key, controlPlane!, azureSetup, proxy, h.Edge, router, images, vpn]);
        var client = h.App.Server.CreateWebSocketClient();
        h._session = channel.RunOnceAsync((uri, ct) => client.ConnectAsync(uri, ct), h.Ct);
        var connections = h.Get<AgentConnections>();
        while (!connections.IsConnected(h.HostId))
        {
            await Task.Delay(20, h.Ct);
        }

        return h;
    }

    public async ValueTask DisposeAsync()
    {
        Get<AgentConnections>().Disconnect(HostId);
        await _session.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _owned.ForEach(o => o.Dispose());
        _stop.Dispose();
        await _factory.DisposeAsync();
    }
}
