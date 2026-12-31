using System.Collections.Concurrent;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Acme;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Tests.Acme;
using Rigging.Web.Certificates;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;

namespace Rigging.Tests.Certificates;

/// <summary>
/// The whole C26 path without a network: the control plane's adapter talks to the fake HomePort, and its order goes
/// through the agent's <c>cert.issue</c> (<see cref="CertIssueOperation"/>) and the real ACME client to the fake ACME
/// server, which signs HomePort's CSR once the DNS-01 records are there.
/// </summary>
public sealed class EndToEndTests : IAsyncDisposable
{
    private static readonly string[] Names = ["*.example.com", "example.com"];
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly RiggingFactory _factory = new();
    private readonly FakeHomePort _homePort = new();
    private readonly FakeIssuing _ca = new();
    private readonly string _state = Directory.CreateTempSubdirectory("rigging-e2e-").FullName;
    private WebApplicationFactory<Program>? _app;

    [Fact]
    public async Task HomePort_gets_a_certificate_through_cert_issue_and_ACME_DNS_01()
    {
        var zone = new Zone();
        var acmeServer = new FakeAcmeServer { Txt = zone.Values, Sign = _ca.Sign };
        var timings = new AcmeTimings
        {
            PollTimeout = TimeSpan.FromSeconds(2), PollInterval = TimeSpan.FromMilliseconds(10),
            PropagationTimeout = TimeSpan.FromSeconds(1), PropagationInterval = TimeSpan.FromMilliseconds(10),
        };
        var acme = new AcmeClient(acmeServer, new StoredAcmeAccountKeys(new SecretStore(_state, TimeProvider.System)), zone,
            TimeProvider.System, TextWriter.Null, timings);
        var agent = new CertIssueOperation(acme, (_, _) => zone, FakeAcmeServer.Directory);

        _app = _factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.AddTransient(_ => new HomePortClient(new HttpClient(_homePort, disposeHandler: false), TimeProvider.System));
            s.AddSingleton<ICertificateIssuing>(new ThroughAgent(agent));
        }));
        await using (var scope = _app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            await HomePortSettings.SetUrlAsync(db, "https://home.example.com/", "admin", null, Ct);
            await HomePortSettings.SetTokenAsync(db, scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>(), "hp_test_token", "admin", null, Ct);
        }

        var result = await _app.Services.GetRequiredService<HomePortCertificates>().RenewAsync("homeport", "wildcard", Names, false, new Actor("admin"), Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        Assert.Equal("ok", _homePort.Certs["wildcard"].State);
        Assert.Equal(Names, _homePort.Certs["wildcard"].Names);
        // Both challenges were answered under the bare name, and the records are gone again.
        Assert.Equal(["example.com", "example.com"], zone.Presented);
        Assert.Empty(zone.Live);
    }

    /// <summary>The control plane's side of the channel, minus the socket: the same args and the same mapping.</summary>
    private sealed class ThroughAgent(CertIssueOperation agent) : ICertificateIssuing
    {
        public async Task<IssueOutcome> IssueAsync(byte[] csrDer, IReadOnlyList<string> names, bool staging, CancellationToken ct)
        {
            var result = await agent.IssueAsync(new CertIssueArgs(Convert.ToBase64String(csrDer), names, CertIssueArgs.Dns01, "example.com", staging), ct);
            return result.Ok
                ? new IssueOutcome(true, result.ChainPem, null, "Issued.", Host: "nas")
                : new IssueOutcome(false, null, result.Code, AgentCertificateIssuing.Describe(result.Code, result.Message));
        }
    }

    /// <summary>A DNS zone in memory that is also what the CA and the propagation check see.</summary>
    private sealed class Zone : IDnsChallengeSolver, IDnsPropagation
    {
        private readonly ConcurrentDictionary<Guid, (string Fqdn, string Value)> _live = new();
        private readonly ConcurrentQueue<string> _presented = new();

        public IReadOnlyList<string> Presented => [.. _presented];

        public ICollection<(string Fqdn, string Value)> Live => _live.Values;

        public IReadOnlyList<string> Values(string fqdn) => [.. _live.Values.Where(v => v.Fqdn == fqdn).Select(v => v.Value)];

        public Task<IAsyncDisposable> PresentAsync(string name, string txtValue, CancellationToken ct)
        {
            _presented.Enqueue(name);
            var id = Guid.NewGuid();
            _live[id] = ($"_acme-challenge.{name}", txtValue);
            return Task.FromResult<IAsyncDisposable>(new Gone(() => _live.TryRemove(id, out _)));
        }

        public Task<bool> VisibleAsync(string fqdn, string value, CancellationToken ct) => Task.FromResult(Values(fqdn).Contains(value));

        private sealed class Gone(Action remove) : IAsyncDisposable
        {
            public ValueTask DisposeAsync()
            {
                remove();
                return ValueTask.CompletedTask;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        await _factory.DisposeAsync();
        _homePort.Dispose();
        _ca.Dispose();
        Directory.Delete(_state, recursive: true);
    }
}
