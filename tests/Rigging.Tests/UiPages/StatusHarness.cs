using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Rigging.Contracts;
using Rigging.Web.Data;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;
using Rigging.Web.Status;

namespace Rigging.Tests.UiPages;

/// <summary>
/// A <see cref="StatusService"/> over an in-memory database, a fake HomePort and fake DNS and certificate probes: nothing
/// here touches the network.
/// </summary>
internal sealed class StatusHarness : IAsyncDisposable
{
    public const string HomePortToken = "hp-token-canary-5d1e8a";

    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private readonly ServiceProvider _services;

    public StatusHarness(Func<HttpRequestMessage, HttpResponseMessage>? homePort = null)
    {
        _connection.Open();
        var services = new ServiceCollection();
        services.AddDbContext<RiggingDb>(o => o.UseSqlite(_connection));
        services.AddSingleton<IDataProtectionProvider>(new EphemeralDataProtectionProvider());
        services.AddSingleton(new HomePortClient(new HttpClient(new FakeHandler(request =>
        {
            lock (HomePortRequests)
            {
                HomePortRequests.Add(request);
            }

            return homePort?.Invoke(request) ?? new HttpResponseMessage(HttpStatusCode.NotFound);
        })), TimeProvider.System));
        _services = services.BuildServiceProvider();
    }

    public List<HttpRequestMessage> HomePortRequests { get; } = [];

    public List<string> Resolved { get; } = [];

    /// <summary>(agent host id, host name) of every certificate asked for.</summary>
    public List<(string HostId, string Name)> CertificatesAsked { get; } = [];

    public Func<string, CancellationToken, Task<IPAddress[]>> Dns { get; set; } = (_, _) => Task.FromResult(Array.Empty<IPAddress>());

    public Func<string, CancellationToken, Task<CertificateStatus?>> Certificate { get; set; } =
        (_, _) => Task.FromResult<CertificateStatus?>(null);

    /// <summary>The agents' answer to <c>probe.http</c>; null is an agent that has none.</summary>
    public Func<string, ProbeHttpArgs, HttpProbeReport?>? Http { get; set; }

    public HashSet<string> Connected { get; } = new(StringComparer.Ordinal);

    /// <summary>Replaces <see cref="Connected"/> when set, for example to fail.</summary>
    public Func<string, bool>? ConnectedCheck { get; set; }

    public static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static HttpResponseMessage Json(string json) =>
        new(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };

    public static async Task<StatusHarness> CreateAsync(Func<HttpRequestMessage, HttpResponseMessage>? homePort = null)
    {
        var harness = new StatusHarness(homePort);
        await harness.WithDbAsync((db, _) => db.Database.MigrateAsync(Ct));
        return harness;
    }

    public StatusService CreateService(TimeSpan? dnsTimeout = null, TimeSpan? certificateTimeout = null, TimeProvider? time = null) =>
        new(
            _services.GetRequiredService<IServiceScopeFactory>(),
            new StatusProbes
            {
                ResolveAsync = (name, ct) =>
                {
                    lock (Resolved)
                    {
                        Resolved.Add(name);
                    }

                    return Dns(name, ct);
                },
                CertificateAsync = (hostId, name, ct) =>
                {
                    lock (CertificatesAsked)
                    {
                        CertificatesAsked.Add((hostId, name));
                    }

                    return Certificate(name, ct);
                },
                IsConnected = id => ConnectedCheck?.Invoke(id) ?? Connected.Contains(id),
                HttpAsync = (hostId, args, _) => Task.FromResult(Http?.Invoke(hostId, args)),
            },
            time ?? TimeProvider.System,
            NullLogger<StatusService>.Instance)
        {
            DnsTimeout = dnsTimeout ?? TimeSpan.FromSeconds(3),
            CertificateTimeout = certificateTimeout ?? TimeSpan.FromSeconds(10),
        };

    public IServiceScopeFactory Scopes => _services.GetRequiredService<IServiceScopeFactory>();

    public async Task WithDbAsync(Func<RiggingDb, IDataProtectionProvider, Task> action)
    {
        await using var scope = _services.CreateAsyncScope();
        await action(scope.ServiceProvider.GetRequiredService<RiggingDb>(), scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>());
    }

    public Task AddHostAsync(string id, string name, InventorySnapshot? snapshot = null, string? rawJson = null) =>
        WithDbAsync(async (db, _) =>
        {
            db.Hosts.Add(new AgentHost
            {
                Id = id,
                Name = name,
                AgentSigningKey = "key",
                Fingerprint = "acorn actor agent alarm album amber",
                PairedAt = DateTimeOffset.UtcNow,
            });
            if (snapshot is not null || rawJson is not null)
            {
                db.Inventories.Add(new InventoryRecord
                {
                    HostId = id,
                    TakenAt = DateTimeOffset.UtcNow,
                    SnapshotJson = rawJson ?? JsonSerializer.Serialize(snapshot, RiggingJson.Options),
                });
            }

            await db.SaveChangesAsync(Ct);
        });

    public Task ConnectHomePortAsync() =>
        WithDbAsync(async (db, protection) =>
        {
            await HomePortSettings.SetUrlAsync(db, "https://homeport.example.com", "admin test", null, Ct);
            await HomePortSettings.SetTokenAsync(db, protection, HomePortToken, "admin test", null, Ct);
        });

    public Task SetWiringAsync(string hostId, bool edge, string? container, string addresses) =>
        WithDbAsync(async (db, _) =>
        {
            Assert.Null(HostWirings.TryParse(edge, container, addresses, out var wiring));
            await HostWirings.SetAsync(db, hostId, wiring, "admin test", null, Ct);
        });

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        await _connection.DisposeAsync();
    }

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }
}
