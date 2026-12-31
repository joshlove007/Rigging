using System.Net;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Tests.Network;
using Rigging.Web.Alerts;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.DnsRecords;
using Rigging.Web.Settings;

namespace Rigging.Tests.Engine;

public sealed class DynamicDnsTests
{
    [Fact]
    public async Task A_new_public_IP_moves_Riggings_own_records_and_nothing_else()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(new AlertNetwork(_ => echo)));
        await AddAzureAsync(h);
        var dns = h.Get<DnsService>();
        Assert.Equal(DnsStates.Applied, (await dns.SaveAsync(null, "photos.one.example.com", "203.0.113.7", EngineHarness.Admin, h.Ct)).State);
        Assert.Equal(DnsStates.Applied, (await dns.SaveAsync(null, "elsewhere.one.example.com", "198.51.100.50", EngineHarness.Admin, h.Ct)).State);
        Assert.Equal(DnsStates.Applied, (await dns.SaveAsync(null, "cname.one.example.com", "home.example.net", EngineHarness.Admin, h.Ct)).State);
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await PublicAddressSettings.SetAsync(db, [IPAddress.Parse("203.0.113.7"), IPAddress.Parse("2001:db8::7")], "admin alex", null, h.Ct);
            Assert.Null(await new DynamicDnsSettings { Enabled = true, Source = WanSource.Echo, EchoUrl = "https://ip.example.com/" }
                .SaveAsync(db, "admin alex", null, h.Ct));
            return 0;
        });
        var watcher = h.Get<DynamicDnsWatcher>();

        var check = await watcher.CheckAsync(h.Ct);

        Assert.True(check!.Ok, check.Message);
        var records = (await dns.ListAsync(null, "one.example.com", h.Ct)).Records.ToDictionary(r => r.FullName, r => r.Values[0]);
        Assert.Equal("203.0.113.8", records["photos.one.example.com"]);
        Assert.Equal("198.51.100.50", records["elsewhere.one.example.com"]);
        Assert.Equal("home.example.net", records["cname.one.example.com"]);
        var audit = await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            Assert.Equal(["203.0.113.8", "2001:db8::7"], (await PublicAddressSettings.GetAsync(db, h.Ct)).Select(a => a.ToString()));
            return await db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.ChangedAction).ToListAsync(h.Ct);
        });
        var changed = Assert.Single(audit);
        Assert.Equal("Your public IP changed from 203.0.113.7 to 203.0.113.8. Updated photos.one.example.com.", changed.Details);
        var alert = AlertWatcher.Classify(changed)!;
        Assert.Equal(AlertEvent.PublicAddressChanged, alert.Event);
        Assert.False(alert.Tier0);
        Assert.Contains("Updated photos.one.example.com", alert.Text, StringComparison.Ordinal);

        // Nothing changed since: no new audit entry, and no write.
        var calls = h.Azure.Calls;
        var again = await watcher.CheckAsync(h.Ct);
        Assert.Equal("Your public IP is still 203.0.113.8.", again!.Message);
        Assert.Single(await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.ChangedAction).ToListAsync(h.Ct)));
        Assert.Equal(["GET https://ip.example.com/", "GET https://ip.example.com/"], echo.Requests);
        Assert.True(h.Azure.Calls - calls <= 2, "only the listing");
    }

    [Fact]
    public async Task The_router_says_the_address_and_DuckDNS_names_follow_it()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        Assert.True((await connections.SaveConnectionAsync(new ConnectionDraft(ProviderCatalog.DuckDns, "Free",
            new Dictionary<string, string> { ["names"] = "myhome.duckdns.org" },
            new Dictionary<string, string> { ["token"] = h.DuckDns.Token }, HostId: h.HostId), EngineHarness.Admin, h.Ct)).Ok);
        Assert.True((await connections.SaveConnectionAsync(
            new("unifi", "Home router", new Dictionary<string, string> { ["url"] = "https://192.168.1.1" },
                new Dictionary<string, string> { ["apiKey"] = FakeUniFi.Key }, HostId: h.HostId),
            EngineHarness.Admin, h.Ct)).Ok);
        h.DuckDns.Addresses["myhome"] = IPAddress.Parse("203.0.113.7");
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            Assert.Null(await new DynamicDnsSettings { Enabled = true }.SaveAsync(db, "admin alex", null, h.Ct));
            return 0;
        });
        var watcher = h.Get<DynamicDnsWatcher>();

        // First check: nothing known yet, so the address is only taken as Your public IP.
        var first = await watcher.CheckAsync(h.Ct);
        Assert.Equal("Your public IP is 203.0.113.7. Rigging's records will follow it from now on.", first!.Message);
        Assert.Empty(h.DuckDns.Queries);

        h.UniFi.WanIp = "198.51.100.20";
        var moved = await watcher.CheckAsync(h.Ct);

        Assert.True(moved!.Ok, moved.Message);
        Assert.Equal("198.51.100.20", h.DuckDns.Addresses["myhome"].ToString());
        Assert.Contains("Updated myhome.duckdns.org.", moved.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("192.168.1.10")]
    [InlineData("100.64.0.1")]
    [InlineData("not an address")]
    [InlineData("2001:db8::7")]
    public async Task An_address_the_internet_cant_reach_leaves_everything_alone_and_is_audited_once(string answer)
    {
        var echo = new Echo { Answer = answer };
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => Microsoft.AspNetCore.TestHost.WebHostBuilderExtensions.ConfigureTestServices(b,
            s => s.AddSingleton(new AlertNetwork(_ => echo))));
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            await PublicAddressSettings.SetAsync(db, [IPAddress.Parse("203.0.113.7")], "admin alex", null, Ct);
            Assert.Null(await new DynamicDnsSettings { Enabled = true, Source = WanSource.Echo, EchoUrl = "https://ip.example.com" }
                .SaveAsync(db, "admin alex", null, Ct));
        }

        var watcher = app.Services.GetRequiredService<DynamicDnsWatcher>();
        var check = await watcher.CheckAsync(Ct);
        await watcher.CheckAsync(Ct);

        Assert.False(check!.Ok);
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            Assert.Equal("203.0.113.7", Assert.Single(await PublicAddressSettings.GetAsync(db, Ct)).ToString());
            Assert.Single(await db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.UnreadableAction).ToListAsync(Ct));
            Assert.Null(AlertWatcher.Classify(await db.Audit.AsNoTracking().FirstAsync(a => a.Action == DynamicDnsWatcher.UnreadableAction, Ct)));
        }
    }

    [Fact]
    public async Task Switched_off_it_asks_nobody()
    {
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => Microsoft.AspNetCore.TestHost.WebHostBuilderExtensions.ConfigureTestServices(b,
            s => s.AddSingleton(new AlertNetwork(_ => echo))));
        Assert.Null(await app.Services.GetRequiredService<DynamicDnsWatcher>().CheckAsync(Ct));
        Assert.Empty(echo.Requests);
    }

    [Theory]
    [InlineData("http://ip.example.com")]
    [InlineData("https://user:pass@ip.example.com")]
    [InlineData("https://127.0.0.1/")]
    [InlineData("")]
    public void An_address_service_must_be_plain_https(string url)
    {
        Assert.NotNull(new DynamicDnsSettings { Enabled = true, Source = WanSource.Echo, EchoUrl = url }.Problem());
        // Switching it off never trips over the address that's there.
        Assert.Null(new DynamicDnsSettings { Enabled = false, Source = WanSource.Echo, EchoUrl = url }.Problem());
    }

    [Fact]
    public void The_summary_names_what_moved_and_what_is_left()
    {
        Assert.Equal("No record needed changing.", DynamicDnsWatcher.Summary([], []));
        Assert.Equal("Updated a, b, c, d, e and 2 more. Couldn't update x yet; Rigging tries again in 5 minutes.",
            DynamicDnsWatcher.Summary(["a", "b", "c", "d", "e", "f", "g"], ["x"]));
        Assert.True(DynamicDnsWatcher.IsPublic(IPAddress.Parse("203.0.113.8")));
        Assert.False(DynamicDnsWatcher.IsPublic(IPAddress.Parse("10.0.0.1")));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task AddAzureAsync(EngineHarness h)
    {
        var connections = h.Get<ConnectionsService>();
        var draft = new ConnectionDraft(ProviderCatalog.AzureDns, "Zone",
            new Dictionary<string, string>
            {
                ["tenantId"] = "tenant",
                ["clientId"] = Guid.NewGuid().ToString(),
                ["zones"] = $"{Guid.NewGuid()}/rg/one.example.com",
            },
            new Dictionary<string, string> { ["clientSecret"] = "example-secret" }, HostId: h.HostId);
        var saved = await connections.SaveConnectionAsync(draft, EngineHarness.Admin, h.Ct);
        Assert.True(saved.Ok, saved.Message);
    }

    private sealed class Echo : HttpMessageHandler
    {
        public string Answer { get; set; } = "";

        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            lock (Requests)
            {
                Requests.Add($"{request.Method} {request.RequestUri}");
            }

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(Answer + "\n", Encoding.ASCII) });
        }
    }
}
