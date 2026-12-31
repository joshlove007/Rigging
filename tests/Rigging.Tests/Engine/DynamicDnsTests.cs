using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.TestHost;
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
using Rigging.Web.Engine;
using Rigging.Web.Settings;

namespace Rigging.Tests.Engine;

public sealed class DynamicDnsTests
{
    [Fact]
    public async Task A_new_public_IP_read_twice_moves_Riggings_records_and_the_kept_wildcard_and_apex_only()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(new AlertNetwork(_ => echo)));
        await AddAzureAsync(h);
        var dns = h.Get<DnsService>();
        Assert.Equal(DnsStates.Applied, (await dns.SaveAsync(null, "photos.one.example.com", "203.0.113.7", EngineHarness.Admin, h.Ct)).State);
        Assert.Equal(DnsStates.Applied, (await dns.SaveAsync(null, "elsewhere.one.example.com", "198.51.100.50", EngineHarness.Admin, h.Ct)).State);
        h.Azure.AddA("*", "203.0.113.7", ttl: 300, metadata: new System.Text.Json.Nodes.JsonObject { ["owner"] = "someone" });
        h.Azure.AddA("@", "203.0.113.7");
        h.Azure.AddA("theirs", "203.0.113.7");
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await PublicAddressSettings.SetAsync(db, [IPAddress.Parse("203.0.113.7"), IPAddress.Parse("2001:db8::7")], "admin alex", null, h.Ct);
            Assert.Null(await new DynamicDnsSettings { Enabled = true, Source = WanSource.Echo, EchoUrl = "https://ip.example.com/" }
                .SaveAsync(db, "admin alex", null, h.Ct));
            return 0;
        });
        var watcher = Ready(h.Get<DynamicDnsWatcher>());

        // The records that aren't Rigging's but point at the address are offered; ticking one needs a step-up.
        var offered = await watcher.CandidatesAsync(h.Ct);
        Assert.Equal(["*.one.example.com", "one.example.com", "theirs.one.example.com"], offered.Select(c => c.FullName).Order(StringComparer.Ordinal));
        Assert.Equal((true, (string?)null), await watcher.KeepAsync("*.one.example.com", true, new Actor("admin alex"), "no-session", h.Ct));
        await KeepAsync(h, watcher, "*.one.example.com");
        await KeepAsync(h, watcher, "one.example.com");
        h.HomeIp = "203.0.113.8";

        // One read moves nothing.
        var first = await watcher.CheckAsync(h.Ct);
        Assert.Contains("which is new", first!.Message, StringComparison.Ordinal);
        Assert.Equal("203.0.113.7", h.Azure.A("*"));

        var check = await watcher.CheckAsync(h.Ct);

        Assert.True(check!.Ok, check.Message);
        Assert.Equal(("203.0.113.8", "203.0.113.8", "203.0.113.8"), (h.Azure.A("photos"), h.Azure.A("*"), h.Azure.A("@")));
        Assert.Equal(("198.51.100.50", "203.0.113.7"), (h.Azure.A("elsewhere"), h.Azure.A("theirs")));
        // Kept records keep their own metadata and TTL and get no Rigging mark; Rigging's own stays Rigging's.
        var wildcard = h.Azure.Properties("*")!;
        Assert.Equal(300, (long)wildcard["TTL"]!);
        Assert.Equal("someone", (string?)wildcard["metadata"]!["owner"]);
        Assert.Null(wildcard["metadata"]!["rigging"]);
        Assert.True(h.Azure.Marked("photos"));
        var audit = await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            Assert.Equal(["203.0.113.8", "2001:db8::7"], (await PublicAddressSettings.GetAsync(db, h.Ct)).Select(a => a.ToString()));
            return await db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.ChangedAction).ToListAsync(h.Ct);
        });
        var changed = Assert.Single(audit);
        Assert.StartsWith("Your public IP changed from 203.0.113.7 to 203.0.113.8. Updated ", changed.Details, StringComparison.Ordinal);
        var alert = AlertWatcher.Classify(changed)!;
        Assert.Equal(AlertEvent.PublicAddressChanged, alert.Event);
        Assert.True(alert.Tier0);

        // Nothing changed since: no new audit entry, and no write.
        var again = await watcher.CheckAsync(h.Ct);
        Assert.Equal("Your public IP is still 203.0.113.8.", again!.Message);
        Assert.Single(await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.ChangedAction).ToListAsync(h.Ct)));
    }

    [Fact]
    public async Task The_agent_moves_only_Riggings_records_and_ones_on_its_own_list_between_public_addresses()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AddAzureAsync(h);
        Ready(h.Get<DynamicDnsWatcher>());
        h.Azure.AddA("*", "203.0.113.7");
        var dns = h.Get<DnsService>();

        // The control plane asking isn't enough: the record isn't Rigging's and the agent wasn't told to keep it.
        var refused = await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.7", "203.0.113.8", EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Refused, refused.State);
        Assert.Contains("dynamic DNS list", refused.Message, StringComparison.Ordinal);
        Assert.Equal("203.0.113.7", h.Azure.A("*"));

        Assert.Equal(DnsStates.Applied, (await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct)).State);
        Assert.Equal(DnsStates.Refused, (await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.7", "192.168.1.10", EngineHarness.Admin, h.Ct)).State);
        Assert.Equal(DnsStates.Refused, (await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.7", "100.64.0.1", EngineHarness.Admin, h.Ct)).State);
        Assert.Equal("203.0.113.7", h.Azure.A("*"));
        h.HomeIp = "203.0.113.8";
        Assert.Equal(DnsStates.Applied, (await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.7", "203.0.113.8", EngineHarness.Admin, h.Ct)).State);
        Assert.Equal("203.0.113.8", h.Azure.A("*"));
        h.HomeIp = "203.0.113.9";

        // Taken off the list, it's refused again.
        Assert.Equal(DnsStates.Applied, (await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", false, EngineHarness.Admin, h.Ct)).State);
        Assert.Equal(DnsStates.Refused, (await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.8", "203.0.113.9", EngineHarness.Admin, h.Ct)).State);
    }

    [Fact]
    public async Task The_agent_only_moves_a_record_to_the_address_it_reads_itself()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AddAzureAsync(h);
        Ready(h.Get<DynamicDnsWatcher>());
        Assert.Equal(DnsStates.Applied, (await h.Get<DnsService>().SaveAsync(null, "photos.one.example.com", "203.0.113.7", EngineHarness.Admin, h.Ct)).State);
        var dns = h.Get<DnsService>();
        Task<DnsChange> FollowAsync(string to) =>
            dns.FollowAsync(h.HostId, "one.example.com", "photos.one.example.com", "203.0.113.7", to, EngineHarness.Admin, h.Ct);

        h.HomeIp = "203.0.113.8";
        var wrong = await FollowAsync("198.51.100.50");
        Assert.Equal(DnsStates.Refused, wrong.State);
        Assert.Contains("reads this network's public IP address as 203.0.113.8, not 198.51.100.50", wrong.Message, StringComparison.Ordinal);

        // All different, then only one answering, then answers that are no public address.
        h.HomeIpByService["api.ipify.org"] = "203.0.113.8";
        h.HomeIpByService["checkip.amazonaws.com"] = "203.0.113.9";
        h.HomeIpByService["ipv4.icanhazip.com"] = "203.0.113.10";
        var disagreeing = await FollowAsync("203.0.113.8");
        Assert.Contains("they didn't agree", disagreeing.Message, StringComparison.Ordinal);

        h.HomeIpByService["checkip.amazonaws.com"] = null;
        h.HomeIpByService["ipv4.icanhazip.com"] = null;
        Assert.Contains("only one answered", (await FollowAsync("203.0.113.8")).Message, StringComparison.Ordinal);

        h.HomeIpByService["api.ipify.org"] = "192.168.1.10";
        Assert.Contains("none answered", (await FollowAsync("203.0.113.8")).Message, StringComparison.Ordinal);
        Assert.Equal("203.0.113.7", h.Azure.A("photos"));

        // Two agreeing are enough, whatever the third says.
        h.HomeIpByService["api.ipify.org"] = "203.0.113.8";
        h.HomeIpByService["checkip.amazonaws.com"] = "203.0.113.8";
        h.HomeIpByService["ipv4.icanhazip.com"] = "203.0.113.9";
        Assert.Equal(DnsStates.Applied, (await FollowAsync("203.0.113.8")).State);
        Assert.Equal("203.0.113.8", h.Azure.A("photos"));
    }

    [Fact]
    public async Task The_agent_only_keeps_a_record_on_its_own_networks_address()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AddAzureAsync(h);
        Ready(h.Get<DynamicDnsWatcher>());
        h.Azure.AddA("*", "198.51.100.50");
        var dns = h.Get<DnsService>();
        Task<DnsChange> KeepWildcardAsync() => dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct);

        var elsewhere = await KeepWildcardAsync();
        Assert.Equal(DnsStates.Refused, elsewhere.State);
        Assert.Contains("not 198.51.100.50", elsewhere.Message, StringComparison.Ordinal);

        h.HomeIpByService["api.ipify.org"] = null;
        h.HomeIpByService["checkip.amazonaws.com"] = null;
        h.Azure.AddA("*", "203.0.113.7");
        Assert.Contains("couldn't confirm", (await KeepWildcardAsync()).Message, StringComparison.Ordinal);
        Assert.Empty(h.AgentAlerts);
        var list = await dns.FollowListAsync(h.HostId, h.Ct);
        Assert.Empty(list!.Names);
        Assert.Empty(list.Pending);
    }

    [Fact]
    public async Task A_kept_record_only_moves_off_an_address_that_was_this_networks()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AddAzureAsync(h);
        Ready(h.Get<DynamicDnsWatcher>());
        h.Azure.AddA("*", "203.0.113.7");
        var dns = h.Get<DnsService>();
        Task<DnsChange> KeepWildcardAsync() => dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct);
        Task<DnsChange> FollowAsync(string from, string to) =>
            dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", from, to, EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Applied, (await KeepWildcardAsync()).State);

        // Pointed somewhere else afterwards: it isn't pulled back, and ticking it again is refused too.
        h.Azure.AddA("*", "198.51.100.50");
        var pulled = await FollowAsync("198.51.100.50", "203.0.113.7");
        Assert.Equal(DnsStates.Refused, pulled.State);
        Assert.Contains("never read as this network's", pulled.Message, StringComparison.Ordinal);
        Assert.Equal(DnsStates.Refused, (await KeepWildcardAsync()).State);
        Assert.Equal("198.51.100.50", h.Azure.A("*"));

        // Back on the address, it follows through one change and then the next.
        h.Azure.AddA("*", "203.0.113.7");
        h.HomeIp = "203.0.113.8";
        Assert.Equal(DnsStates.Applied, (await FollowAsync("203.0.113.7", "203.0.113.8")).State);
        h.HomeIp = "203.0.113.9";
        Assert.Equal(DnsStates.Applied, (await FollowAsync("203.0.113.8", "203.0.113.9")).State);
    }

    [Fact]
    public async Task A_list_that_cant_be_saved_doesnt_stop_a_move()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AddAzureAsync(h);
        Ready(h.Get<DynamicDnsWatcher>());
        h.Azure.AddA("*", "203.0.113.7");
        var dns = h.Get<DnsService>();
        Task<DnsChange> FollowAsync(string from, string to) =>
            dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", from, to, EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Applied, (await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct)).State);
        // The first move, with the keep in effect.
        h.HomeIp = "203.0.113.8";
        Assert.Equal(DnsStates.Applied, (await FollowAsync("203.0.113.7", "203.0.113.8")).State);

        // A folder where the list's temporary file goes: every save fails from here on. The next move still happens, and so
        // does the one after it, off an address that was never saved.
        Directory.CreateDirectory(Path.Combine(h.StateDirectory, "dns-follow.json.tmp"));
        h.HomeIp = "203.0.113.9";
        Assert.Equal(DnsStates.Applied, (await FollowAsync("203.0.113.8", "203.0.113.9")).State);
        h.HomeIp = "203.0.113.10";
        Assert.Equal(DnsStates.Applied, (await FollowAsync("203.0.113.9", "203.0.113.10")).State);
    }

    [Fact]
    public async Task A_move_the_agent_refuses_says_why_on_the_card()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(new AlertNetwork(_ => echo)));
        await AddAzureAsync(h);
        Assert.Equal(DnsStates.Applied, (await h.Get<DnsService>().SaveAsync(null, "photos.one.example.com", "203.0.113.7", EngineHarness.Admin, h.Ct)).State);
        await EnableAsync(h, "203.0.113.7");
        var watcher = Ready(h.Get<DynamicDnsWatcher>());

        await watcher.CheckAsync(h.Ct);
        var check = await watcher.CheckAsync(h.Ct);

        Assert.False(check!.Ok);
        Assert.Contains("Couldn't update photos.one.example.com", check.Message, StringComparison.Ordinal);
        Assert.Contains("reads this network's public IP address as 203.0.113.7, not 203.0.113.8", check.Message, StringComparison.Ordinal);
        Assert.Equal("203.0.113.7", h.Azure.A("photos"));
    }

    [Fact]
    public async Task A_new_keep_needs_the_hosts_own_alerts_waits_15_minutes_and_is_alerted_twice()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AddAzureAsync(h);
        Ready(h.Get<DynamicDnsWatcher>());
        h.Azure.AddA("*", "203.0.113.7");
        var dns = h.Get<DnsService>();

        h.AgentAlertsWorking = false;
        var refused = await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Refused, refused.State);
        Assert.StartsWith("Set up this host's own alerts first", refused.Message, StringComparison.Ordinal);
        Assert.Contains(AgentAlertWords.Where, refused.Message, StringComparison.Ordinal);
        Assert.True(Rigging.Web.Components.Parts.HostAlertRefusal.IsAbout(refused.Message));
        Assert.Empty(h.AgentAlerts);

        h.AgentAlertsWorking = true;
        h.AgentDns.KeepDelay = TimeSpan.FromMinutes(15);
        Assert.Equal(DnsStates.Applied, (await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct)).State);
        Assert.Contains("asked to follow", Assert.Single(h.AgentAlerts).Title, StringComparison.Ordinal);
        var waiting = Assert.Single((await dns.FollowListAsync(h.HostId, h.Ct))!.Pending);
        Assert.Equal("*.one.example.com", waiting.Name);
        Assert.Equal(waiting.RequestedAt + TimeSpan.FromMinutes(15), waiting.At);
        Assert.Equal(DnsStates.Refused, (await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.7", "203.0.113.8", EngineHarness.Admin, h.Ct)).State);

        // Cancelled at once; asked again and the wait over, it takes effect and says so.
        Assert.Equal(DnsStates.Applied, (await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", false, EngineHarness.Admin, h.Ct)).State);
        Assert.Empty((await dns.FollowListAsync(h.HostId, h.Ct))!.Pending);
        Assert.Equal(DnsStates.Applied, (await dns.KeepAsync(h.HostId, "one.example.com", "*.one.example.com", true, EngineHarness.Admin, h.Ct)).State);
        h.AgentDns.KeepDelay = TimeSpan.Zero;
        Assert.Equal(["*.one.example.com"], (await dns.FollowListAsync(h.HostId, h.Ct))!.Names);
        Assert.Contains("now follows", h.AgentAlerts.Last().Title, StringComparison.Ordinal);
        Assert.Equal(3, h.AgentAlerts.Count);
        h.HomeIp = "203.0.113.8";
        Assert.Equal(DnsStates.Applied, (await dns.FollowAsync(h.HostId, "one.example.com", "*.one.example.com", "203.0.113.7", "203.0.113.8", EngineHarness.Admin, h.Ct)).State);
    }

    [Fact]
    public async Task A_kept_record_changed_by_someone_else_is_left_alone_and_shown_as_a_problem()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(new AlertNetwork(_ => echo)));
        await AddAzureAsync(h);
        h.Azure.AddA("*", "203.0.113.7");
        await EnableAsync(h, "203.0.113.7");
        var watcher = Ready(h.Get<DynamicDnsWatcher>());
        await KeepAsync(h, watcher, "*.one.example.com");
        h.Azure.AddA("*", "198.51.100.9");

        await watcher.CheckAsync(h.Ct);
        var check = await watcher.CheckAsync(h.Ct);

        Assert.False(check!.Ok);
        Assert.Contains("Left *.one.example.com alone", check.Message, StringComparison.Ordinal);
        Assert.Equal("198.51.100.9", h.Azure.A("*"));
        var kept = Assert.Single(await watcher.CandidatesAsync(h.Ct));
        Assert.NotNull(kept.Problem);
        Assert.Single(await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.KeptChangedAction).ToListAsync(h.Ct)));
    }

    [Fact]
    public async Task Records_move_at_most_once_an_hour_and_a_faster_change_is_held_and_alerted()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var h = await EngineHarness.StartAsync(s => s.AddSingleton(new AlertNetwork(_ => echo)));
        await AddAzureAsync(h);
        Assert.Equal(DnsStates.Applied, (await h.Get<DnsService>().SaveAsync(null, "photos.one.example.com", "203.0.113.7", EngineHarness.Admin, h.Ct)).State);
        await EnableAsync(h, "203.0.113.7");
        var watcher = Ready(h.Get<DynamicDnsWatcher>());
        watcher.MoveEvery = TimeSpan.FromHours(1);
        h.HomeIp = "203.0.113.8";
        await watcher.CheckAsync(h.Ct);
        await watcher.CheckAsync(h.Ct);
        Assert.Equal("203.0.113.8", h.Azure.A("photos"));

        echo.Answer = "203.0.113.9";
        await watcher.CheckAsync(h.Ct);
        var held = await watcher.CheckAsync(h.Ct);

        Assert.False(held!.Ok);
        Assert.Contains("holds them", held.Message, StringComparison.Ordinal);
        Assert.Equal("203.0.113.8", h.Azure.A("photos"));
        var entry = Assert.Single(await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.HeldAction).ToListAsync(h.Ct)));
        Assert.True(AlertWatcher.Classify(entry)!.Tier0);
        await watcher.CheckAsync(h.Ct);
        Assert.Single(await AgentTestHost.WithDbAsync(h.App, db => db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.HeldAction).ToListAsync(h.Ct)));
    }

    [Fact]
    public async Task A_second_listed_address_is_never_collapsed_into_the_first()
    {
        var echo = new Echo { Answer = "203.0.113.7" };
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton(new AlertNetwork(_ => echo))));
        await EnableAsync(app, "203.0.113.7, 203.0.113.20");
        var watcher = Ready(app.Services.GetRequiredService<DynamicDnsWatcher>());

        Assert.Equal("Your public IP is still 203.0.113.7.", (await watcher.CheckAsync(Ct))!.Message);
        Assert.Equal(2, (await AgentTestHost.WithDbAsync(app, db => PublicAddressSettings.GetAsync(db, Ct))).Count);

        // A new address with two listed: Rigging can't tell which one it replaces, so nothing moves.
        echo.Answer = "203.0.113.30";
        await watcher.CheckAsync(Ct);
        var check = await watcher.CheckAsync(Ct);
        Assert.False(check!.Ok);
        Assert.Contains("several IPv4 addresses", check.Message, StringComparison.Ordinal);
        Assert.Equal(["203.0.113.7", "203.0.113.20"], (await AgentTestHost.WithDbAsync(app, db => PublicAddressSettings.GetAsync(db, Ct))).Select(a => a.ToString()));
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
        var watcher = Ready(h.Get<DynamicDnsWatcher>());

        // Nothing known yet, so the address (read twice) only becomes Your public IP.
        await watcher.CheckAsync(h.Ct);
        var first = await watcher.CheckAsync(h.Ct);
        Assert.Equal("Your public IP is 203.0.113.7. Rigging's records will follow it from now on.", first!.Message);
        Assert.Empty(h.DuckDns.Queries);

        h.UniFi.WanIp = h.HomeIp = "198.51.100.20";
        await watcher.CheckAsync(h.Ct);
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
        await using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton(new AlertNetwork(_ => echo))));
        await EnableAsync(app, "203.0.113.7");
        var watcher = Ready(app.Services.GetRequiredService<DynamicDnsWatcher>());
        var check = await watcher.CheckAsync(Ct);
        await watcher.CheckAsync(Ct);

        Assert.False(check!.Ok);
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        Assert.Equal("203.0.113.7", Assert.Single(await PublicAddressSettings.GetAsync(db, Ct)).ToString());
        Assert.Single(await db.Audit.AsNoTracking().Where(a => a.Action == DynamicDnsWatcher.UnreadableAction).ToListAsync(Ct));
        Assert.Null(AlertWatcher.Classify(await db.Audit.AsNoTracking().FirstAsync(a => a.Action == DynamicDnsWatcher.UnreadableAction, Ct)));
    }

    [Fact]
    public async Task Switched_off_it_asks_nobody()
    {
        var echo = new Echo { Answer = "203.0.113.8" };
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton(new AlertNetwork(_ => echo))));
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

    [Theory]
    [InlineData("192.0.2.1")]
    [InlineData("198.51.100.1")]
    [InlineData("203.0.113.1")]
    [InlineData("192.88.99.1")]
    [InlineData("10.0.0.1")]
    [InlineData("100.64.0.1")]
    public void Documentation_private_and_relay_addresses_are_never_a_public_IP(string address) =>
        Assert.False(DynamicDnsWatcher.IsPublic(IPAddress.Parse(address), allowDocumentation: false));

    [Fact]
    public void The_summary_names_what_moved_and_what_is_left()
    {
        Assert.Equal("No record needed changing.", DynamicDnsWatcher.Summary([], []));
        Assert.Equal("Updated a, b, c, d, e and 2 more. Couldn't update x yet; Rigging tries again in 5 minutes.",
            DynamicDnsWatcher.Summary(["a", "b", "c", "d", "e", "f", "g"], ["x"]));
        Assert.True(DynamicDnsWatcher.IsPublic(IPAddress.Parse("8.8.8.8"), allowDocumentation: false));
    }

    [Theory]
    [InlineData("one.example.com", "@")]
    [InlineData("*.one.example.com", "*")]
    [InlineData("*", "*")]
    [InlineData("*.lab.one.example.com", "*.lab")]
    [InlineData("photos.one.example.com", "photos")]
    public void A_followed_record_may_be_the_apex_or_a_wildcard(string name, string relative) =>
        Assert.Equal(relative, Rigging.Agent.Dns.DnsNames.FollowName(name, "one.example.com"));

    [Theory]
    [InlineData("_acme-challenge.one.example.com")]
    [InlineData("photos.other.example.com")]
    [InlineData("**.one.example.com")]
    public void A_followed_record_is_still_a_valid_name_in_the_zone(string name) =>
        Assert.Throws<Rigging.Agent.AgentRefusal>(() => Rigging.Agent.Dns.DnsNames.FollowName(name, "one.example.com"));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Example addresses are documentation ones, and checks run back to back here.
    private static DynamicDnsWatcher Ready(DynamicDnsWatcher watcher)
    {
        watcher.AllowDocumentationAddresses = true;
        Rigging.Agent.Dns.DnsRecords.AllowDocumentationAddresses = true;
        watcher.ConfirmAfter = TimeSpan.Zero;
        watcher.MoveEvery = TimeSpan.Zero;
        return watcher;
    }

    private static async Task KeepAsync(EngineHarness h, DynamicDnsWatcher watcher, string name)
    {
        var session = await StepUpSessionAsync(h);
        Assert.Equal((false, (string?)null), await watcher.KeepAsync(name, true, new Actor("admin alex"), session, h.Ct));
    }

    // A session that has just confirmed it's the admin with a two-factor code (as RecoveryKeyFlowTests does).
    private static async Task<string> StepUpSessionAsync(EngineHarness h)
    {
        var secret = Rigging.Web.Auth.Totp.NewSecret();
        var session = Rigging.Web.Auth.AdminSessions.HashToken(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)));
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            var protector = Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions.CreateProtector(
                h.App.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), Rigging.Web.Auth.SignInFlow.TotpPurpose);
            var admin = new Admin
            {
                UserName = "dyn" + Guid.NewGuid().ToString("N")[..8], PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow, CredentialStamp = "stamp",
                TotpSecretProtected = protector.Protect(Rigging.Web.Auth.Totp.ToBase32(secret)),
            };
            db.Admins.Add(admin);
            await db.SaveChangesAsync(h.Ct);
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession
            {
                Id = session, AdminId = admin.Id, CreatedAt = now, LastSeenAt = now, ExpiresAt = now + Rigging.Web.Auth.AdminSessions.IdleTimeout,
            });
            return await db.SaveChangesAsync(h.Ct);
        });
        var code = Rigging.Web.Auth.Totp.Code(secret, Rigging.Web.Auth.Totp.StepAt(DateTimeOffset.UtcNow));
        Assert.True(await h.Get<Rigging.Web.Auth.StepUp>().ConfirmCodeAsync(session, code, Rigging.Web.Auth.ConfirmGroup.DynamicDns, EngineHarness.Admin.Address, h.Ct));
        return session;
    }

    private static Task<int> EnableAsync(EngineHarness h, string listed) => EnableAsync(h.App, listed);

    private static Task<int> EnableAsync(Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> app, string listed) =>
        AgentTestHost.WithDbAsync(app, async db =>
        {
            Assert.Null(PublicAddressSettings.TryParse(listed, out var addresses));
            await PublicAddressSettings.SetAsync(db, addresses, "admin alex", null, Ct);
            Assert.Null(await new DynamicDnsSettings { Enabled = true, Source = WanSource.Echo, EchoUrl = "https://ip.example.com/" }
                .SaveAsync(db, "admin alex", null, Ct));
            return 0;
        });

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
