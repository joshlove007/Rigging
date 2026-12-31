using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;
using Rigging.Web.Settings;
using System.Net;

namespace Rigging.Tests.Engine;

public sealed class DuckDnsTests
{
    [Fact]
    public async Task DuckDNS_names_are_zones_whose_address_every_app_shares()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        var draft = new ConnectionDraft(ProviderCatalog.DuckDns, "Free",
            new Dictionary<string, string> { ["names"] = "MyHome.duckdns.org" },
            new Dictionary<string, string> { ["token"] = h.DuckDns.Token }, HostId: h.HostId);
        var tested = await connections.TestConnectionAsync(draft, h.Ct);
        Assert.True(tested.Ok, tested.Message);
        Assert.Empty(h.DuckDns.Queries);
        Assert.True((await connections.SaveConnectionAsync(draft, EngineHarness.Admin, h.Ct)).Ok);
        var dns = h.Get<DnsService>();

        var made = await dns.CreateAsync(h.HostId, "photos.myhome.duckdns.org", "auto", EngineHarness.Admin, h.Ct);
        var again = await dns.CreateAsync(h.HostId, "music.myhome.duckdns.org", "198.51.100.1", EngineHarness.Admin, h.Ct);
        var listed = await dns.ListAsync(null, h.Ct);
        h.DuckDns.Addresses.Clear();
        // Resolvers still calling it empty don't get it overwritten; saving the name itself does change it.
        var stale = await dns.CreateAsync(h.HostId, "tv.myhome.duckdns.org", "198.51.100.2", EngineHarness.Admin, h.Ct);
        var apex = await dns.SaveAsync(h.HostId, "@.myhome.duckdns.org", "198.51.100.3", EngineHarness.Admin, h.Ct);
        Assert.Equal((DnsStates.Unchanged, DnsStates.Applied), (stale.State, apex.State));
        Assert.Equal("198.51.100.3", h.DuckDns.Addresses["myhome"].ToString());
        var text = await dns.SetTxtAsync("myhome.duckdns.org", "challenge", EngineHarness.Admin, h.Ct);
        var removed = await dns.DeleteAsync(h.HostId, "photos.myhome.duckdns.org", "A", EngineHarness.Admin, h.Ct);

        Assert.Equal("myhome.duckdns.org", Assert.Single(await dns.ZonesAsync(h.Ct)).Zone);
        Assert.Equal((DnsStates.Applied, DnsStates.Unchanged), (made.State, again.State));
        Assert.Equal(["myhome.duckdns.org", "*.myhome.duckdns.org"], listed.Records.Select(r => r.FullName));
        Assert.Equal("203.0.113.9", Assert.Single(listed.Records[0].Values));
        Assert.Equal((DnsStates.Applied, DnsStates.Unchanged), (text.State, removed.State));
        Assert.Contains("txt=challenge", h.DuckDns.Queries[^1], StringComparison.Ordinal);

        var stored = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Details).ToListAsync(h.Ct)));
        Assert.DoesNotContain(h.DuckDns.Token, stored + h.AgentLog, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("myhome", "myhome")]
    [InlineData(" MyHome.duckdns.org. ", "myhome")]
    [InlineData("https://myhome.duckdns.org/", "myhome")]
    [InlineData("my-home2", "my-home2")]
    public void The_setup_takes_a_name_however_it_was_pasted(string text, string name) =>
        Assert.Equal((name, null), DuckDnsSetup.ParseName(text));

    [Theory]
    [InlineData("")]
    [InlineData("photos.myhome")]
    [InlineData("-myhome")]
    [InlineData("my_home")]
    public void The_setup_says_what_is_wrong_with_a_name(string text)
    {
        var (name, problem) = DuckDnsSetup.ParseName(text);
        Assert.Null(name);
        Assert.False(string.IsNullOrWhiteSpace(problem));
    }

    [Fact]
    public async Task The_setup_connects_a_name_and_points_it_at_the_host()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var setup = h.Get<DuckDnsSetup>();

        var done = await setup.ConnectAsync(h.HostId, "MyHome.duckdns.org", h.DuckDns.Token, EngineHarness.Admin, h.Ct);
        var again = await setup.ConnectAsync(h.HostId, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct);

        Assert.True(done is { Ok: true, AddressSet: true, Warning: false, Zone: "myhome.duckdns.org" }, done.Message);
        Assert.Equal("203.0.113.9", h.DuckDns.Addresses["myhome"].ToString());
        // It says what the name resolves to, not that it's "this host's public IP".
        Assert.Contains("now points at 203.0.113.9", done.Message, StringComparison.Ordinal);
        Assert.Equal("myhome.duckdns.org", Assert.Single(await h.Get<DnsService>().ZonesAsync(h.Ct)).Zone);
        Assert.False(again.Ok);
        Assert.Contains("already connected", again.Message, StringComparison.Ordinal);

        // The token goes only to the agent: not into Rigging's audit, the agent's log, or anything the page shows.
        var stored = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Details).ToListAsync(h.Ct)));
        Assert.DoesNotContain(h.DuckDns.Token, stored + h.AgentLog + done.Message + again.Message, StringComparison.Ordinal);
        var list = await h.Get<ConnectionsService>().ListConnectionsAsync(h.Ct);
        Assert.DoesNotContain(h.DuckDns.Token, System.Text.Json.JsonSerializer.Serialize(list), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_setup_uses_the_public_IP_from_Settings_as_Rig_does()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await PublicAddressSettings.SetAsync(db, [IPAddress.Parse("2001:db8::7"), IPAddress.Parse("198.51.100.7")], "admin josh", null, h.Ct);
            return 0;
        });

        var done = await h.Get<DuckDnsSetup>().ConnectAsync(h.HostId, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct);

        Assert.True(done is { Ok: true, AddressSet: true, Warning: false }, done.Message);
        Assert.Equal("198.51.100.7", h.DuckDns.Addresses["myhome"].ToString());
        Assert.Contains("198.51.100.7, your public IP from Settings", done.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_setup_warns_when_DuckDNS_saw_another_address_than_Settings_expects()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        // Only an IPv6 address is expected, so the IPv4 one is left to DuckDNS ("auto").
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            await PublicAddressSettings.SetAsync(db, [IPAddress.Parse("2001:db8::7")], "admin josh", null, h.Ct);
            return 0;
        });

        var done = await h.Get<DuckDnsSetup>().ConnectAsync(h.HostId, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct);

        Assert.True(done is { Ok: true, AddressSet: true, Warning: true }, done.Message);
        Assert.Contains("isn't one of the public IPs in Settings", done.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Two_setups_at_once_make_one_connection()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var setup = h.Get<DuckDnsSetup>();

        var both = await Task.WhenAll(
            setup.ConnectAsync(h.HostId, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct),
            setup.ConnectAsync(h.HostId, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct));

        Assert.Single(both, r => r.Ok);
        Assert.Contains("already connected", Assert.Single(both, r => !r.Ok).Message, StringComparison.Ordinal);
        var list = await h.Get<ConnectionsService>().ListConnectionsAsync(h.Ct);
        Assert.Single(list.Connections, c => c.Provider == ProviderCatalog.DuckDns);
    }

    [Fact]
    public async Task The_setup_waits_for_a_host_it_cannot_check()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        // A second paired host that never connects: it might keep myhome already.
        var code = await AgentTestHost.NewCodeAsync(h.App, "pc");
        var state = new Rigging.Agent.Channel.AgentState(Path.Combine(Path.GetDirectoryName(h.StateDirectory)!, "agent-state-offline"));
        using var output = new StringWriter();
        Assert.Equal(0, await Rigging.Agent.Channel.AgentPairing.PairAsync(
            h.App.CreateClient(), new Uri("http://localhost"), code.Code, state, TimeProvider.System, output, h.Ct));

        var done = await h.Get<DuckDnsSetup>().ConnectAsync(h.HostId, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct);

        Assert.False(done.Ok);
        Assert.Contains("can't tell whether myhome.duckdns.org is already connected", done.Message, StringComparison.Ordinal);
        Assert.Empty(h.DuckDns.Queries);
        var list = await h.Get<ConnectionsService>().ListConnectionsAsync(h.Ct);
        Assert.DoesNotContain(list.Connections, c => c.Provider == ProviderCatalog.DuckDns);
    }

    [Fact]
    public void Only_DuckDNS_saying_no_counts_as_a_refused_token()
    {
        Assert.True(DuckDnsSetup.TokenRefused(new(DnsStates.Refused, "myhome.duckdns.org", "A", "auto", DuckDnsAnswers.Refused)));
        // The agent or the channel refusing (busy, not connected, an old agent) says nothing about the token.
        foreach (var code in new[] { ChannelErrors.NotConnected, ChannelErrors.Busy, ChannelErrors.OpNotAllowed, ChannelErrors.BadArgs })
        {
            Assert.False(DuckDnsSetup.TokenRefused(new(DnsStates.Refused, "myhome.duckdns.org", "", "auto",
                Rigging.Web.Engine.AgentMessages.Describe(code))));
        }

        Assert.False(DuckDnsSetup.TokenRefused(new(DnsStates.Unknown, "myhome.duckdns.org", "A", "auto", DuckDnsAnswers.Refused)));
        Assert.False(DuckDnsSetup.TokenRefused(new(DnsStates.Refused, "myhome.duckdns.org", "", "auto", DnsService.NotSetUp)));
    }

    [Fact]
    public async Task A_token_DuckDNS_refuses_leaves_no_connection_behind()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var setup = h.Get<DuckDnsSetup>();

        var wrong = await setup.ConnectAsync(h.HostId, "myhome", "not-the-token", EngineHarness.Admin, h.Ct);
        var notYours = await setup.ConnectAsync(h.HostId, "someoneelse", h.DuckDns.Token, EngineHarness.Admin, h.Ct);
        var noHost = await setup.ConnectAsync(null, "myhome", h.DuckDns.Token, EngineHarness.Admin, h.Ct);

        Assert.False(wrong.Ok);
        Assert.Contains("Nothing was kept", wrong.Message, StringComparison.Ordinal);
        Assert.False(notYours.Ok);
        Assert.False(noHost.Ok);
        Assert.Empty(h.DuckDns.Addresses);
        var list = await h.Get<ConnectionsService>().ListConnectionsAsync(h.Ct);
        Assert.DoesNotContain(list.Connections, c => c.Provider == ProviderCatalog.DuckDns);
    }
}
