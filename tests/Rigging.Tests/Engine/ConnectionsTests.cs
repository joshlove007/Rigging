using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;
using Rigging.Web.Connections;
using Rigging.Web.DnsRecords;
using Rigging.Web.Library;

namespace Rigging.Tests.Engine;

public sealed class ConnectionsTests
{
    [Fact]
    public async Task Settings_saved_from_the_UI_reach_the_agent_sealed_and_are_never_stored_or_returned()
    {
        Assert.SkipUnless(SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var connections = h.Get<ConnectionsService>();
        const string clientSecret = "azure-secret-value";

        var tested = await connections.TestArcaneAsync(h.HostId, new("http://arcane.test:3552"), h.Arcane.ApiKey, h.Ct);
        var arcane = await connections.SaveArcaneAsync(
            h.HostId, new("http://arcane.test:3552"), h.Arcane.ApiKey, clearKey: false, EngineHarness.Admin, h.Ct);
        var dns = await connections.SaveDnsAsync(h.HostId,
            new("tenant", Guid.NewGuid().ToString(), "rg", "lab.example.com", Guid.NewGuid().ToString()),
            clientSecret, clearSecret: false, EngineHarness.Admin, h.Ct);

        Assert.True(tested.Ok, tested.Message);
        Assert.True(arcane.Ok && dns.Ok, arcane.Message + dns.Message);
        var dnsTest = await connections.TestDnsAsync(h.HostId, null, null, h.Ct);
        Assert.True(dnsTest.Ok, dnsTest.Message);
        Assert.Equal(clientSecret, h.Azure.Secrets[^1]);

        var overview = await connections.GetAsync(h.Ct);
        var host = Assert.Single(overview.Hosts);
        Assert.True(host.Settings!.Arcane.Configured && host.Settings.Dns.Configured);
        Assert.Equal(SettingValue.Masked, host.Settings.Dns.ClientSecret.Value);

        var stored = await AgentTestHost.WithDbAsync(h.App, async db =>
            string.Join('\n', await db.Audit.Select(a => a.Action + " " + a.Details).ToListAsync(h.Ct))
            + string.Join('\n', await db.Settings.Select(s => s.Value).ToListAsync(h.Ct)));
        Assert.Contains("settings.dns", stored, StringComparison.Ordinal);
        Assert.DoesNotContain(clientSecret, stored + h.AgentLog, StringComparison.Ordinal);
        Assert.DoesNotContain(h.Arcane.ApiKey, stored + h.AgentLog, StringComparison.Ordinal);

        // The DNS service now finds this host and works without any approval.
        var records = h.Get<DnsService>();
        var made = await records.SaveAsync(null, "photos", "home.example.com", EngineHarness.Admin, h.Ct);
        Assert.Equal(DnsStates.Applied, made.State);
        Assert.Equal(DnsRecordOwner.Rigging, Assert.Single((await records.ListAsync(null, h.Ct)).Records).Owner);
        Assert.Equal(DnsStates.Applied, (await records.DeleteAsync(null, "photos", "CNAME", EngineHarness.Admin, h.Ct)).State);

        h.Docker.Containers = () => h.Arcane.Requests.Any(r => r.Line.EndsWith("action=up", StringComparison.Ordinal))
            ? [FakeDocker.Container("whoami", "traefik/whoami", "who")]
            : [];
        var library = h.Get<LibraryService>();
        Assert.Equal(h.HostId, Assert.Single((await library.FindHostsAsync(h.Ct)).Hosts).HostId);
        var installed = await library.InstallAsync(h.HostId, "whoami", "who", 8123, EngineHarness.Admin, null, h.Ct);
        Assert.Equal(LibraryStates.Running, installed.State);
    }
}
