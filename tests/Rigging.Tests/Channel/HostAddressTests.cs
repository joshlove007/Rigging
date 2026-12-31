using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Hosting;
using Rigging.Web.Status;

namespace Rigging.Tests.Channel;

public sealed class HostAddressTests
{
    [Fact]
    public void On_the_hosts_own_network_the_agent_reads_the_interfaces_with_a_gateway()
    {
        var interfaces = new[]
        {
            new HostInterface("eth0", true, [IPAddress.Parse("192.168.1.10"), IPAddress.Parse("fe80::1")]),
            new HostInterface("docker0", false, [IPAddress.Parse("172.17.0.1")]),
            new HostInterface("tailscale0", false, [IPAddress.Parse("100.64.0.2")]),
        };
        var reader = new HostAddressReader(Env(("DOTNET_RUNNING_IN_CONTAINER", "true")), () => interfaces);

        Assert.Equal(["192.168.1.10"], reader.Read());
    }

    [Fact]
    public void In_a_bridged_container_only_the_pairing_commands_reading_counts()
    {
        var interfaces = new[] { new HostInterface("eth0", true, [IPAddress.Parse("172.17.0.2")]) };

        Assert.Empty(new HostAddressReader(Env(("DOTNET_RUNNING_IN_CONTAINER", "true")), () => interfaces).Read());
        Assert.Equal(["192.168.1.10"], new HostAddressReader(
            Env(("DOTNET_RUNNING_IN_CONTAINER", "true"), (HostAddressReader.HintVariable, "192.168.1.10")), () => interfaces).Read());
    }

    [Theory]
    [InlineData("192.168.1.20", null, "192.168.1.20")]
    [InlineData("::ffff:192.168.1.20", null, "192.168.1.20")]
    [InlineData("192.168.1.20", "192.168.1.20", "192.168.1.20")]
    [InlineData("192.168.1.20", "203.0.113.5", null)] // A proxy Rigging wasn't told about added the header.
    [InlineData("192.168.1.1", null, null)] // Our own gateway: rewritten on the way.
    [InlineData("192.168.65.1", null, null)] // Docker Desktop's network.
    [InlineData("127.0.0.1", null, null)]
    [InlineData("203.0.113.5", null, null)]
    public void A_connections_source_counts_only_when_it_can_be_the_hosts_own(string source, string? forwarded, string? expected)
    {
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(source);
        if (forwarded is not null)
        {
            context.Request.Headers["X-Forwarded-For"] = forwarded;
        }

        TrustedProxies.Resolve(context, []);

        Assert.Equal(expected, HostAddressDetection.FromConnection(context, [IPAddress.Parse("192.168.1.1")]));
    }

    [Fact]
    public void The_agents_addresses_come_first_and_container_ones_are_dropped()
    {
        NetworkInfo[] networks = [new("bridge", ["172.17.0.0/16"], "bridge"), new("lan", ["192.168.1.0/24"], "macvlan")];

        Assert.Equal(["192.168.1.10"], HostAddressDetection.Pick(["192.168.1.10", "172.17.0.1", "8.8.8.8", "nas.example.com"], "192.168.1.99", networks));
        Assert.Equal(["192.168.1.99"], HostAddressDetection.Pick(null, "192.168.1.99", networks));
        Assert.Empty(HostAddressDetection.Pick(null, "172.17.0.1", networks));
    }

    [Fact]
    public async Task What_was_found_is_used_until_something_is_typed_and_never_when_two_hosts_claim_it()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        await AgentTestHost.WithDbAsync(app, async db =>
        {
            foreach (var (id, name) in new[] { ("h1", "nas"), ("h2", "pi") })
            {
                db.Hosts.Add(new AgentHost { Id = id, Name = name, AgentSigningKey = id, Fingerprint = "f" });
            }

            return await db.SaveChangesAsync(ct);
        });
        var refresh = app.Services.GetServices<Microsoft.Extensions.Hosting.IHostedService>().OfType<InventoryRefresh>().Single();
        var snapshot = new InventorySnapshot(DateTimeOffset.UtcNow, []);
        Task<bool> Report(string id, string address) => refresh.SaveAsync(
            id, new HostFacts("0.1.0", "Linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow, Addresses: [address]), snapshot, ct);
        Task<HostWiring> Wiring(string id) => AgentTestHost.WithDbAsync(app, db => HostWirings.GetAsync(db, id, ct));

        await Report("h1", "192.168.1.10");
        await Report("h1", "192.168.1.10");
        var wiring = await Wiring("h1");
        Assert.Equal(["192.168.1.10"], wiring.Addresses);
        Assert.True(wiring.FromDetection);
        Assert.Empty(wiring.Typed);
        Assert.Single(await AgentTestHost.WithDbAsync(app, db => db.Audit.Where(a => a.Action == HostWirings.DetectedAction).ToListAsync(ct)));

        // A second host claiming the same address: neither is matched by it.
        await Report("h2", "192.168.1.10");
        Assert.Empty((await Wiring("h1")).Addresses);
        Assert.Empty((await Wiring("h2")).Addresses);
        // And each says why, naming the other.
        Assert.Equal(new AddressConflict("192.168.1.10", "pi", false), Assert.Single((await Wiring("h1")).Conflicts));
        Assert.Equal(new AddressConflict("192.168.1.10", "nas", false), Assert.Single((await Wiring("h2")).Conflicts));
        Assert.Contains("can't tell which is right", (await Wiring("h1")).Conflicts[0].Reason, StringComparison.Ordinal);

        // Typed wins, and takes the address from anyone who only claims it.
        await AgentTestHost.WithDbAsync(app, async db =>
        {
            await HostWirings.SetAsync(db, "h1", new HostWiring(false, null, ["192.168.1.10"]), "admin test", null, ct);
            return 0;
        });
        Assert.False((await Wiring("h1")).FromDetection);
        Assert.Equal(["192.168.1.10"], (await Wiring("h1")).Addresses);
        Assert.Empty((await Wiring("h2")).Addresses);
        // Clearing what was typed would bring the clash back, so the host that typed it is still told of it.
        Assert.False(Assert.Single((await Wiring("h1")).Conflicts).Typed);
        Assert.Equal(new AddressConflict("192.168.1.10", "nas", true), Assert.Single((await Wiring("h2")).Conflicts));

        Assert.True(await AgentTestHost.WithDbAsync(app, db => app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, "h2", null, ct)));
        Assert.False(await AgentTestHost.WithDbAsync(app, db => db.Settings.AnyAsync(s => s.Key == HostWirings.DetectedKey("h2"), ct)));

        // Removed and paired again: what was typed for the old row doesn't keep the address from the new one.
        Assert.True(await AgentTestHost.WithDbAsync(app, db => app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, "h1", null, ct)));
        await AgentTestHost.WithDbAsync(app, async db =>
        {
            db.Hosts.Add(new AgentHost { Id = "h3", Name = "nas", AgentSigningKey = "h3", Fingerprint = "f" });
            return await db.SaveChangesAsync(ct);
        });
        await Report("h3", "192.168.1.10");
        await Report("h3", "192.168.1.10");
        var again = await Wiring("h3");
        Assert.Equal(["192.168.1.10"], again.Addresses);
        Assert.True(again.FromDetection);
        Assert.Empty((await Wiring("h1")).Addresses);
    }

    private static Func<string, string?> Env(params (string Name, string Value)[] values) =>
        name => values.FirstOrDefault(v => v.Name == name).Value;
}
