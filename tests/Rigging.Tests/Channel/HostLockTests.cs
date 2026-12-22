using System.Net;
using System.Net.Http.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;

namespace Rigging.Tests.Channel;

public sealed class HostLockTests
{
    private static readonly TimeSpan Settle = TimeSpan.FromMilliseconds(300);

    [Fact]
    public async Task Removal_waits_for_an_inventory_save_and_leaves_no_inventory()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        var hostId = await PairNewHostAsync(app);
        var locks = app.Services.GetRequiredService<HostLocks>();
        var refresh = app.Services.GetServices<IHostedService>().OfType<InventoryRefresh>().Single();
        var facts = new HostFacts("0.1.0", "Linux", "x64", "27.0", null, null, DateTimeOffset.UtcNow);
        var snapshot = new InventorySnapshot(DateTimeOffset.UtcNow, []);

        // A save and a removal arrive together while the host's lock is busy; neither may run inside the other.
        var held = await locks.AcquireAsync(hostId, ct);
        var save = refresh.SaveAsync(hostId, facts, snapshot, ct);
        var remove = AgentTestHost.WithDbAsync(app, db => app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, hostId, ct));
        await Task.Delay(Settle, ct);
        Assert.False(save.IsCompleted);
        Assert.False(remove.IsCompleted);

        held.Dispose();
        await Task.WhenAll(save, remove);

        Assert.True(await remove);
        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => db.Inventories.ToListAsync(ct)));

        // A refresh that got its answer before the removal doesn't bring the inventory back.
        Assert.False(await refresh.SaveAsync(hostId, facts, snapshot, ct));
        Assert.Empty(await AgentTestHost.WithDbAsync(app, db => db.Inventories.ToListAsync(ct)));
    }

    [Fact]
    public async Task Concurrent_re_pairs_leave_the_database_and_the_pinned_key_agreeing()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        var hostId = await PairNewHostAsync(app);
        var original = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(ct));
        var codeA = await AgentTestHost.NewCodeAsync(app);
        var codeB = await AgentTestHost.NewCodeAsync(app);
        var locks = app.Services.GetRequiredService<HostLocks>();
        var connections = app.Services.GetRequiredService<AgentConnections>();
        var http = app.CreateClient();

        var held = await locks.AcquireAsync(hostId, ct);
        var pairA = AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(codeA.Code));
        var pairB = AgentTestHost.PairAsync(http, AgentTestHost.NewRequest(codeB.Code));
        await Task.Delay(Settle, ct);

        // Both wait for the host: nothing is changed yet.
        Assert.False(pairA.IsCompleted);
        Assert.False(pairB.IsCompleted);
        var unchanged = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(ct));
        Assert.Equal(original.AgentSigningKey, unchanged.AgentSigningKey);

        held.Dispose();
        using var a = await pairA;
        using var b = await pairB;
        Assert.Equal(HttpStatusCode.OK, a.StatusCode);
        Assert.Equal(HttpStatusCode.OK, b.StatusCode);

        var host = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(ct));
        Assert.NotEqual(original.AgentSigningKey, host.AgentSigningKey);
        Assert.Equal(host.AgentSigningKey, connections.PinnedKey(hostId));
    }

    private static async Task<string> PairNewHostAsync(Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> app)
    {
        var code = await AgentTestHost.NewCodeAsync(app);
        using var response = await AgentTestHost.PairAsync(app.CreateClient(), AgentTestHost.NewRequest(code.Code));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var paired = await response.Content.ReadFromJsonAsync<PairResponse>(RiggingJson.Options, TestContext.Current.CancellationToken);
        return paired!.HostId;
    }
}
