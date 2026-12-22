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
        var remove = AgentTestHost.WithDbAsync(app, db => app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, hostId, null, ct));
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

    [Fact]
    public async Task A_replacement_for_a_removed_host_stays_locked_until_its_key_is_pinned()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        var hosts = app.Services.GetRequiredService<Hosts>();
        var locks = app.Services.GetRequiredService<HostLocks>();
        var connections = app.Services.GetRequiredService<AgentConnections>();

        // A re-pair code for a host that's removed before the code is used: pairing makes a replacement host.
        var oldId = await PairNewHostAsync(app);
        var code = await AgentTestHost.NewCodeAsync(app);
        Assert.Equal(oldId, code.RePairsHostId);
        Assert.True(await AgentTestHost.WithDbAsync(app, db => hosts.RemoveAsync(db, 1, oldId, null, ct)));

        // Hold the old host's lock, so the pairing waits there having already taken the replacement's lock.
        var held = await locks.AcquireAsync(oldId, ct);
        var pairing = AgentTestHost.PairAsync(app.CreateClient(), AgentTestHost.NewRequest(code.Code));
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
        patience.CancelAfter(TimeSpan.FromSeconds(30));
        string? newId;
        while ((newId = locks.Busy().FirstOrDefault(id => id != oldId)) is null)
        {
            await Task.Delay(10, patience.Token);
        }

        // Removing the replacement now has to wait until its pairing has committed and pinned its key.
        var removal = AgentTestHost.WithDbAsync(app, db => hosts.RemoveAsync(db, 1, newId, null, ct));
        await Task.Delay(Settle, ct);
        Assert.False(removal.IsCompleted);

        held.Dispose();
        using var response = await pairing;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var paired = await response.Content.ReadFromJsonAsync<PairResponse>(RiggingJson.Options, ct);
        Assert.Equal(newId, paired!.HostId);
        Assert.True(await removal);
        Assert.Null(connections.PinnedKey(newId));
        Assert.True((await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(h => h.Id == newId, ct))).Removed);
    }

    [Fact]
    public async Task A_code_burned_while_its_request_waits_for_the_host_is_not_redeemed()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory);
        var ct = TestContext.Current.CancellationToken;
        var locks = app.Services.GetRequiredService<HostLocks>();
        var hostId = await PairNewHostAsync(app);
        var before = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(ct));
        var code = await AgentTestHost.NewCodeAsync(app);

        // The request reads the code (to find its host) and then queues behind the host's lock.
        var held = await locks.AcquireAsync(hostId, ct);
        var pairing = AgentTestHost.PairAsync(app.CreateClient(), AgentTestHost.NewRequest(code.Code));
        using var patience = CancellationTokenSource.CreateLinkedTokenSource(ct);
        patience.CancelAfter(TimeSpan.FromSeconds(30));
        while (locks.Busy().Count < 2)
        {
            await Task.Delay(10, patience.Token);
        }

        // Meanwhile wrong guesses burn the code.
        await AgentTestHost.WithDbAsync(app, db => db.PairingCodes.ExecuteUpdateAsync(
            s => s.SetProperty(c => c.FailedAttempts, PairingCodes.MaxFailedAttempts), ct));
        held.Dispose();

        using var response = await pairing;
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("code-not-usable", await response.Content.ReadAsStringAsync(ct), StringComparison.Ordinal);
        var after = await AgentTestHost.WithDbAsync(app, db => db.Hosts.AsNoTracking().SingleAsync(ct));
        Assert.Equal(before.AgentSigningKey, after.AgentSigningKey);
        Assert.Null((await AgentTestHost.WithDbAsync(app, db => db.PairingCodes.AsNoTracking().SingleAsync(c => c.HostId == hostId, ct))).UsedAt);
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
