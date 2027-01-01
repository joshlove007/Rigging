using System.Data.Common;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Agents;
using Rigging.Web.Certificates;
using Rigging.Web.Data;
using Rigging.Web.Status;
using Rigging.Web.Vpn;
using Inv = Rigging.Tests.Status.Inv;

namespace Rigging.Tests;

/// <summary>
/// Two writers of the same settings row at once. The first is held between reading the row and saving it while the
/// second runs. With the write lock taken before the read, the first goes on once the second is seen asking for that
/// lock; without it, once the second has run to the end. No test depends on how fast either gets there.
/// </summary>
public sealed class SettingsRaceTests
{
    [Fact]
    public async Task Two_vpn_watches_seeing_a_host_for_the_first_time_both_keep_their_look()
    {
        var hold = new HoldFirstInsert(VpnWatch.KeyPrefix + "h1");
        await using var factory = new RiggingFactory();
        await using var app = await StartAsync(factory, hold);
        using var one = Watch(app);
        using var two = Watch(app);

        await RaceAsync(app, hold, () => one.ObserveAsync("h1", VpnSnapshot(), Ct), () => two.ObserveAsync("h1", VpnSnapshot(), Ct));
        // The readings they asked for in the background.
        await one.SettledAsync("h1");
        await two.SettledAsync("h1");

        Assert.Equal(1, await RowsAsync(app, VpnWatch.KeyPrefix + "h1"));
    }

    [Fact]
    public async Task A_host_removed_while_its_vpns_are_looked_at_gets_no_row_written_back()
    {
        var hold = new HoldFirstInsert(VpnWatch.KeyPrefix + "h1");
        await using var factory = new RiggingFactory();
        await using var app = await StartAsync(factory, hold);
        using var watch = Watch(app);

        await RaceAsync(app, hold, () => watch.ObserveAsync("h1", VpnSnapshot(), Ct),
            async () => Assert.True(await AgentTestHost.WithDbAsync(app,
                db => app.Services.GetRequiredService<Hosts>().RemoveAsync(db, 1, "h1", null, Ct))));
        await watch.SettledAsync("h1");

        Assert.Equal(0, await RowsAsync(app, VpnWatch.KeyPrefix + "h1"));
    }

    [Fact]
    public async Task Two_first_saves_of_a_hosts_wiring_both_save()
    {
        var hold = new HoldFirstInsert(HostWirings.AddressesKey("h1"));
        await using var factory = new RiggingFactory();
        await using var app = await StartAsync(factory, hold);
        Task Save() => AgentTestHost.WithDbAsync(app, async db =>
        {
            await HostWirings.SetAsync(db, "h1", new HostWiring(false, null, ["192.168.1.10"]), "admin alex", null, Ct);
            return true;
        });

        await RaceAsync(app, hold, Save, Save);

        Assert.Equal(1, await RowsAsync(app, HostWirings.AddressesKey("h1")));
    }

    [Fact]
    public async Task Two_first_saves_of_certificate_test_mode_both_save()
    {
        var hold = new HoldFirstInsert(HomePortCertificates.TestModeKey);
        await using var factory = new RiggingFactory();
        await using var app = await StartAsync(factory, hold);
        var certificates = app.Services.GetRequiredService<HomePortCertificates>();
        Task Save() => certificates.SetTestModeAsync(true, EngineHarness.Admin, Ct);

        await RaceAsync(app, hold, Save, Save);

        Assert.Equal(1, await RowsAsync(app, HomePortCertificates.TestModeKey));
    }

    private static async Task RaceAsync(
        WebApplicationFactory<Program> app, HoldFirstInsert hold, Func<Task> first, Func<Task> second)
    {
        var one = Task.Run(first, Ct);
        await hold.Reached.WaitAsync(Patience, Ct);
        var two = hold.RunSecond(second);
        var locked = await WriteLockHeldAsync(app);
        try
        {
            // Nothing holds the second out without the lock, so it finishes while the first still waits.
            await (locked ? hold.SecondAskedForLock : two).WaitAsync(Patience, Ct);
        }
        finally
        {
            hold.Release();
        }

        await Task.WhenAll(one, two).WaitAsync(Patience, Ct);
        Assert.False(locked && hold.SecondGotLockEarly);
    }

    // Asks for the write lock on a connection of its own, giving up after a second.
    private static Task<bool> WriteLockHeldAsync(WebApplicationFactory<Program> app) => AgentTestHost.WithDbAsync(app, async db =>
    {
        var options = new SqliteConnectionStringBuilder(db.Database.GetConnectionString()) { DefaultTimeout = 1, Pooling = false };
        await using var connection = new SqliteConnection(options.ToString());
        await connection.OpenAsync(Ct);
        try
        {
            await using var transaction = connection.BeginTransaction();
            return false;
        }
        catch (SqliteException e) when (e.SqliteErrorCode == 5)
        {
            return true;
        }
    });

    private static async Task<WebApplicationFactory<Program>> StartAsync(RiggingFactory factory, HoldFirstInsert hold)
    {
        var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(
            services => services.ConfigureDbContext<RiggingDb>(o => o.AddInterceptors(hold))));
        await AgentTestHost.WithDbAsync(app, async db =>
        {
            db.Hosts.Add(new AgentHost { Id = "h1", Name = "nas", AgentSigningKey = "key", Fingerprint = "f" });
            return await db.SaveChangesAsync(Ct);
        });
        return app;
    }

    private static VpnWatch Watch(WebApplicationFactory<Program> app) => new(
        app.Services.GetRequiredService<IServiceScopeFactory>(), app.Services.GetRequiredService<AgentConnections>(),
        TimeProvider.System, app.Services.GetRequiredService<ILogger<VpnWatch>>());

    private static Contracts.InventorySnapshot VpnSnapshot() => Inv.Snapshot(
        Inv.Container("gluetun", "qmcgaw/gluetun:v3", risk: Inv.NoRisk with { CapAdd = ["NET_ADMIN"] }));

    private static Task<int> RowsAsync(WebApplicationFactory<Program> app, string key) =>
        AgentTestHost.WithDbAsync(app, db => db.Settings.CountAsync(s => s.Key == key, Ct));

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // Stops the first save that adds the row, after its context has read that there's none, and watches the second
    // writer ask for the write lock.
    private sealed class HoldFirstInsert(string key) : SaveChangesInterceptor, IDbTransactionInterceptor
    {
        private readonly TaskCompletionSource _reached = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _asked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly AsyncLocal<bool> _second = new();
        private int _held;

        public Task Reached => _reached.Task;

        public Task SecondAskedForLock => _asked.Task;

        public bool SecondGotLockEarly { get; private set; }

        public void Release() => _release.TrySetResult();

        public Task RunSecond(Func<Task> second) => Task.Run(
            () =>
            {
                _second.Value = true;
                return second();
            },
            Ct);

        public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData, InterceptionResult<int> result, CancellationToken cancellationToken = default)
        {
            if (eventData.Context!.ChangeTracker.Entries<Setting>().Any(e => e.State == EntityState.Added && e.Entity.Key == key)
                && Interlocked.Exchange(ref _held, 1) == 0)
            {
                _reached.SetResult();
                await _release.Task.WaitAsync(cancellationToken);
            }

            return result;
        }

        public ValueTask<InterceptionResult<DbTransaction>> TransactionStartingAsync(
            DbConnection connection, TransactionStartingEventData eventData, InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default)
        {
            if (_second.Value)
            {
                _asked.TrySetResult();
            }

            return ValueTask.FromResult(result);
        }

        public ValueTask<DbTransaction> TransactionStartedAsync(
            DbConnection connection, TransactionEndEventData eventData, DbTransaction result,
            CancellationToken cancellationToken = default)
        {
            SecondGotLockEarly |= _second.Value && !_release.Task.IsCompleted;
            return ValueTask.FromResult(result);
        }
    }

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(30);
}
