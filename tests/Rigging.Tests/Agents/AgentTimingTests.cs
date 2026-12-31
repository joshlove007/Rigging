using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Agents;

public sealed class AgentTimingTests
{
    [Fact]
    public async Task It_comes_from_Compose_until_saved_survives_a_restart_and_stays_in_range()
    {
        await using var factory = new RiggingFactory();
        var first = factory.WithWebHostBuilder(b => b.UseSetting("Rigging:Agents:InventoryInterval", "00:02:00"));
        var timing = first.Services.GetRequiredService<AgentTiming>();
        Assert.Equal((TimeSpan.FromMinutes(2), TimeSpan.FromSeconds(30), false, false), (timing.Refresh, timing.Wait, timing.RefreshSaved, timing.WaitSaved));
        var changes = 0;
        timing.Changed += () => changes++;

        Assert.Equal(AgentTiming.RefreshRule, await timing.SetAsync(TimeSpan.FromSeconds(14), null, "admin alex", null, Ct));
        Assert.Equal(AgentTiming.RefreshRule, await timing.SetAsync(TimeSpan.FromMinutes(11), null, "admin alex", null, Ct));
        Assert.Equal(AgentTiming.WaitRule, await timing.SetAsync(null, TimeSpan.FromSeconds(9), "admin alex", null, Ct));
        Assert.Null(await timing.SetAsync(TimeSpan.FromSeconds(20), null, "admin alex", null, Ct));
        Assert.Equal((TimeSpan.FromSeconds(20), TimeSpan.FromSeconds(30), true, false), (timing.Refresh, timing.Wait, timing.RefreshSaved, timing.WaitSaved));
        Assert.Equal(1, changes);
        await first.DisposeAsync();

        await using var second = factory.WithWebHostBuilder(_ => { });
        var again = second.Services.GetRequiredService<AgentTiming>();
        Assert.Equal((TimeSpan.FromSeconds(20), true), (again.Refresh, again.RefreshSaved));
        Assert.Null(await again.SetAsync(null, null, "admin alex", null, Ct));
        Assert.Equal((TimeSpan.FromMinutes(1), false), (again.Refresh, again.RefreshSaved));

        // Only what changed is audited.
        await using var scope = second.Services.CreateAsyncScope();
        var audit = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking()
            .Where(a => a.Action == AgentTiming.SavedAction).OrderBy(a => a.Id).Select(a => a.Details).ToListAsync(Ct);
        Assert.Equal(["hosts are checked every 20 seconds", "how often hosts are checked is back to the server's setting"], audit);
    }
}
