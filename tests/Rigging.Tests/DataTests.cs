using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Data;

namespace Rigging.Tests;

public sealed class DataTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public async Task Times_compare_and_order_in_the_database_across_offsets()
    {
        using var client = factory.CreateClient();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var ct = TestContext.Current.CancellationToken;
        var now = new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero);

        // 05:00-06:00 is 11:00 UTC (expired); 13:00+02:00 is 11:00 UTC too; 08:00-06:00 is 14:00 UTC (still valid).
        db.AdminSessions.AddRange(
            new AdminSession { Id = "a", AdminId = 1, ExpiresAt = new DateTimeOffset(2026, 12, 22, 5, 0, 0, TimeSpan.FromHours(-6)) },
            new AdminSession { Id = "b", AdminId = 1, ExpiresAt = new DateTimeOffset(2026, 12, 22, 13, 0, 0, TimeSpan.FromHours(2)) },
            new AdminSession { Id = "c", AdminId = 1, ExpiresAt = new DateTimeOffset(2026, 12, 22, 8, 0, 0, TimeSpan.FromHours(-6)), RevokedAt = null });
        await db.SaveChangesAsync(ct);

        var valid = await db.AdminSessions.Where(s => s.ExpiresAt > now && s.RevokedAt == null).Select(s => s.Id).ToListAsync(ct);
        var ordered = await db.AdminSessions.OrderByDescending(s => s.ExpiresAt).Select(s => s.Id).ToListAsync(ct);

        Assert.Equal(["c"], valid);
        Assert.Equal("c", ordered[0]);
    }

    [Fact]
    public async Task A_removed_host_frees_its_name()
    {
        using var client = factory.CreateClient();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var ct = TestContext.Current.CancellationToken;

        db.Hosts.Add(new AgentHost { Id = "h1", Name = "nas", AgentSigningKey = "k1", Fingerprint = "f", Removed = true });
        db.Hosts.Add(new AgentHost { Id = "h2", Name = "nas", AgentSigningKey = "k2", Fingerprint = "f" });
        await db.SaveChangesAsync(ct);

        db.Hosts.Add(new AgentHost { Id = "h3", Name = "nas", AgentSigningKey = "k3", Fingerprint = "f" });
        await Assert.ThrowsAsync<DbUpdateException>(() => db.SaveChangesAsync(ct));
    }
}
