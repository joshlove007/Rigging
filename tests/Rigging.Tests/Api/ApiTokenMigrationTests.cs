using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

public sealed class ApiTokenMigrationTests
{
    [Fact]
    public async Task A_database_at_Initial_upgrades_to_ApiTokens_and_keeps_its_rows()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrator = db.GetService<IMigrator>();
        var migrations = db.Database.GetMigrations().ToList();
        Assert.Contains("20261222090258_ApiTokens", migrations);

        await migrator.MigrateAsync(migrations.Single(m => m.EndsWith("_Initial", StringComparison.Ordinal)), cancellationToken: Ct);
        db.Admins.Add(new Admin { UserName = "before", PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync(Ct);

        await db.Database.MigrateAsync(Ct);

        Assert.Empty(await db.Database.GetPendingMigrationsAsync(Ct));
        Assert.True(await db.Admins.AnyAsync(a => a.UserName == "before", Ct));
        Assert.Equal(0, await db.ApiTokens.CountAsync(Ct));
    }
}
