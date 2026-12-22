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
    public async Task A_database_from_before_ApiTokens_upgrades_and_keeps_its_rows()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrator = db.GetService<IMigrator>();
        var migrations = db.Database.GetMigrations().ToList();
        var apiTokens = migrations.FindIndex(m => m.EndsWith("_ApiTokens", StringComparison.Ordinal));
        // ApiTokens comes after the migrations it was written on top of, so ids sort in the order they apply.
        Assert.InRange(migrations.FindIndex(m => m.EndsWith("_AdminCredentialStamp", StringComparison.Ordinal)), 0, apiTokens - 1);
        Assert.Equal(migrations.Order(StringComparer.Ordinal), migrations);

        await migrator.MigrateAsync(migrations[apiTokens - 1], cancellationToken: Ct);
        db.Admins.Add(new Admin { UserName = "before", PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow });
        await db.SaveChangesAsync(Ct);

        await db.Database.MigrateAsync(Ct);

        Assert.Empty(await db.Database.GetPendingMigrationsAsync(Ct));
        Assert.True(await db.Admins.AnyAsync(a => a.UserName == "before", Ct));
        Assert.Equal(0, await db.ApiTokens.CountAsync(Ct));
    }
}
