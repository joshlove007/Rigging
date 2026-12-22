using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Data;

namespace Rigging.Tests.Channel;

public sealed class PairingCodeMigrationTests
{
    [Fact]
    public async Task The_migration_moves_old_ids_into_their_own_column()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
        await migrator.MigrateAsync("20261222112339_AdminCredentialStamp", ct);

        // Old format: "id:hash" in CodeHash. Two unused codes share AAAA (the newer one hid the older).
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO "PairingCodes" ("Id", "CodeHash", "HostName", "CreatedByAdminId", "CreatedAt", "ExpiresAt", "UsedAt", "FailedAttempts")
            VALUES (1, 'AAAA:hash1', 'nas', 1, 0, 0, NULL, 0),
                   (2, 'AAAA:hash2', 'nas', 1, 0, 0, NULL, 0),
                   (3, 'BBBB:hash3', 'pi', 1, 0, 0, 1, 0);
            """, ct);
        await migrator.MigrateAsync(cancellationToken: ct);

        var codes = await db.PairingCodes.AsNoTracking().OrderBy(c => c.Id).ToListAsync(ct);
        Assert.Equal([null, "AAAA", "BBBB"], codes.Select(c => c.PublicId));
        Assert.Equal(["hash1", "hash2", "hash3"], codes.Select(c => c.CodeHash));
    }
}
