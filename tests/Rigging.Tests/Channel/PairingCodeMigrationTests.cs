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

        // Old format: "id:hash" in CodeHash. Two unused codes share AAAA (the newer one hid the older), and two codes
        // with different ids share a secret, so their hashes are the same once the ids are split off.
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO "PairingCodes" ("Id", "CodeHash", "HostName", "CreatedByAdminId", "CreatedAt", "ExpiresAt", "UsedAt", "FailedAttempts")
            VALUES (1, 'AAAA:hash1', 'nas', 1, 0, 0, NULL, 0),
                   (2, 'AAAA:hash2', 'nas', 1, 0, 0, NULL, 0),
                   (3, 'BBBB:hash3', 'pi', 1, 0, 0, 1, 0),
                   (4, 'CCCC:same', 'a', 1, 0, 0, NULL, 0),
                   (5, 'DDDD:same', 'b', 1, 0, 0, NULL, 0);
            """, ct);
        await migrator.MigrateAsync(cancellationToken: ct);

        var codes = await db.PairingCodes.AsNoTracking().OrderBy(c => c.Id).ToListAsync(ct);
        Assert.Equal([null, "AAAA", "BBBB", "CCCC", "DDDD"], codes.Select(c => c.PublicId));
        Assert.Equal(["hash1", "hash2", "hash3", "same", "same"], codes.Select(c => c.CodeHash));
    }

    [Fact]
    public async Task Rolling_the_migration_back_puts_the_ids_back_into_CodeHash()
    {
        var ct = TestContext.Current.CancellationToken;
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrator = db.GetInfrastructure().GetRequiredService<IMigrator>();
        await migrator.MigrateAsync(cancellationToken: ct);
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO "PairingCodes" ("Id", "PublicId", "CodeHash", "HostName", "CreatedByAdminId", "CreatedAt", "ExpiresAt", "UsedAt", "FailedAttempts")
            VALUES (1, 'AAAA', 'same', 'nas', 1, 0, 0, NULL, 0),
                   (2, 'BBBB', 'same', 'pi', 1, 0, 0, 1, 0),
                   (3, NULL, 'dead', 'a', 1, 0, 0, NULL, 0),
                   (4, NULL, 'dead', 'b', 1, 0, 0, NULL, 0);
            """, ct);

        await migrator.MigrateAsync("20261222112339_AdminCredentialStamp", ct);

        await using var read = connection.CreateCommand();
        read.CommandText = """SELECT "CodeHash" FROM "PairingCodes" ORDER BY "Id" """;
        var hashes = new List<string>();
        await using (var reader = await read.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                hashes.Add(reader.GetString(0));
            }
        }

        Assert.Equal(["AAAA:same", "BBBB:same", "retired-3:dead", "retired-4:dead"], hashes);
    }
}
