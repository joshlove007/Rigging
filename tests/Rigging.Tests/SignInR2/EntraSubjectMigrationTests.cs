using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Rigging.Web.Data;

namespace Rigging.Tests.SignInR2;

/// <summary>Entra object ids stored by <c>admin link</c> before R2 get the one form sign-in writes.</summary>
public sealed class EntraSubjectMigrationTests
{
    private const string Entra = "https://login.microsoftonline.com/7a3c1e2b-0000-4000-8000-00000000abcd/v2.0";

    [Fact]
    public async Task Entra_subjects_are_lower_cased_keeping_one_row_per_identity()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrations = db.Database.GetMigrations().ToList();
        var normalize = migrations.FindIndex(m => m.EndsWith("_NormalizeEntraSubjects", StringComparison.Ordinal));
        Assert.True(normalize > 0);
        await db.GetService<IMigrator>().MigrateAsync(migrations[normalize - 1], cancellationToken: Ct);

        await db.Database.ExecuteSqlRawAsync(
            "INSERT INTO Admins (UserName, PasswordHash, CreatedAt, Disabled, CredentialStamp, Origin, Status) VALUES ('one', NULL, 0, 0, 's', 'oidc:entra', 'active'), ('two', NULL, 0, 0, 's', 'oidc:entra', 'active');" +
            // One identity typed in upper case for one admin and lower case (the form that worked) for another.
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (1, 'entra', '{Entra}', '0F4E2A77-0000-4000-8000-000000000001', 'cli', 0);" +
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (2, 'entra', '{Entra}', '0f4e2a77-0000-4000-8000-000000000001', 'cli', 0);" +
            // Another identity in two upper-case spellings: the older is kept.
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (1, 'entra', '{Entra}', 'AAAAAAAA-0000-4000-8000-00000000000A', 'cli', 0);" +
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (2, 'entra', '{Entra}', 'AaAaAaAa-0000-4000-8000-00000000000A', 'cli', 0);" +
            // Another provider's subjects keep their case.
            "INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (2, 'ship', 'https://ship.test', 'CaseMatters', 'cli', 0);" +
            // A provider without the Entra preset matches Entra's case-sensitive sub: not an object id, left alone.
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (1, 'generic', '{Entra}', 'AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ', 'cli', 0);" +
            // Linked again (in another case) after it was deprovisioned: that link wins over the old revocation.
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (2, 'entra', '{Entra}', 'dddddddd-0000-4000-8000-00000000000d', 'cli', 20);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', 'BBBBBBBB-0000-4000-8000-00000000000B', 'logout', 10);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', 'bbbbbbbb-0000-4000-8000-00000000000b', 'deprovisioned', 5);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', 'CCCCCCCC-0000-4000-8000-00000000000C', 'logout', 10);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', 'cccccccc-0000-4000-8000-00000000000c', 'logout', 20);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', 'DDDDDDDD-0000-4000-8000-00000000000D', 'deprovisioned', 10);" +
            // An account sign-in made later (the spellings didn't match) never clears a deprovisioning.
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', '99999999-0000-4000-8000-00000000009F', 'deprovisioned', 10);" +
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (1, 'entra', '{Entra}', '99999999-0000-4000-8000-00000000009f', 'jit', 20);",
            Ct);
        await db.Database.MigrateAsync(Ct);

        var links = await db.AdminLinks.OrderBy(l => l.Id).Select(l => new { l.AdminId, l.Subject }).ToListAsync(Ct);
        Assert.Equal(
            [
                new { AdminId = 2, Subject = "0f4e2a77-0000-4000-8000-000000000001" }, new { AdminId = 1, Subject = "aaaaaaaa-0000-4000-8000-00000000000a" },
                new { AdminId = 2, Subject = "CaseMatters" }, new { AdminId = 1, Subject = "AAAAAAAAAAAAAAAAAAAAAIkzqFVrSaSaFHy782bbtaQ" },
                new { AdminId = 2, Subject = "dddddddd-0000-4000-8000-00000000000d" }, new { AdminId = 1, Subject = "99999999-0000-4000-8000-00000000009f" },
            ],
            links);
        // The deprovisioning (row 2) over the later logout, the later of two logouts (row 4), and none for the relinked one.
        var revoked = await db.RevokedIdentities.OrderBy(r => r.Id).Select(r => new { r.Id, r.Subject, r.Kind }).ToListAsync(Ct);
        Assert.Equal(
            [
                new { Id = 2, Subject = "bbbbbbbb-0000-4000-8000-00000000000b", Kind = RevocationKinds.Deprovisioned }, new { Id = 4, Subject = "cccccccc-0000-4000-8000-00000000000c", Kind = RevocationKinds.Logout },
                new { Id = 6, Subject = "99999999-0000-4000-8000-00000000009f", Kind = RevocationKinds.Deprovisioned },
            ],
            revoked);
    }

    [Fact]
    public async Task An_upper_case_tenant_is_lower_cased_and_an_admin_left_without_a_link_is_shut_out()
    {
        const string upperTenant = "https://login.microsoftonline.com/7A3C1E2B-0000-4000-8000-00000000ABCD/v2.0";
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrations = db.Database.GetMigrations().ToList();
        await db.GetService<IMigrator>().MigrateAsync(migrations[migrations.FindIndex(m => m.EndsWith("_NormalizeEntraSubjects", StringComparison.Ordinal)) - 1], cancellationToken: Ct);

        await db.Database.ExecuteSqlRawAsync(
            "INSERT INTO Admins (UserName, PasswordHash, CreatedAt, Disabled, CredentialStamp, Origin, Status) VALUES ('kept', NULL, 0, 0, 's', 'oidc:entra', 'active'), ('lost', NULL, 0, 0, 's', 'oidc:entra', 'active');" +
            // R1 built the issuer from the tenant id as typed; sign-in now writes it in lower case.
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (1, 'entra', '{Entra}', 'eeeeeeee-0000-4000-8000-00000000000e', 'cli', 0);" +
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (2, 'entra', '{upperTenant}', 'EEEEEEEE-0000-4000-8000-00000000000E', 'cli', 0);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{upperTenant}', 'FFFFFFFF-0000-4000-8000-00000000000F', 'deprovisioned', 5);" +
            "INSERT INTO AdminSessions (Id, AdminId, CreatedAt, LastSeenAt, ExpiresAt, Method, SecondFactor) VALUES ('lost-session', 2, 0, 0, 0, 'password', 'totp');" +
            "INSERT INTO ApiTokens (Name, Prefix, Hash, Scopes, CreatedAt, CreatedByAdminId, ExpiresAt) VALUES ('lost-token', 'rg_x', 'h', 'read', 0, 2, 0);" +
            // Other spellings R1 took for an object id: in braces (doubled once for the string, once for ExecuteSqlRaw), and without dashes.
            $"INSERT INTO AdminLinks (AdminId, Provider, Issuer, Subject, \"Grant\", CreatedAt) VALUES (1, 'entra', '{upperTenant}', '{{{{11111111-0000-4000-8000-0000000000AA}}}}', 'cli', 0);" +
            $"INSERT INTO RevokedIdentities (Provider, Issuer, Subject, Kind, RevokedAt) VALUES ('entra', '{Entra}', '222222220000400080000000000000BB', 'deprovisioned', 5);",
            Ct);
        await db.Database.MigrateAsync(Ct);

        // The identity stays with the admin holding sign-in's form of it; the other, now without a link, is shut out.
        var links = await db.AdminLinks.OrderBy(l => l.Id).Select(l => new { l.AdminId, l.Issuer, l.Subject }).ToListAsync(Ct);
        Assert.Equal(
            [new { AdminId = 1, Issuer = Entra, Subject = "eeeeeeee-0000-4000-8000-00000000000e" }, new { AdminId = 1, Issuer = Entra, Subject = "11111111-0000-4000-8000-0000000000aa" }],
            links);
        var lost = await db.Admins.SingleAsync(a => a.UserName == "lost", Ct);
        Assert.True(lost.Disabled);
        Assert.NotNull((await db.AdminSessions.SingleAsync(Ct)).RevokedAt);
        Assert.NotNull((await db.ApiTokens.SingleAsync(Ct)).RevokedAt);
        Assert.False((await db.Admins.SingleAsync(a => a.UserName == "kept", Ct)).Disabled);
        var revoked = await db.RevokedIdentities.OrderBy(r => r.Id).Select(r => new { r.Issuer, r.Subject }).ToListAsync(Ct);
        Assert.Equal(
            [new { Issuer = Entra, Subject = "ffffffff-0000-4000-8000-00000000000f" }, new { Issuer = Entra, Subject = "22222222-0000-4000-8000-0000000000bb" }],
            revoked);
    }

    [Fact]
    public async Task Spellings_only_dotnet_reads_are_finished_at_startup()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        await db.Database.MigrateAsync(Ct);
        var shared = Guid.NewGuid();
        var revoked = Guid.NewGuid();
        var relinked = Guid.NewGuid();
        var signedInSince = Guid.NewGuid();
        db.Admins.AddRange(
            new Admin { UserName = "kept", CredentialStamp = "s", Origin = "oidc:entra", Status = AdminStatuses.Active, CreatedAt = DateTimeOffset.UnixEpoch },
            new Admin { UserName = "lost", CredentialStamp = "s", Origin = "oidc:entra", Status = AdminStatuses.Active, CreatedAt = DateTimeOffset.UnixEpoch });
        await db.SaveChangesAsync(Ct);
        db.AdminLinks.AddRange(
            new AdminLink { AdminId = 1, Provider = "entra", Issuer = Entra, Subject = shared.ToString("D"), Grant = LinkGrants.Cli, CreatedAt = DateTimeOffset.UnixEpoch },
            new AdminLink { AdminId = 2, Provider = "entra", Issuer = Entra, Subject = shared.ToString("X"), Grant = LinkGrants.Cli, CreatedAt = DateTimeOffset.UnixEpoch });
        db.RevokedIdentities.Add(new RevokedIdentity { Provider = "entra", Issuer = Entra, Subject = revoked.ToString("X"), Kind = RevocationKinds.Deprovisioned, RevokedAt = DateTimeOffset.UnixEpoch });
        // Deprovisioned in sign-in's form, then linked again later in the X form: the relink wins.
        db.RevokedIdentities.Add(new RevokedIdentity { Provider = "entra", Issuer = Entra, Subject = relinked.ToString("D"), Kind = RevocationKinds.Deprovisioned, RevokedAt = DateTimeOffset.UnixEpoch });
        db.AdminLinks.Add(new AdminLink { AdminId = 1, Provider = "entra", Issuer = Entra, Subject = relinked.ToString("X"), Grant = LinkGrants.Cli, CreatedAt = DateTimeOffset.UnixEpoch.AddDays(1) });
        // Deprovisioned in the X form, then an account made at sign-in for it (the spellings didn't match): the block stays.
        db.RevokedIdentities.Add(new RevokedIdentity { Provider = "entra", Issuer = Entra, Subject = signedInSince.ToString("X"), Kind = RevocationKinds.Deprovisioned, RevokedAt = DateTimeOffset.UnixEpoch });
        db.AdminLinks.Add(new AdminLink { AdminId = 1, Provider = "entra", Issuer = Entra, Subject = signedInSince.ToString("D"), Grant = LinkGrants.Jit, CreatedAt = DateTimeOffset.UnixEpoch.AddDays(1) });
        await db.SaveChangesAsync(Ct);
        db.ChangeTracker.Clear();

        await EntraSubjects.FinishAsync(db, DateTimeOffset.UtcNow, Ct);

        db.ChangeTracker.Clear();
        Assert.Equal(
            [(1, shared.ToString("D")), (1, relinked.ToString("D")), (1, signedInSince.ToString("D"))],
            (await db.AdminLinks.OrderBy(l => l.Id).Select(l => new { l.AdminId, l.Subject }).ToListAsync(Ct)).Select(l => (l.AdminId, l.Subject)));
        Assert.True((await db.Admins.SingleAsync(a => a.UserName == "lost", Ct)).Disabled);
        Assert.Equal([revoked.ToString("D"), signedInSince.ToString("D")], await db.RevokedIdentities.OrderBy(r => r.Id).Select(r => r.Subject).ToListAsync(Ct));
    }

    [Fact]
    public async Task A_tenant_typed_without_dashes_or_in_braces_is_canonicalised_on_upgrade()
    {
        const string dashless = "https://login.microsoftonline.com/7A3C1E2B00004000800000000000ABCD/v2.0";
        const string braced = "https://login.microsoftonline.com/{7a3c1e2b-0000-4000-8000-00000000abcd}/v2.0";
        const string oid = "11111111-0000-4000-8000-0000000000aa";
        const string gone = "22222222-0000-4000-8000-0000000000bb";
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrations = db.Database.GetMigrations().ToList();
        await db.GetService<IMigrator>().MigrateAsync(migrations[migrations.FindIndex(m => m.EndsWith("_NormalizeEntraSubjects", StringComparison.Ordinal)) - 1], cancellationToken: Ct);
        // Plain SQL: the schema here is older than today's Admin model.
        foreach (var name in new[] { "kept", "lost" })
        {
            await db.Database.ExecuteSqlAsync(
                $"INSERT INTO Admins (UserName, CredentialStamp, Origin, Status, CreatedAt, Disabled) VALUES ({name}, 's', 'oidc:entra', {AdminStatuses.Active}, {DateTimeOffset.UnixEpoch.UtcTicks}, 0)", Ct);
        }

        db.AdminLinks.AddRange(
            new AdminLink { AdminId = 1, Provider = "entra", Issuer = dashless, Subject = oid, Grant = LinkGrants.Cli, CreatedAt = DateTimeOffset.UnixEpoch },
            new AdminLink { AdminId = 2, Provider = "entra", Issuer = braced, Subject = oid, Grant = LinkGrants.Cli, CreatedAt = DateTimeOffset.UnixEpoch });
        db.RevokedIdentities.AddRange(
            new RevokedIdentity { Provider = "entra", Issuer = Entra, Subject = gone, Kind = RevocationKinds.Logout, RevokedAt = DateTimeOffset.UnixEpoch.AddDays(1) },
            new RevokedIdentity { Provider = "entra", Issuer = dashless, Subject = gone, Kind = RevocationKinds.Deprovisioned, RevokedAt = DateTimeOffset.UnixEpoch });
        await db.SaveChangesAsync(Ct);
        await db.Database.MigrateAsync(Ct);
        db.ChangeTracker.Clear();

        await EntraSubjects.FinishAsync(db, DateTimeOffset.UtcNow, Ct);

        db.ChangeTracker.Clear();
        var link = await db.AdminLinks.SingleAsync(Ct);
        Assert.Equal((1, Entra, oid), (link.AdminId, link.Issuer, link.Subject));
        Assert.True((await db.Admins.SingleAsync(a => a.UserName == "lost", Ct)).Disabled);
        var revocation = await db.RevokedIdentities.SingleAsync(Ct);
        Assert.Equal((Entra, gone, RevocationKinds.Deprovisioned), (revocation.Issuer, revocation.Subject, revocation.Kind));
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;
}
