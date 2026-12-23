using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.SignInR1;

/// <summary>The schema change, and the enrollment code every first authenticator setup needs (docs/design-signin.md §3, §5).</summary>
public sealed class EnrollmentAndMigrationTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public async Task A_database_from_before_r1_keeps_its_admins_as_local_and_their_sessions_as_password_sign_ins()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync(Ct);
        await using var db = new RiggingDb(new DbContextOptionsBuilder<RiggingDb>().UseSqlite(connection).Options);
        var migrations = db.Database.GetMigrations().ToList();
        var r1 = migrations.FindIndex(m => m.EndsWith("_SignInR1", StringComparison.Ordinal));
        Assert.True(r1 > 0);

        await db.GetService<IMigrator>().MigrateAsync(migrations[r1 - 1], cancellationToken: Ct);
        await db.Database.ExecuteSqlRawAsync(
            "INSERT INTO Admins (UserName, PasswordHash, CreatedAt, Disabled, CredentialStamp) VALUES ('before', 'hash', 0, 0, 's');" +
            "INSERT INTO AdminSessions (Id, AdminId, CreatedAt, LastSeenAt, ExpiresAt) VALUES ('sid', 1, 0, 0, 0);", Ct);
        await db.Database.MigrateAsync(Ct);

        var admin = await db.Admins.SingleAsync(Ct);
        Assert.Equal((AdminOrigins.Local, AdminStatuses.Active, "hash", (DateTimeOffset?)null), (admin.Origin, admin.Status, admin.PasswordHash, admin.AuthorizedUntil));
        var session = await db.AdminSessions.SingleAsync(Ct);
        Assert.Equal((SessionMethods.Password, SecondFactors.Totp), (session.Method, session.SecondFactor));
        Assert.Empty(await db.AdminLinks.ToListAsync(Ct));
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("reissued after the QR code")]
    [InlineData("used already")]
    public async Task A_setup_finishes_only_with_the_current_unexpired_code(string what)
    {
        var name = "enroll-" + what.Replace(' ', '-');
        await CreateAdminAsync(factory, name, withTotp: false);
        var code = await IssueEnrollmentCodeAsync(factory, name);
        await using var scope = factory.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var admin = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.SingleAsync(a => a.UserName == name, Ct);
        var pending = new SignInFlow.Pending(admin, "/", admin.CredentialStamp, "nonce");
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };

        var (check, hash) = await flow.CheckEnrollmentCodeAsync(http, pending, code);
        Assert.Equal(EnrollmentCheck.Accepted, check);
        var key = flow.NewSetupKey(pending, hash!, out var secret);
        switch (what)
        {
            case "expired":
                await WithDbAsync(factory, db => db.Admins.Where(a => a.Id == admin.Id)
                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.EnrollmentCodeExpiresAt, DateTimeOffset.UtcNow.AddSeconds(-1)), Ct));
                break;
            case "reissued after the QR code":
                await IssueEnrollmentCodeAsync(factory, name);
                break;
            default:
                await WithDbAsync(factory, db => db.Admins.Where(a => a.Id == admin.Id)
                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.EnrollmentCodeHash, (string?)null), Ct));
                break;
        }

        Assert.Equal(SignInResult.Failed, await flow.FinishSetupAsync(http, pending, key, CodeNow(secret)));
        Assert.Null(await WithDbAsync(factory, db => db.Admins.Where(a => a.Id == admin.Id).Select(a => a.TotpSecretProtected).SingleAsync(Ct)));
        if (what == "expired")
        {
            Assert.Equal(EnrollmentCheck.Failed, (await flow.CheckEnrollmentCodeAsync(http, pending, code)).Result);
        }
    }

    [Fact]
    public async Task The_settings_page_shows_who_signs_in_where_and_the_sso_switch()
    {
        var (admin, _) = await CreateAdminAsync(factory, "overview");
        var token = await AddSessionAsync(factory, admin.Id);
        await WithDbAsync(factory, async db =>
        {
            await SsoSwitch.SetAsync(db, off: true, DateTimeOffset.UtcNow, Ct);
            return await db.SaveChangesAsync(Ct);
        });
        using var client = Client(factory, cookies: false);

        using var page = await GetWithSessionAsync(client, "/settings", token);
        var html = await page.Content.ReadAsStringAsync(Ct);

        Assert.Contains("Local (break-glass)", html, StringComparison.Ordinal);
        Assert.Contains("External sign-in is switched off (<code>admin sso off</code>)", html, StringComparison.Ordinal);
        Assert.Contains("overview", html, StringComparison.Ordinal);
    }
}
