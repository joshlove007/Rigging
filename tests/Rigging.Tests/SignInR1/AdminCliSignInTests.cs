using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Rigging.Tests.WebAuth;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Tests.SignInR1;

/// <summary>The admin command's sign-in parts (docs/design-signin.md §7, "CLI").</summary>
[Collection(nameof(AdminCliTests))]
public sealed class AdminCliSignInTests : IDisposable
{
    private const string Tenant = "00000000-0000-0000-0000-000000000001";
    private const string EntraIssuer = $"https://login.microsoftonline.com/{Tenant}/v2.0";
    private readonly string _dataPath = Path.Combine(Path.GetTempPath(), "rigging-tests", "cli-" + Guid.NewGuid().ToString("N"));
    private readonly StringWriter _output = new();
    private readonly StringWriter _error = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Create_and_reset_totp_print_an_enrollment_code_and_store_only_its_hash()
    {
        Assert.Equal(0, await RunAsync(["create", "alice"], "a long enough password"));
        var code = LastCode();
        await using (var db = OpenDb())
        {
            var alice = await db.Admins.SingleAsync(Ct);
            Assert.Equal(EnrollmentCodes.HashTyped(code), alice.EnrollmentCodeHash);
            Assert.InRange(alice.EnrollmentCodeExpiresAt!.Value - DateTimeOffset.UtcNow, TimeSpan.FromHours(23), TimeSpan.FromHours(24));
        }

        Assert.Equal(0, await RunAsync(["reset-totp", "alice"]));
        var second = LastCode();
        Assert.NotEqual(code, second);
        await using var after = OpenDb();
        Assert.Equal(EnrollmentCodes.HashTyped(second), (await after.Admins.SingleAsync(Ct)).EnrollmentCodeHash);
    }

    [Fact]
    public async Task Link_makes_an_external_account_and_reset_password_refuses_it()
    {
        Assert.Equal(0, await RunAsync(["link", "bob", "entra", "0F4E2A77-0000-4000-8000-000000000001"]));
        Assert.NotNull(LastCode());

        Assert.Equal(1, await RunAsync(["reset-password", "bob"], "a new long password"));
        Assert.Contains("unlink bob entra --force", _error.ToString(), StringComparison.Ordinal);

        await using var db = OpenDb();
        var bob = await db.Admins.SingleAsync(Ct);
        Assert.Null(bob.PasswordHash);
        Assert.Equal("oidc:entra", bob.Origin);
        Assert.Null(bob.AuthorizedUntil);
        // Only sign-ins that start after the link may use it.
        Assert.NotNull(bob.DeauthorizedAt);
        var link = await db.AdminLinks.SingleAsync(Ct);
        Assert.Equal((EntraIssuer, "0f4e2a77-0000-4000-8000-000000000001", LinkGrants.Cli), (link.Issuer, link.Subject, link.Grant));
        Assert.False(await db.Audit.AnyAsync(a => a.Action == "admin.password.reset", Ct));
    }

    [Fact]
    public async Task An_entra_link_takes_an_object_id_only()
    {
        Assert.Equal(2, await RunAsync(["link", "kim", "entra", "kim@josh-nas.com"]));
        Assert.Contains("Object ID", _error.ToString(), StringComparison.Ordinal);

        // An issuer given by hand is stored the way sign-in writes Entra's, so the link is found.
        Assert.Equal(0, await RunAsync(["link", "kim", "entra", "0F4E2A77-0000-4000-8000-0000000000AB", "--issuer", "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0".Replace("login", "LOGIN", StringComparison.Ordinal)]));
        await using var db = OpenDb();
        var link = await db.AdminLinks.SingleAsync(l => l.Subject == "0f4e2a77-0000-4000-8000-0000000000ab", Ct);
        Assert.Equal(EntraIssuer, link.Issuer);
    }

    [Fact]
    public async Task Link_keeps_the_last_usable_local_admin_and_one_provider_per_admin()
    {
        await RunAsync(["create", "carol"], "a long enough password");
        await SetTotpAsync("carol");
        await RunAsync(["create", "dave"], "a long enough password");

        Assert.Equal(1, await RunAsync(["link", "carol", "entra", "0f4e2a77-0000-4000-8000-000000000002"]));
        Assert.Contains("last local admin", _error.ToString(), StringComparison.Ordinal);

        Assert.Equal(0, await RunAsync(["link", "dave", "entra", "0f4e2a77-0000-4000-8000-000000000003"]));
        Assert.Equal(1, await RunAsync(["link", "dave", "ship", "guid-3", "--issuer", "https://ship.example.com"]));
        Assert.Contains("--replace", _error.ToString(), StringComparison.Ordinal);
        await using (var db = OpenDb())
        {
            await db.Admins.Where(a => a.UserName == "dave").ExecuteUpdateAsync(s => s.SetProperty(a => a.AuthorizedUntil, DateTimeOffset.UtcNow.AddHours(1)), Ct);
        }

        Assert.Equal(0, await RunAsync(["link", "dave", "ship", "guid-3", "--issuer=https://ship.example.com", "--replace"]));

        await using var after = OpenDb();
        var dave = await after.Admins.SingleAsync(a => a.UserName == "dave", Ct);
        Assert.Equal("ship", (await after.AdminLinks.SingleAsync(l => l.AdminId == dave.Id, Ct)).Provider);
        Assert.Null(dave.AuthorizedUntil);
        Assert.NotNull(dave.DeauthorizedAt);
        // A sign-in from the old identity that's already under way can't finish, even as a new account.
        var old = await after.RevokedIdentities.SingleAsync(Ct);
        Assert.Equal(("entra", "0f4e2a77-0000-4000-8000-000000000003", RevocationKinds.Logout), (old.Provider, old.Subject, old.Kind));
        Assert.NotNull((await after.Admins.SingleAsync(a => a.UserName == "carol", Ct)).PasswordHash);
    }

    [Fact]
    public async Task Unlinking_the_last_way_in_needs_force_and_deprovisions()
    {
        await RunAsync(["link", "erin", "entra", "0f4e2a77-0000-4000-8000-000000000004"]);
        await using (var db = OpenDb())
        {
            var erin = await db.Admins.SingleAsync(Ct);
            erin.AuthorizedUntil = DateTimeOffset.UtcNow.AddHours(1);
            db.AdminSessions.Add(new AdminSession { Id = "s1", AdminId = erin.Id, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) });
            db.ApiTokens.Add(new ApiToken { Name = "t", Prefix = "rg_abcde", Hash = "h", Scopes = "read", CreatedByAdminId = erin.Id, ExpiresAt = DateTimeOffset.UtcNow.AddDays(1) });
            await db.SaveChangesAsync(Ct);
        }

        Assert.Equal(1, await RunAsync(["unlink", "erin", "entra"]));
        Assert.Equal(0, await RunAsync(["unlink", "erin", "entra", "--force"]));

        await using var after = OpenDb();
        var gone = await after.Admins.SingleAsync(Ct);
        Assert.True(gone.Disabled);
        Assert.Null(gone.AuthorizedUntil);
        Assert.Empty(await after.AdminLinks.ToListAsync(Ct));
        Assert.NotNull((await after.AdminSessions.SingleAsync(Ct)).RevokedAt);
        Assert.NotNull((await after.ApiTokens.SingleAsync(Ct)).RevokedAt);
        var revoked = await after.RevokedIdentities.SingleAsync(Ct);
        Assert.Equal((EntraIssuer, "0f4e2a77-0000-4000-8000-000000000004", RevocationKinds.Deprovisioned), (revoked.Issuer, revoked.Subject, revoked.Kind));

        // Made local again on purpose: a password makes it an active local admin, even one that was pending.
        await using (var db = OpenDb())
        {
            await db.Admins.ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, AdminStatuses.Pending), Ct);
        }

        Assert.Equal(0, await RunAsync(["reset-password", "erin"], "a long local password"));
        Assert.Equal(0, await RunAsync(["enable", "erin"]));
        await using (var db = OpenDb())
        {
            var local = await db.Admins.SingleAsync(Ct);
            Assert.Equal((AdminStatuses.Active, AdminOrigins.Local, false), (local.Status, local.Origin, local.Disabled));
        }

        // Only linking it again by hand clears the identity.
        Assert.Equal(0, await RunAsync(["link", "frank", "entra", "0f4e2a77-0000-4000-8000-000000000004"]));
        await using var relinked = OpenDb();
        Assert.Empty(await relinked.RevokedIdentities.ToListAsync(Ct));
    }

    [Fact]
    public async Task A_setting_without_an_equals_sign_is_refused_before_anything_runs()
    {
        var exit = await AdminCli.RunAsync(["admin", "disable", "alice", "--Rigging:DataPath", _dataPath], TextReader.Null, _output, _error);

        Assert.Equal(2, exit);
        Assert.Contains("--Rigging:DataPath=<value>", _error.ToString(), StringComparison.Ordinal);
        Assert.False(Directory.Exists(_dataPath));
    }

    [Theory]
    [InlineData("disable", "alice", "Rigging:DataPath=/elsewhere")]
    [InlineData("list", "extra")]
    [InlineData("unlink", "alice", "entra", "--forse")]
    [InlineData("unlink", "alice", "entra", "--force=true")]
    [InlineData("link", "alice", "entra", "subject", "--issuer")]
    [InlineData("link", "alice", "entra", "subject", "--issuer", "--replace")]
    [InlineData("sso", "Off")]
    [InlineData("link", "alice", "entra", "subject", "--issuer", "x", "--issuer")]
    [InlineData("link", "alice", "entra", "subject", "--issuer=")]
    [InlineData("unlink", "--force", "alice", "entra")]
    [InlineData("disable", "--force")]
    [InlineData("link", "alice", "entra", " ")]
    [InlineData("unlink", "alice", "")]
    public async Task Words_a_command_does_not_take_stop_it_before_anything_runs(params string[] words)
    {
        var exit = await AdminCli.RunAsync(["admin", .. words, $"--Rigging:DataPath={_dataPath}"], TextReader.Null, _output, _error);

        Assert.Equal(2, exit);
        Assert.Contains("Usage:", _error.ToString(), StringComparison.Ordinal);
        Assert.False(Directory.Exists(_dataPath));
    }

    [Fact]
    public async Task Linking_to_an_unknown_provider_stops_before_the_database_is_opened()
    {
        Assert.Equal(1, await AdminCli.RunAsync(["admin", "link", "alice", "typo", "sub", $"--Rigging:DataPath={_dataPath}"], TextReader.Null, _output, _error));
        // A provider without a configured issuer needs --issuer.
        Assert.Equal(2, await AdminCli.RunAsync(
            ["admin", "link", "alice", "ship", "sub", $"--Rigging:DataPath={_dataPath}", "--Rigging:SignIn:Providers:ship:Preset=ship"],
            TextReader.Null, _output, _error));
        Assert.False(Directory.Exists(_dataPath));
    }

    [Fact]
    public async Task Disable_revokes_tokens_and_clears_the_deadline()
    {
        await RunAsync(["link", "gina", "entra", "0f4e2a77-0000-4000-8000-000000000005"]);
        await using (var db = OpenDb())
        {
            var gina = await db.Admins.SingleAsync(Ct);
            gina.AuthorizedUntil = DateTimeOffset.UtcNow.AddHours(1);
            db.ApiTokens.Add(new ApiToken { Name = "t", Prefix = "rg_abcde", Hash = "h", Scopes = "read", CreatedByAdminId = gina.Id, ExpiresAt = DateTimeOffset.UtcNow.AddDays(1) });
            await db.SaveChangesAsync(Ct);
        }

        Assert.Equal(0, await RunAsync(["disable", "gina"]));

        await using var after = OpenDb();
        Assert.Null((await after.Admins.SingleAsync(Ct)).AuthorizedUntil);
        // So a sign-in under way since before the disable can't finish after a later enable.
        Assert.NotNull((await after.Admins.SingleAsync(Ct)).DeauthorizedAt);
        Assert.NotNull((await after.ApiTokens.SingleAsync(Ct)).RevokedAt);
    }

    [Fact]
    public async Task Approve_activates_a_pending_account_with_a_code()
    {
        await RunAsync(["link", "hana", "entra", "0f4e2a77-0000-4000-8000-000000000006"]);
        await using (var db = OpenDb())
        {
            await db.Admins.ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, AdminStatuses.Pending).SetProperty(a => a.EnrollmentCodeHash, (string?)null), Ct);
        }

        Assert.Equal(0, await RunAsync(["approve", "hana"]));
        var code = LastCode();
        await SetTotpAsync("hana");
        Assert.Equal(1, await RunAsync(["approve", "hana"]));

        await using var after = OpenDb();
        var hana = await after.Admins.SingleAsync(Ct);
        Assert.Equal(AdminStatuses.Active, hana.Status);
        Assert.Equal(EnrollmentCodes.HashTyped(code), hana.EnrollmentCodeHash);
        Assert.True(await after.Audit.AnyAsync(a => a.Action == "admin.approved", Ct));
    }

    [Fact]
    public async Task Sso_off_signs_out_external_admins_and_moves_the_generation()
    {
        await RunAsync(["create", "ivy"], "a long enough password");
        await RunAsync(["link", "jack", "entra", "0f4e2a77-0000-4000-8000-000000000007"]);
        await using (var db = OpenDb())
        {
            await db.Admins.ExecuteUpdateAsync(s => s.SetProperty(a => a.AuthorizedUntil, DateTimeOffset.UtcNow.AddHours(1)), Ct);
            var ids = await db.Admins.OrderBy(a => a.UserName).Select(a => a.Id).ToListAsync(Ct);
            db.AdminSessions.Add(new AdminSession { Id = "local", AdminId = ids[0], ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) });
            db.AdminSessions.Add(new AdminSession { Id = "external", AdminId = ids[1], ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) });
            await db.SaveChangesAsync(Ct);
        }

        Assert.Equal(0, await RunAsync(["sso", "off"]));
        await using (var db = OpenDb())
        {
            Assert.Equal(new SsoSwitch.State(true, 1), await SsoSwitch.ReadAsync(db, Ct));
            var jack = await db.Admins.SingleAsync(a => a.UserName == "jack", Ct);
            Assert.Null(jack.AuthorizedUntil);
            Assert.NotNull(jack.DeauthorizedAt);
            Assert.NotNull((await db.AdminSessions.SingleAsync(s => s.Id == "external", Ct)).RevokedAt);
            Assert.Null((await db.AdminSessions.SingleAsync(s => s.Id == "local", Ct)).RevokedAt);
        }

        Assert.Equal(0, await RunAsync(["sso", "on"]));
        Assert.Equal(0, await RunAsync(["list"]));
        await using var after = OpenDb();
        Assert.Equal(new SsoSwitch.State(false, 2), await SsoSwitch.ReadAsync(after, Ct));
        Assert.Contains("entra (cli)", _output.ToString(), StringComparison.Ordinal);
    }

    private Task<int> RunAsync(string[] words, string? stdin = null) =>
        AdminCli.RunAsync(
            ["admin", .. words, $"--Rigging:DataPath={_dataPath}", "--Rigging:SignIn:Providers:entra:Preset=entra",
             $"--Rigging:SignIn:Providers:entra:TenantId={Tenant}", "--Rigging:SignIn:Providers:ship:Preset=ship"],
            new StringReader((stdin ?? string.Empty) + "\n"), _output, _error);

    private string LastCode() =>
        System.Text.RegularExpressions.Regex.Matches(_output.ToString(), "shown once\\): ([A-Z0-9]{5}-[A-Z0-9]{5})")[^1].Groups[1].Value;

    private async Task SetTotpAsync(string name)
    {
        await using var db = OpenDb();
        await db.Admins.Where(a => a.UserName == name).ExecuteUpdateAsync(s => s.SetProperty(a => a.TotpSecretProtected, "set"), Ct);
    }

    private RiggingDb OpenDb() =>
        new(new DbContextOptionsBuilder<RiggingDb>().UseSqlite($"Data Source={Path.Combine(_dataPath, "rigging.db")}").Options);

    public void Dispose()
    {
        _output.Dispose();
        _error.Dispose();
        SqliteConnection.ClearAllPools();
        try
        {
            Directory.Delete(_dataPath, recursive: true);
        }
        catch (IOException)
        {
            // A file still open on Windows; the temp folder gets cleaned eventually.
        }
    }
}
