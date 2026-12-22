using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Tests.WebAuth;

// The command builds its own host; keep it away from the in-process web hosts other tests start.
[CollectionDefinition(nameof(AdminCliTests), DisableParallelization = true)]
public sealed class AdminCliRunsAlone;

[Collection(nameof(AdminCliTests))]
public sealed class AdminCliTests : IDisposable
{
    private readonly string _dataPath = Path.Combine(Path.GetTempPath(), "rigging-tests", "cli-" + Guid.NewGuid().ToString("N"));

    [Fact]
    public async Task Create_reads_the_password_from_stdin()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();

        var exit = await AdminCli.RunAsync(["admin", "create", "Alice", $"--Rigging:DataPath={_dataPath}"],
            new StringReader("a password from stdin\n"), output, error);

        Assert.Equal(0, exit);
        Assert.Contains("Created admin alice", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("a password from stdin", output.ToString() + error.ToString(), StringComparison.Ordinal);
        await using var db = OpenDb();
        var admin = await db.Admins.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Equal("alice", admin.UserName);
        Assert.True(AdminPasswords.Verify("a password from stdin", admin.PasswordHash));
        Assert.Null(admin.TotpSecretProtected);
    }

    [Fact]
    public async Task Create_refuses_a_short_password_and_a_taken_name()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        string[] args = ["admin", "create", "bob", $"--Rigging:DataPath={_dataPath}"];

        Assert.Equal(1, await AdminCli.RunAsync(args, new StringReader("too short\n"), output, error));
        Assert.Equal(0, await AdminCli.RunAsync(args, new StringReader("long enough password\n"), output, error));
        Assert.Equal(1, await AdminCli.RunAsync(args, new StringReader("another long password\n"), output, error));
        Assert.Contains("already an admin called bob", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Disable_and_reset_totp_end_the_admins_sessions()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var setting = $"--Rigging:DataPath={_dataPath}";
        await AdminCli.RunAsync(["admin", "create", "carol", setting], new StringReader("long enough password\n"), output, error);
        await using (var db = OpenDb())
        {
            var admin = await db.Admins.SingleAsync(TestContext.Current.CancellationToken);
            admin.TotpSecretProtected = "something";
            db.AdminSessions.Add(new AdminSession { Id = "s1", AdminId = admin.Id, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) });
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Assert.Equal(0, await AdminCli.RunAsync(["admin", "reset-totp", "carol", setting], TextReader.Null, output, error));
        Assert.Equal(0, await AdminCli.RunAsync(["admin", "disable", "carol", setting], TextReader.Null, output, error));
        Assert.Equal(0, await AdminCli.RunAsync(["admin", "list", setting], TextReader.Null, output, error));

        await using var after = OpenDb();
        var carol = await after.Admins.SingleAsync(TestContext.Current.CancellationToken);
        Assert.Null(carol.TotpSecretProtected);
        Assert.True(carol.Disabled);
        Assert.NotNull((await after.AdminSessions.SingleAsync(TestContext.Current.CancellationToken)).RevokedAt);
        Assert.Equal(2, await after.Audit.CountAsync(a => a.Action == "admin.totp.reset" || a.Action == "admin.disabled", TestContext.Current.CancellationToken));
        Assert.Contains("carol", output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Reset_password_reads_stdin_and_ends_the_sessions_in_one_go()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var setting = $"--Rigging:DataPath={_dataPath}";
        await AdminCli.RunAsync(["admin", "create", "dave", setting], new StringReader("the first password\n"), output, error);
        await using (var db = OpenDb())
        {
            var admin = await db.Admins.SingleAsync(TestContext.Current.CancellationToken);
            db.AdminSessions.Add(new AdminSession { Id = "s1", AdminId = admin.Id, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1) });
            await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        }

        Assert.Equal(1, await AdminCli.RunAsync(["admin", "reset-password", "dave", setting], new StringReader("short\n"), output, error));
        Assert.Equal(0, await AdminCli.RunAsync(["admin", "reset-password", "dave", setting], new StringReader("the second password\n"), output, error));

        await using var after = OpenDb();
        var dave = await after.Admins.SingleAsync(TestContext.Current.CancellationToken);
        Assert.True(AdminPasswords.Verify("the second password", dave.PasswordHash));
        Assert.NotNull((await after.AdminSessions.SingleAsync(TestContext.Current.CancellationToken)).RevokedAt);
        Assert.True(await after.Audit.AnyAsync(a => a.Action == "admin.password.reset", TestContext.Current.CancellationToken));
        Assert.Contains("The password for dave is changed", output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("the second password", output.ToString() + error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Unknown_admin_changes_nothing_and_says_so()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();

        Assert.Equal(1, await AdminCli.RunAsync(["admin", "disable", "nobody", $"--Rigging:DataPath={_dataPath}"], TextReader.Null, output, error));

        Assert.Equal(string.Empty, output.ToString());
        Assert.Contains("no admin called nobody", error.ToString(), StringComparison.Ordinal);
        await using var db = OpenDb();
        Assert.False(await db.Audit.AnyAsync(a => a.Action == "admin.disabled", TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Every_credential_change_replaces_the_stamp()
    {
        using var output = new StringWriter();
        using var error = new StringWriter();
        var setting = $"--Rigging:DataPath={_dataPath}";
        await AdminCli.RunAsync(["admin", "create", "erin", setting], new StringReader("the first password\n"), output, error);
        var seen = new List<string> { await StampAsync() };

        // reset-totp counts even before any authenticator was set up.
        foreach (var command in new[] { "reset-totp", "disable", "enable", "reset-password" })
        {
            var input = command == "reset-password" ? new StringReader("the second password\n") : TextReader.Null;
            Assert.Equal(0, await AdminCli.RunAsync(["admin", command, "erin", setting], input, output, error));
            seen.Add(await StampAsync());
        }

        Assert.All(seen, stamp => Assert.False(string.IsNullOrEmpty(stamp)));
        Assert.Equal(seen.Count, seen.Distinct().Count());

        async Task<string> StampAsync()
        {
            await using var db = OpenDb();
            return (await db.Admins.SingleAsync(TestContext.Current.CancellationToken)).CredentialStamp;
        }
    }

    private RiggingDb OpenDb() =>
        new(new DbContextOptionsBuilder<RiggingDb>().UseSqlite($"Data Source={Path.Combine(_dataPath, "rigging.db")}").Options);

    public void Dispose()
    {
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
