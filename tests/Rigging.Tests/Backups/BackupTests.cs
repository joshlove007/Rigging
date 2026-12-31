using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Audit;
using Rigging.Web.Backups;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Backups;

public sealed class BackupTests
{
    [Fact]
    public async Task Back_up_now_makes_a_consistent_copy_of_the_database_and_nothing_else()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out _);
        var backups = app.Services.GetRequiredService<BackupService>();
        await using (var scope = app.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            AuditLog.Add(db, "admin example", "example.action", "kept in the backup");
            await db.SaveChangesAsync(Ct);
        }

        var (file, error) = await backups.BackUpNowAsync("admin example", null, Ct);

        Assert.Null(error);
        Assert.True(DatabaseBackups.IsBackupName(file!.Name));
        var folder = Path.Combine(factory.DataPath, DatabaseBackups.FolderName);
        // Only the database: never the Data Protection keys or anything else from the data folder.
        Assert.Equal([file.Name], Directory.GetFileSystemEntries(folder).Select(Path.GetFileName));
        await using var copy = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(folder, file.Name), Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
        await copy.OpenAsync(Ct);
        await using var command = copy.CreateCommand();
        command.CommandText = "SELECT COUNT(*) FROM Audit WHERE Details = 'kept in the backup'";
        Assert.Equal(1L, await command.ExecuteScalarAsync(Ct));
        command.CommandText = "PRAGMA integrity_check";
        Assert.Equal("ok", await command.ExecuteScalarAsync(Ct));
        // One self-contained file: a rollback journal, not the live database's WAL, so no -wal or -shm goes with it.
        command.CommandText = "PRAGMA journal_mode";
        Assert.Equal("delete", await command.ExecuteScalarAsync(Ct));
        Assert.Contains(await AuditAsync(app), a => a.Action == BackupService.BackupAction && a.Details == $"{file.Name} (on request)" && a.Actor == "admin example");
    }

    [Fact]
    public async Task A_backup_is_refused_when_the_disk_is_nearly_full()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out _, s => s.AddSingleton<BackupDisk>(new FullDisk()));
        var backups = app.Services.GetRequiredService<BackupService>();

        var (file, error) = await backups.BackUpNowAsync("admin example", null, Ct);

        Assert.Null(file);
        Assert.Contains("MB is free", error, StringComparison.Ordinal);
        var folder = Path.Combine(factory.DataPath, DatabaseBackups.FolderName);
        Assert.Empty(Directory.Exists(folder) ? Directory.GetFileSystemEntries(folder) : []);
        Assert.Contains(await AuditAsync(app), a => a.Action == BackupService.FailedAction && a.Details!.Contains("MB is free", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_failed_backup_leaves_no_temporary_copy_behind()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out var clock);
        var backups = app.Services.GetRequiredService<BackupService>();
        var folder = Directory.CreateDirectory(Path.Combine(factory.DataPath, DatabaseBackups.FolderName)).FullName;
        // Every name for this second is taken, so the finished copy has nowhere to go.
        var stamp = clock.GetUtcNow().UtcDateTime.ToString("yyyyMMddHHmmss", System.Globalization.CultureInfo.InvariantCulture);
        for (var n = 1; n < 100; n++)
        {
            await File.WriteAllTextAsync(Path.Combine(folder, n == 1 ? $"rigging-{stamp}.db" : $"rigging-{stamp}-{n}.db"), "", Ct);
        }

        var (file, error) = await backups.BackUpNowAsync("admin example", null, Ct);

        Assert.Null(file);
        Assert.NotNull(error);
        Assert.DoesNotContain(Directory.GetFileSystemEntries(folder), f => !DatabaseBackups.IsBackupName(Path.GetFileName(f)));
        Assert.Equal(99, Directory.GetFiles(folder).Length);
    }

    [Fact]
    public async Task Retention_never_deletes_the_backup_just_made_even_after_the_clock_goes_back()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out var clock);
        var backups = app.Services.GetRequiredService<BackupService>();
        Assert.Null(await backups.SaveSettingsAsync(new BackupSettings { Keep = 2 }, "admin example", null, Ct));
        var older = (await backups.BackUpNowAsync("admin example", null, Ct)).File!.Name;
        clock.Advance(TimeSpan.FromMinutes(1));
        var newer = (await backups.BackUpNowAsync("admin example", null, Ct)).File!.Name;

        // The clock is set back a day: the new backup's name sorts oldest.
        clock.Advance(TimeSpan.FromDays(-1));
        var made = (await backups.BackUpNowAsync("admin example", null, Ct)).File!.Name;

        Assert.Equal([newer, made], (await backups.ListAsync(Ct)).Files.Select(f => f.Name));
        Assert.DoesNotContain(older, (await backups.ListAsync(Ct)).Files.Select(f => f.Name));
    }

    [Fact]
    public async Task A_backups_folder_that_is_a_link_is_refused()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out _);
        var elsewhere = Directory.CreateDirectory(Path.Combine(factory.DataPath, "elsewhere")).FullName;
        try
        {
            Directory.CreateSymbolicLink(Path.Combine(factory.DataPath, DatabaseBackups.FolderName), elsewhere);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Assert.Skip("This machine doesn't let the tests make symbolic links.");
        }

        var (file, error) = await app.Services.GetRequiredService<BackupService>().BackUpNowAsync("admin example", null, Ct);

        Assert.Null(file);
        Assert.Contains("link", error, StringComparison.Ordinal);
        Assert.Empty(Directory.GetFileSystemEntries(elsewhere));
        Assert.Empty((await app.Services.GetRequiredService<BackupService>().ListAsync(Ct)).Files);
    }

    [Fact]
    public async Task A_restart_doesnt_run_the_days_backup_again_and_backups_run_one_at_a_time()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out var clock);
        Assert.NotNull(await app.Services.GetRequiredService<BackupService>().RunDueAsync(Ct));

        // A new service, as after a restart, reads the last run from the database.
        using var restarted = new BackupService(app.Services.GetRequiredService<IServiceScopeFactory>(), clock,
            new BackupDisk(), Microsoft.Extensions.Logging.Abstractions.NullLogger<BackupService>.Instance);
        clock.Advance(TimeSpan.FromHours(2));
        Assert.Null(await restarted.RunDueAsync(Ct));

        // Three at once: each finishes before the next starts, so each gets its own complete file.
        var service = app.Services.GetRequiredService<BackupService>();
        var results = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => service.BackUpNowAsync("admin example", null, Ct)));
        Assert.All(results, r => Assert.Null(r.Error));
        Assert.Equal(3, results.Select(r => r.File!.Name).Distinct().Count());
        Assert.Equal(4, (await service.ListAsync(Ct)).Files.Count);
    }

    [Fact]
    public async Task Only_the_newest_backups_are_kept()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out var clock);
        var backups = app.Services.GetRequiredService<BackupService>();
        Assert.Null(await backups.SaveSettingsAsync(new BackupSettings { Keep = 2 }, "admin example", null, Ct));

        var made = new List<string>();
        for (var i = 0; i < 4; i++)
        {
            made.Add((await backups.BackUpNowAsync("admin example", null, Ct)).File!.Name);
            clock.Advance(TimeSpan.FromMinutes(1));
        }

        var (_, files, _) = await backups.ListAsync(Ct);
        Assert.Equal([made[3], made[2]], files.Select(f => f.Name));
        Assert.Contains(await AuditAsync(app), a => a.Details == $"{made[3]} (on request), 1 older removed");
    }

    [Fact]
    public async Task Backups_in_the_same_second_never_overwrite_each_other()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out _);
        var backups = app.Services.GetRequiredService<BackupService>();

        var first = (await backups.BackUpNowAsync("admin example", null, Ct)).File!;
        var second = (await backups.BackUpNowAsync("admin example", null, Ct)).File!;

        Assert.NotEqual(first.Name, second.Name);
        Assert.EndsWith("-2.db", second.Name, StringComparison.Ordinal);
        Assert.Equal([second.Name, first.Name], (await backups.ListAsync(Ct)).Files.Select(f => f.Name));
    }

    [Fact]
    public async Task A_scheduled_backup_runs_once_a_day_by_default_and_never_when_off()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out var clock);
        var backups = app.Services.GetRequiredService<BackupService>();

        Assert.Equal(BackupSettings.Daily, (await backups.ReadSettingsAsync(Ct)).Schedule);
        Assert.NotNull(await backups.RunDueAsync(Ct));
        clock.Advance(TimeSpan.FromHours(12));
        Assert.Null(await backups.RunDueAsync(Ct));

        // Deleting backups by hand doesn't make the next one due early: the last run is kept in settings.
        foreach (var file in Directory.GetFiles(Path.Combine(factory.DataPath, DatabaseBackups.FolderName)))
        {
            File.Delete(file);
        }

        Assert.Null(await backups.RunDueAsync(Ct));
        clock.Advance(TimeSpan.FromHours(12));
        Assert.NotNull(await backups.RunDueAsync(Ct));
        Assert.Contains(await AuditAsync(app), a => a.Actor == AuditLog.System && a.Details!.EndsWith("(scheduled)", StringComparison.Ordinal));

        await backups.SaveSettingsAsync(new BackupSettings { Schedule = BackupSettings.Off }, "admin example", null, Ct);
        clock.Advance(TimeSpan.FromDays(30));
        Assert.Null(await backups.RunDueAsync(Ct));
    }

    [Fact]
    public async Task A_failing_schedule_is_audited_backs_off_and_says_how_long_since_the_last_good_backup()
    {
        await using var factory = new RiggingFactory();
        await using var app = WithClock(factory, out var clock);
        var backups = app.Services.GetRequiredService<BackupService>();
        Assert.NotNull(await backups.RunDueAsync(Ct));
        var folder = Path.Combine(factory.DataPath, DatabaseBackups.FolderName);

        // Three days on, the backups folder can't be used (a file where it should be).
        Directory.Delete(folder, recursive: true);
        await File.WriteAllTextAsync(folder, "", Ct);
        clock.Advance(TimeSpan.FromDays(3));
        Assert.Null(await backups.RunDueAsync(Ct));
        var failed = (await AuditAsync(app)).Single(a => a.Action == BackupService.FailedAction);
        Assert.Equal("scheduled: Rigging can't write to its backups folder; no successful backup in 3 days", failed.Details);

        // Not tried again on every tick, but within the hour after.
        clock.Advance(TimeSpan.FromMinutes(30));
        await backups.RunDueAsync(Ct);
        Assert.Single(await AuditAsync(app), a => a.Action == BackupService.FailedAction);
        clock.Advance(TimeSpan.FromMinutes(31));
        await backups.RunDueAsync(Ct);

        // Tried again and audited, but only the first failure of the day alerts, even after a restart (it's stored).
        Assert.Single(await AuditAsync(app), a => a.Action == BackupService.FailedAction);
        Assert.Single(await AuditAsync(app), a => a.Action == BackupService.FailedAgainAction);
        Assert.Null(Rigging.Web.Alerts.AlertWatcher.Classify((await AuditAsync(app)).Single(a => a.Action == BackupService.FailedAgainAction)));
        for (var i = 0; i < 22; i++)
        {
            clock.Advance(TimeSpan.FromMinutes(61));
            await backups.RunDueAsync(Ct);
        }

        Assert.Single(await AuditAsync(app), a => a.Action == BackupService.FailedAction);
        clock.Advance(TimeSpan.FromHours(2));
        await backups.RunDueAsync(Ct);
        Assert.Equal(2, (await AuditAsync(app)).Count(a => a.Action == BackupService.FailedAction));

        // The failure that alerts quotes Rigging's own words.
        var alert = Rigging.Web.Alerts.AlertWatcher.Classify(failed)!;
        Assert.False(alert.Tier0);
        Assert.Contains("no successful backup in 3 days", alert.Text, StringComparison.Ordinal);
        Assert.Equal("backup-failed:" + failed.At.UtcDateTime.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), alert.ThrottleKey);
        Assert.True(new Rigging.Web.Alerts.AlertSettings { ExpiryWarning = false }.IsOn(alert.Event));
    }

    [Theory]
    [InlineData("hourly", 14, "how often")]
    [InlineData(BackupSettings.Daily, 0, "between 1")]
    [InlineData(BackupSettings.Weekly, 1000, "between 1")]
    public async Task Unusable_settings_are_refused(string schedule, int keep, string says)
    {
        await using var factory = new RiggingFactory();
        var backups = factory.Services.GetRequiredService<BackupService>();

        Assert.Contains(says, await backups.SaveSettingsAsync(new BackupSettings { Schedule = schedule, Keep = keep }, "admin example", null, Ct), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("rigging-20261231064000.db", true)]
    [InlineData("rigging-20261231064000-12.db", true)]
    [InlineData(".partial-abc.db", false)]
    [InlineData("rigging.db", false)]
    [InlineData("rigging-20261231064000.db-journal", false)]
    [InlineData("../rigging-20261231064000.db", false)]
    public void Only_backup_names_are_backups(string name, bool backup) =>
        Assert.Equal(backup, DatabaseBackups.IsBackupName(name));

    [Fact]
    public async Task The_backups_page_offers_back_up_now_and_says_what_is_not_in_a_backup()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "backups");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var page = await GetWithSessionAsync(client, "/settings/backups", token);
        var body = await page.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("Back up now", body, StringComparison.Ordinal);
        Assert.Contains("Not the encryption keys", body, StringComparison.Ordinal);
        Assert.Contains("Not what the agents keep on their hosts", body, StringComparison.Ordinal);
        Assert.Contains("Disaster recovery export", body, StringComparison.Ordinal);
        Assert.Contains("Lose the passphrase and the file is useless.", body, StringComparison.Ordinal);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<List<AuditEntry>> AuditAsync(WebApplicationFactory<Program> app)
    {
        await using var scope = app.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking().ToListAsync(Ct);
    }

    private sealed class FullDisk : BackupDisk
    {
        public override long? FreeBytes(string folder) => 1024 * 1024;
    }

    private static WebApplicationFactory<Program> WithClock(RiggingFactory factory, out ManualClock clock, Action<IServiceCollection>? more = null)
    {
        var manual = clock = new ManualClock();
        var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.AddSingleton<TimeProvider>(manual);
            more?.Invoke(s);
        }));
        _ = app.Services;
        return app;
    }

    internal sealed class ManualClock : TimeProvider
    {
        // Stopped, so backups in a test land in the same second unless it moves on.
        private DateTimeOffset _now = new(DateTimeOffset.UtcNow.Ticks / TimeSpan.TicksPerSecond * TimeSpan.TicksPerSecond, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }
}
