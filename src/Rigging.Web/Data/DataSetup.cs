using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;

namespace Rigging.Web.Data;

/// <summary>Where Rigging keeps its state, and how the database and Data Protection keys are set up.</summary>
internal static class DataSetup
{
    /// <summary>
    /// <c>Rigging:DataPath</c> (env <c>Rigging__DataPath</c>), default <c>/data</c> in the image and <c>App_Data</c>
    /// next to the app when run from source.
    /// </summary>
    public static string DataPath(IConfiguration config, IHostEnvironment env) =>
        config["Rigging:DataPath"] is { Length: > 0 } path ? path : Path.Combine(env.ContentRootPath, "App_Data");

    public static void AddRiggingData(this WebApplicationBuilder builder)
    {
        var dataPath = DataPath(builder.Configuration, builder.Environment);
        // The database holds password hashes, so the whole data folder is private to the app's user, like the keys.
        OwnerOnlyDirectory(dataPath);
        var keys = OwnerOnlyDirectory(Path.Combine(dataPath, "keys"));

        var connection = new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = Path.Combine(dataPath, "rigging.db") };
        builder.Services.AddDbContext<RiggingDb>(o => o.UseSqlite(connection.ToString()));
        builder.Services.AddDataProtection()
            .SetApplicationName("Rigging")
            .PersistKeysToFileSystem(keys);
    }

    /// <summary>
    /// Creates the folder (or tightens an existing one) so only the app's own user can list or enter it. On Windows the
    /// folder keeps the inherited ACL of the data folder. Throws <see cref="InvalidOperationException"/> with the fix
    /// (and the file system error inside) when that can't be done.
    /// </summary>
    internal static DirectoryInfo OwnerOnlyDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                var dir = Directory.CreateDirectory(path);
                ProveWritable(path);
                return dir;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                throw new InvalidOperationException(
                    $"Rigging can't write to {path}. Give the Windows user it runs as ({Environment.UserName}) write access " +
                    "to that folder (Properties > Security), or set Rigging:DataPath to a folder that user can write to.", ex);
            }
        }

        const UnixFileMode ownerOnly = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute;
        try
        {
            var dir = Directory.CreateDirectory(path, ownerOnly);
            if (File.GetUnixFileMode(path) != ownerOnly)
            {
                File.SetUnixFileMode(path, ownerOnly);
            }

            // Prove we really own it: a folder already at 0700 but owned by someone else would fail later anyway.
            ProveWritable(path);
            return dir;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            // Starting anyway would leave the data readable (or replaceable) by other users, so refuse with the fix.
            throw new InvalidOperationException(
                $"Rigging can't make {path} private. It must be owned by the user Rigging runs as (uid {CurrentUid()}). " +
                $"On the host, run: chown -R {CurrentUid()} <the host folder mounted at {path}>", ex);
        }
    }

    // A fresh name and CreateNew, so the probe can never follow or overwrite something already there.
    private static void ProveWritable(string path)
    {
        var probe = Path.Combine(path, $".rigging-write-check-{Guid.NewGuid():N}");
        using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose))
        {
        }
    }

    // The effective uid from /proc (no passwd entry is needed, which matters with --user or PUID setups).
    private static string CurrentUid()
    {
        try
        {
            var line = File.ReadLines("/proc/self/status").FirstOrDefault(l => l.StartsWith("Uid:", StringComparison.Ordinal));
            var fields = line?.Split((char[])['\t', ' '], StringSplitOptions.RemoveEmptyEntries);
            return fields is { Length: > 2 } ? fields[2] : "unknown";
        }
        catch (IOException)
        {
            return "unknown";
        }
    }

    public static async Task MigrateAsync(this WebApplication app)
    {
        await using var scope = app.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await db.Database.MigrateAsync();
        await EntraSubjects.FinishAsync(db, (scope.ServiceProvider.GetService<TimeProvider>() ?? TimeProvider.System).GetUtcNow());
    }
}
