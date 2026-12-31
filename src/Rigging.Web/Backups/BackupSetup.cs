using Rigging.Web.Backups;

namespace Rigging.Web;

/// <summary>Backups of Rigging's own database: <c>builder.AddBackups()</c> in Program.cs.</summary>
public static class BackupSetup
{
    public static void AddBackups(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddSingleton<BackupDisk>();
        builder.Services.AddSingleton<BackupService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<BackupService>());
    }
}
