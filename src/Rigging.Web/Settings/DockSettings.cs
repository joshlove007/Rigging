using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Settings;

/// <summary>
/// How Rigging looks docked in HomePort: by default its menu moves into HomePort's top bar as Dock sections, so the
/// frame shows one menu (HomePort docs/docking.md). An admin who prefers Rigging's own side menu can keep it; only that
/// choice is stored ("false"), so an install that never touched the switch follows the default.
/// </summary>
public static class DockSettings
{
    public const string Key = "dock.navigationInHost";

    public static async Task<bool> NavigationInHostAsync(RiggingDb db, CancellationToken ct) =>
        !await db.Settings.AsNoTracking().AnyAsync(s => s.Key == Key && s.Value == "false", ct);

    public static Task SetNavigationInHostAsync(RiggingDb db, bool inHost, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, Key, setting => setting.Value = inHost ? null : "false", actor, address,
            "settings.dock", inHost ? "navigation in HomePort's top bar" : "navigation in Rigging's side menu", ct);
}
