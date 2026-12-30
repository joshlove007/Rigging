using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Settings;

/// <summary>
/// How Rigging looks docked in HomePort: by default it keeps its side menu and only its top bar goes. Optionally the
/// menu moves into HomePort's top bar as Dock sections instead.
/// </summary>
public static class DockSettings
{
    public const string Key = "dock.navigationInHost";

    public static Task<bool> NavigationInHostAsync(RiggingDb db, CancellationToken ct) =>
        db.Settings.AsNoTracking().AnyAsync(s => s.Key == Key && s.Value == "true", ct);

    public static Task SetNavigationInHostAsync(RiggingDb db, bool inHost, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, Key, setting => setting.Value = inHost ? "true" : null, actor, address,
            "settings.dock", inHost ? "navigation in HomePort's top bar" : "navigation in Rigging's side menu", ct);
}
