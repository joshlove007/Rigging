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

    /// <summary>How much HomePort's search may cover (protocol §12.2: the app's admin chooses): "pages" or "all". Unset is all.</summary>
    public const string SearchKey = "dock.search";

    public static async Task<Search.SearchCoverage> SearchCoverageAsync(RiggingDb db, CancellationToken ct) =>
        await db.Settings.AsNoTracking().AnyAsync(s => s.Key == SearchKey && s.Value == "pages", ct)
            ? Search.SearchCoverage.PagesOnly
            : Search.SearchCoverage.Everything;

    public static Task SetSearchCoverageAsync(RiggingDb db, Search.SearchCoverage coverage, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, SearchKey, setting => setting.Value = coverage == Search.SearchCoverage.PagesOnly ? "pages" : "all",
            actor, address, "settings.dock.search",
            coverage == Search.SearchCoverage.PagesOnly ? "HomePort's search finds pages only" : "HomePort's search finds pages, apps, containers and hosts", ct);

    public static Task<bool> NavigationInHostAsync(RiggingDb db, CancellationToken ct) =>
        db.Settings.AsNoTracking().AnyAsync(s => s.Key == Key && s.Value == "true", ct);

    public static Task SetNavigationInHostAsync(RiggingDb db, bool inHost, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, Key, setting => setting.Value = inHost ? "true" : null, actor, address,
            "settings.dock", inHost ? "navigation in HomePort's top bar" : "navigation in Rigging's side menu", ct);
}
