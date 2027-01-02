using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Web.Settings;

/// <summary>
/// How Rigging looks docked in HomePort: by default its menu moves into HomePort's top bar as Dock sections, so the
/// frame shows one menu (HomePort docs/docking.md). An admin who prefers Rigging's own side menu can keep it.
/// With no row at all, nobody ever chose, so the default applies. Before this default changed, turning the old switch off
/// left the row with a null value (it was never deleted), so a null row is that deliberate "off": the side menu. New
/// choices are stored as "true" or "false".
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

    /// <summary>
    /// The admin's choice on Settings > Portals. Finding more gives a paired home portal more, so it always takes a confirm
    /// made for it, whatever the setting says. Finding less only takes away, so it follows the Address group, like taking
    /// a framing site away (Dock section 12.2). False when the confirm is missing, and nothing is saved.
    /// </summary>
    internal static async Task<bool> ChooseSearchCoverageAsync(
        RiggingDb db, IConfirmCheck confirm, string? sessionId, Search.SearchCoverage coverage, string actor, string? address,
        CancellationToken ct)
    {
        if (coverage != await SearchCoverageAsync(db, ct)
            && !(coverage == Search.SearchCoverage.Everything
                ? await confirm.AllowsNewAsync(sessionId, ConfirmScope.HostSearch, ct)
                : await confirm.AllowsAsync(sessionId, ConfirmGroup.Address, ct)))
        {
            return false;
        }

        await SetSearchCoverageAsync(db, coverage, actor, address, ct);
        return true;
    }

    public static Task SetSearchCoverageAsync(RiggingDb db, Search.SearchCoverage coverage, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        return HomePortSettings.WriteAsync(db, SearchKey, setting => setting.Value = coverage == Search.SearchCoverage.PagesOnly ? "pages" : "all",
            actor, address, "settings.dock.search",
            coverage == Search.SearchCoverage.PagesOnly ? "HomePort's search finds pages only" : "HomePort's search finds pages, apps, containers and hosts", ct);
    }

    public static async Task<bool> NavigationInHostAsync(RiggingDb db, CancellationToken ct)
    {
        var row = await db.Settings.AsNoTracking().Where(s => s.Key == Key).Select(s => new { s.Value }).FirstOrDefaultAsync(ct);
        return row is null || row.Value == "true";
    }

    public static Task SetNavigationInHostAsync(RiggingDb db, bool inHost, string actor, string? address, CancellationToken ct) =>
        HomePortSettings.WriteAsync(db, Key, setting => setting.Value = inHost ? "true" : "false", actor, address,
            "settings.dock", inHost ? "navigation in HomePort's top bar" : "navigation in Rigging's side menu", ct);
}
