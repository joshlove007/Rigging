using Rigging.Web.Components.Layout;

namespace Rigging.Web.Dock;

/// <summary>
/// The app side of the Dock protocol in the browser: <c>wwwroot/js/dock.js</c>, written for Rigging from the spec, served
/// from Rigging's own origin. It speaks only to the hosts in <c>Rigging:FrameAncestors</c> (manual pairing, protocol
/// §10.8), and only when the page is framed. <c>/dock/theme.css</c> holds the host-chosen light and dark colours and,
/// once docked, hides Rigging's header so the host's top bar is the only one (protocol §2.8). The menu moves into the
/// host's bar as sections unless <see cref="Settings.DockSettings"/> keeps Rigging's own side menu.
/// </summary>
internal static class DockScript
{
    public const string ThemeCssPath = "/dock/theme.css";

    /// <summary>What dock.js implements; the manifest offers exactly these.</summary>
    public static readonly IReadOnlyList<string> Capabilities = ["theme", "navigate", "sections", "search", "shortcuts"];

    private static readonly string ThemeCss =
        $$"""
        html[data-dock-theme="light"] { color-scheme: light; {{RiggingTheme.PaletteVariables(RiggingTheme.Theme.PaletteLight)}}}
        html[data-dock-theme="dark"] { color-scheme: dark; {{RiggingTheme.PaletteVariables(RiggingTheme.Theme.PaletteDark)}}}
        html[data-docked] .rg-header { display: none !important; }
        html[data-docked] .mud-main-content { padding-top: 0 !important; }
        html[data-docked] .rg-drawer { top: 0 !important; height: 100% !important; }
        html[data-docked] .rg-drawer-back { display: flex; }
        @media (max-width: 959.98px) { html[data-docked] .rg-dock-menu { display: inline-flex; } }
        html[data-dock-sections] .rg-drawer:not(.rg-drawer-settings) { display: none !important; }
        html[data-dock-sections] .mud-layout:not(:has(.rg-drawer-settings)) .mud-main-content { margin-left: 0 !important; }
        html[data-dock-sections] .mud-layout:not(:has(.rg-drawer-settings)) .rg-dock-menu { display: none; }
        """;

    /// <summary>The stylesheet's address with a hash of its content, so a new release never shows last release's copy.</summary>
    public static readonly string ThemeCssUrl = ThemeCssPath + "?v=" +
        Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(ThemeCss)))[..12];

    public static void MapDockScript(this IEndpointRouteBuilder app) =>
        app.MapGet(ThemeCssPath, (HttpContext http) =>
            {
                http.Response.Headers.CacheControl = "max-age=3600";
                return TypedResults.Text(ThemeCss, "text/css; charset=utf-8");
            })
            .AllowAnonymous()
            .ExcludeFromDescription();

    /// <summary>The host origins where everything works inside (Dock §12.2), space-separated; empty when there are none.</summary>
    public static string FullAppOrigins(Hosting.HostingSettings hosting)
    {
        ArgumentNullException.ThrowIfNull(hosting);
        var full = hosting.FullAppAncestors;
        return full == "'none'" ? string.Empty : full;
    }

    /// <summary>
    /// The capabilities the pairing page approved, per host, as <c>origin=token,token</c> separated by spaces (an origin
    /// with nothing after the <c>=</c> may use none). A host added by hand isn't listed, and may use them all (§10.8).
    /// </summary>
    public static string ApprovedCapabilities(Hosting.HostingSettings hosting)
    {
        ArgumentNullException.ThrowIfNull(hosting);
        return string.Join(' ', hosting.DockApprovals.Select(a => $"{a.Origin}={string.Join(',', a.Capabilities.Where(Capabilities.Contains))}"));
    }

    /// <summary>The paired host origins dock.js may speak to, space-separated; empty when framing is off.</summary>
    public static string HostOrigins(Hosting.HostingSettings hosting)
    {
        ArgumentNullException.ThrowIfNull(hosting);
        var ancestors = hosting.FrameAncestors;
        return ancestors == "'none'" ? string.Empty : ancestors;
    }
}
