using Rigging.Web.Components.Layout;

namespace Rigging.Web.Dock;

/// <summary>
/// The app side of the Dock protocol in the browser: <c>wwwroot/js/dock.js</c>, written for Rigging from the spec, served
/// from Rigging's own origin. It speaks only to the hosts in <c>Rigging:FrameAncestors</c> (manual pairing, protocol
/// §10.8), and only when the page is framed. <c>/dock/theme.css</c> holds the host-chosen light and dark colours and,
/// once the host shows Rigging's sections, hides the navigation (drawer, menu button and brand). The header stays, so
/// the theme and account menus, with sign-out, are still there.
/// </summary>
internal static class DockScript
{
    public const string ThemeCssPath = "/dock/theme.css";

    /// <summary>What dock.js implements; the manifest offers exactly these.</summary>
    public static readonly IReadOnlyList<string> Capabilities = ["theme", "navigate", "sections"];

    private static readonly string ThemeCss =
        $$"""
        html[data-dock-theme="light"] { color-scheme: light; {{RiggingTheme.PaletteVariables(RiggingTheme.Theme.PaletteLight)}}}
        html[data-dock-theme="dark"] { color-scheme: dark; {{RiggingTheme.PaletteVariables(RiggingTheme.Theme.PaletteDark)}}}
        html[data-dock-sections] .rg-drawer, html[data-dock-sections] .rg-brand, html[data-dock-sections] .rg-header button[aria-label="Menu"] { display: none !important; }
        html[data-dock-sections] .mud-main-content { margin-left: 0 !important; }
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

    /// <summary>The paired host origins dock.js may speak to, space-separated; empty when framing is off.</summary>
    public static string HostOrigins(IConfiguration config)
    {
        var ancestors = Hosting.SecurityHeaders.FrameAncestors(config);
        return ancestors == "'none'" ? string.Empty : ancestors;
    }
}
