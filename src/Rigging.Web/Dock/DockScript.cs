using Rigging.Web.Components.Layout;

namespace Rigging.Web.Dock;

/// <summary>
/// The app side of the Dock protocol in the browser: <c>wwwroot/js/dock.js</c>, written for Rigging from the spec, served
/// from Rigging's own origin. It speaks only to the hosts in <c>Rigging:FrameAncestors</c> (manual pairing, protocol
/// §10.8), and only when the page is framed. <c>/dock/theme.css</c> holds the host-chosen light and dark colours and
/// hides Rigging's own header and menu once the host shows its sections.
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
        html[data-dock-sections] .rg-header, html[data-dock-sections] .rg-drawer { display: none !important; }
        html[data-dock-sections] .mud-main-content { padding-top: 0 !important; margin-left: 0 !important; }
        """;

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
