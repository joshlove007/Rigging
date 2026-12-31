namespace Rigging.Web.Hosting;

/// <summary>
/// Security headers on every response. Scripts, styles, fonts and connections stay on Rigging's own origin (MudBlazor
/// needs inline styles). Framing follows <c>Rigging:FrameAncestors</c> (space-separated origins, default none), so
/// HomePort can show Rigging as a tab; the sign-in pages are never framed, so a password is only typed at the top level.
/// Framing only works when both are on the same site (rigging.example.com inside homeport.example.com), because the
/// session cookie is SameSite=Strict; a framed sign-in shows a link to sign in in a new tab (<see cref="Auth.FramedSignIn"/>).
/// See docs/configuration.md.
/// </summary>
internal static class SecurityHeaders
{
    public const string FrameAncestorsSetting = "Rigging:FrameAncestors";

    /// <summary>
    /// Paths (and everything under them) that always send <c>frame-ancestors 'none'</c>: sign-in (providers won't be
    /// framed, and <see cref="Auth.FramedSignIn"/> covers a framed request), and Address and framing and the Dock pairing
    /// page, which decide who may frame Rigging. Every other page, account, token and sign-in settings included, sends the docking list, so
    /// only a site on it can frame them (Josh's call, 2026-12-31).
    /// </summary>
    public static readonly string[] TopLevelOnlyPaths = ["/signin", "/settings/address", Dock.DockPairingNames.PagePath];

    /// <summary>
    /// Pages only a site with full-app framing (Dock §12.2) may frame: they send that shorter list
    /// (<see cref="HostingSettings.FullAppAncestors"/>). Docked in a site without it, the page shows a link to open it in
    /// a new tab instead (<c>TopLevelOnly FullApp</c>).
    /// </summary>
    public static readonly string[] FullAppPaths = ["/settings/tokens", "/settings/sign-in", "/settings/users", "/settings/alerts", "/account"];

    public static string ContentSecurityPolicy(string frameAncestors) =>
        "default-src 'self'; " +
        "script-src 'self'; " +
        "style-src 'self' 'unsafe-inline'; " +
        // App icons on the Apps page come from homarr-labs/dashboard-icons on jsDelivr (Status/StatusChips.IconBaseUrl).
        "img-src 'self' data: https://cdn.jsdelivr.net; " +
        "font-src 'self'; " +
        "connect-src 'self'; " +
        "form-action 'self'; " +
        "base-uri 'self'; " +
        "object-src 'none'; " +
        $"frame-ancestors {frameAncestors}";

    public const string PermissionsPolicy = "camera=(), microphone=(), geolocation=(), payment=(), usb=(), display-capture=()";

    /// <summary>The frame ancestors in the server's settings (Compose) as a CSP source list, <c>'none'</c> when unset.</summary>
    public static string FrameAncestors(IConfiguration config)
    {
        var origins = (config[FrameAncestorsSetting] ?? string.Empty)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(NormalizeOrigin)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        return origins.Count == 0 ? "'none'" : string.Join(' ', origins);
    }

    /// <summary>Accepts only a bare http(s) origin, so the setting can't add other CSP directives.</summary>
    internal static string NormalizeOrigin(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            uri.PathAndQuery != "/" || uri.Fragment.Length > 0 || uri.UserInfo.Length > 0 ||
            !uri.IdnHost.All(char.IsAscii))
        {
            throw new InvalidOperationException(
                $"'{value}' in {FrameAncestorsSetting} isn't an origin. Use the form https://homeport.example.com[:port], separated by spaces.");
        }

        var host = uri.HostNameType == UriHostNameType.IPv6 ? uri.Host : uri.IdnHost;
        return (uri.IsDefaultPort ? $"{uri.Scheme}://{host}" : $"{uri.Scheme}://{host}:{uri.Port}").ToLowerInvariant();
    }

    /// <summary>
    /// <paramref name="frameAncestors"/> and <paramref name="fullAppAncestors"/> are read on every request
    /// (<see cref="HostingSettings.FrameAncestors"/>, <see cref="HostingSettings.FullAppAncestors"/>), so a site added,
    /// removed or changed on Settings › Address and framing counts from the next one.
    /// </summary>
    public static IApplicationBuilder UseSecurityHeaders(this IApplicationBuilder app, Func<string> frameAncestors, Func<string> fullAppAncestors)
    {
        ArgumentNullException.ThrowIfNull(frameAncestors);
        ArgumentNullException.ThrowIfNull(fullAppAncestors);
        var topLevelPolicy = ContentSecurityPolicy("'none'");
        return app.Use((context, next) =>
        {
            var path = context.Request.Path;
            var ancestors = FullAppPaths.Any(p => path.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase)) ? fullAppAncestors() : frameAncestors();
            var framingAllowed = ancestors != "'none'";
            var topLevelOnly = !framingAllowed ||
                TopLevelOnlyPaths.Any(p => path.StartsWithSegments(p, StringComparison.OrdinalIgnoreCase));
            var headers = context.Response.Headers;
            headers.ContentSecurityPolicy = topLevelOnly ? topLevelPolicy : ContentSecurityPolicy(ancestors);
            if (topLevelOnly)
            {
                // For browsers that predate frame-ancestors.
                headers.XFrameOptions = "DENY";
            }

            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "same-origin";
            headers["Cross-Origin-Opener-Policy"] = "same-origin";
            headers["Origin-Agent-Cluster"] = "?1";
            headers["Permissions-Policy"] = PermissionsPolicy;
            return next(context);
        });
    }
}
