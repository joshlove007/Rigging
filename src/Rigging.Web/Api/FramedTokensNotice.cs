using System.Text.Encodings.Web;
using Rigging.Web.Auth;
using Rigging.Web.Components.Tokens;
using Rigging.Web.Hosting;

namespace Rigging.Web.Api;

/// <summary>
/// Token management (<see cref="ApiTokensPage"/>) never shows inside a frame: <see cref="SecurityHeaders"/> sends
/// <c>frame-ancestors 'none'</c> for its path. A framed request (<c>Sec-Fetch-Dest: iframe</c>) gets this short page
/// instead, safe to frame and with no controls, whose link opens token management in a new tab. Like
/// <see cref="FramedSignIn"/> for the sign-in pages.
/// </summary>
internal static class FramedTokensNotice
{
    /// <summary>Goes after the security headers and authorization, so only a signed-in admin's framed request gets here.</summary>
    public static IApplicationBuilder UseFramedTokensNotice(this IApplicationBuilder app, string frameAncestors) => app.Use(async (context, next) =>
    {
        var request = context.Request;
        if (!request.Path.StartsWithSegments(ApiTokensPage.Path, StringComparison.OrdinalIgnoreCase))
        {
            await next(context);
            return;
        }

        var response = context.Response;
        response.Headers.Append("Vary", "Sec-Fetch-Dest");
        if (!(HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) || !FramedSignIn.IsFramed(request))
        {
            await next(context);
            return;
        }

        response.Headers.ContentSecurityPolicy = SecurityHeaders.ContentSecurityPolicy(frameAncestors);
        if (frameAncestors != "'none'")
        {
            response.Headers.Remove("X-Frame-Options");
        }

        response.Headers.CacheControl = "no-store";
        response.ContentType = "text/html; charset=utf-8";
        var link = HtmlEncoder.Default.Encode(ApiTokensPage.Path);
        await response.WriteAsync(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><meta name=\"color-scheme\" content=\"light dark\" />" +
            "<title>API tokens · Rigging</title><link rel=\"stylesheet\" href=\"/app.css\" /></head><body>" +
            "<div class=\"rg-signin-page\"><main class=\"rg-signin-main\"><section class=\"rg-card rg-signin\">" +
            "<h1>API tokens</h1>" +
            "<p class=\"rg-signin-intro\">For your safety, API tokens are only made and revoked on their own page, never inside another site.</p>" +
            $"<a class=\"rg-button rg-button-link\" href=\"{link}\" target=\"_blank\" rel=\"noopener\">{ApiTokensPage.NewTabText}</a>" +
            "</section></main></div></body></html>",
            context.RequestAborted);
    });
}
