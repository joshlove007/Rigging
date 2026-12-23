using System.Text.Encodings.Web;
using Rigging.Web.Auth;
using Rigging.Web.Components.SignInAdmin;
using Rigging.Web.Components.Tokens;
using Rigging.Web.Hosting;

namespace Rigging.Web.Api;

/// <summary>
/// Token management (<see cref="ApiTokensPage"/>) and sign-in settings (<see cref="SignInSettingsPage"/>) never show
/// inside a frame: <see cref="SecurityHeaders"/> sends <c>frame-ancestors 'none'</c> for their paths. A framed request
/// (<c>Sec-Fetch-Dest: iframe</c>) gets this short page instead, safe to frame and with no controls, whose link opens the
/// page in a new tab. Like <see cref="FramedSignIn"/> for the sign-in pages.
/// </summary>
internal static class FramedTokensNotice
{
    /// <summary>Goes after the security headers and authorization, so only a signed-in admin's framed request gets here.</summary>
    public static IApplicationBuilder UseFramedTokensNotice(this IApplicationBuilder app, string frameAncestors) => app.Use(async (context, next) =>
    {
        var request = context.Request;
        var tokens = request.Path.StartsWithSegments(ApiTokensPage.Path, StringComparison.OrdinalIgnoreCase);
        if (!tokens && !request.Path.StartsWithSegments(SignInSettingsPage.Path, StringComparison.OrdinalIgnoreCase))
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
        var link = HtmlEncoder.Default.Encode(tokens ? ApiTokensPage.Path : SignInSettingsPage.Path);
        var (title, intro, linkText) = tokens
            ? ("API tokens", "For your safety, API tokens are only made and revoked on their own page, never inside another site.", ApiTokensPage.NewTabText)
            : ("Sign-in", "For your safety, sign-in settings are only changed on their own page, never inside another site.", SignInSettingsPage.NewTabText);
        await response.WriteAsync(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><meta name=\"color-scheme\" content=\"light dark\" />" +
            $"<title>{title} · Rigging</title><link rel=\"stylesheet\" href=\"/app.css\" /></head><body>" +
            "<div class=\"rg-signin-page\"><main class=\"rg-signin-main\"><section class=\"rg-card rg-signin\">" +
            $"<h1>{title}</h1>" +
            $"<p class=\"rg-signin-intro\">{intro}</p>" +
            $"<a class=\"rg-button rg-button-link\" href=\"{link}\" target=\"_blank\" rel=\"noopener\">{linkText}</a>" +
            "</section></main></div></body></html>",
            context.RequestAborted);
    });
}
