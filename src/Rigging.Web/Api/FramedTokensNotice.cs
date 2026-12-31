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
    // Each page that never shows in a frame, with what its notice says.
    private static readonly (string Path, string Title, string What, string LinkText)[] Pages =
    [
        (ApiTokensPage.Path, "API tokens", "API tokens are only made and revoked on their own page", ApiTokensPage.NewTabText),
        (SignInSettingsPage.Path, "Sign-in", "sign-in settings are only changed on their own page", SignInSettingsPage.NewTabText),
        (UsersPage.Path, "Users", "users are only managed on their own page", UsersPage.NewTabText),
        ("/account", "Your account", "your account is only changed on its own page", "Open your account in a new tab"),
        ("/settings/address", "Address and framing", "Rigging's address, framing and proxies are only changed on their own page", "Open Address and framing in a new tab"),
    ];

    /// <summary>Goes after the security headers and authorization, so only a signed-in admin's framed request gets here.</summary>
    public static IApplicationBuilder UseFramedTokensNotice(this IApplicationBuilder app, Func<string> frameAncestorsNow) => app.Use(async (context, next) =>
    {
        var frameAncestors = frameAncestorsNow();
        var request = context.Request;
        var page = Array.Find(Pages, p => request.Path.StartsWithSegments(p.Path, StringComparison.OrdinalIgnoreCase));
        if (page.Path is null)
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
        await response.WriteAsync(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><meta name=\"color-scheme\" content=\"light dark\" />" +
            $"<title>{page.Title} · Rigging</title><link rel=\"stylesheet\" href=\"/app.css\" /></head><body>" +
            "<div class=\"rg-signin-page\"><main class=\"rg-signin-main\"><section class=\"rg-card rg-signin\">" +
            $"<h1>{page.Title}</h1>" +
            $"<p class=\"rg-signin-intro\">For your safety, {page.What}, never inside another site.</p>" +
            $"<a class=\"rg-button rg-button-link\" href=\"{HtmlEncoder.Default.Encode(page.Path)}\" target=\"_blank\" rel=\"noopener\">{page.LinkText}</a>" +
            "</section></main></div></body></html>",
            context.RequestAborted);
    });
}
