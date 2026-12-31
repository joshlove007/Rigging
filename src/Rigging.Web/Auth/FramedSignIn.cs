using System.Text.Encodings.Web;
using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// Passwords are only typed at the top level, so the sign-in pages are never framed (<see cref="SecurityHeaders"/>).
/// When Rigging is shown inside HomePort and the session has ended, the frame lands on the sign-in page; instead of a
/// frame the browser refuses to show, it gets a short page, safe to frame, with a link that opens sign-in in a new tab.
/// Browsers say a request is for a frame with <c>Sec-Fetch-Dest</c>.
/// </summary>
internal static class FramedSignIn
{
    public const string LinkText = "Open Rigging in a new tab to sign in";

    public static bool IsFramed(HttpRequest request) =>
        request.Headers["Sec-Fetch-Dest"].ToString() is "iframe" or "frame";

    /// <summary>Goes after <see cref="SecurityHeaders.UseSecurityHeaders"/>, whose headers it replaces for this page only.</summary>
    public static IApplicationBuilder UseFramedSignInNotice(this IApplicationBuilder app, Func<string> frameAncestorsNow) => app.Use(async (context, next) =>
    {
        var frameAncestors = frameAncestorsNow();
        var request = context.Request;
        if (!request.Path.StartsWithSegments(SignInPaths.SignIn, StringComparison.OrdinalIgnoreCase))
        {
            await next(context);
            return;
        }

        var response = context.Response;
        response.Headers.Append("Vary", "Sec-Fetch-Dest");
        if (!(HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) || !IsFramed(request))
        {
            await next(context);
            return;
        }

        response.Headers.ContentSecurityPolicy = SecurityHeaders.ContentSecurityPolicy(frameAncestors);
        if (frameAncestors != "'none'")
        {
            response.Headers.Remove("X-Frame-Options");
        }

        await WriteNoticeAsync(context, request.Query[SignInPaths.ReturnUrlParameter].ToString());
    });

    /// <summary>
    /// The "you're signed out" page, safe to frame (the caller sends a framable CSP): a link that opens sign-in, then
    /// <paramref name="returnUrl"/>, in a new tab. Also the Dock start page's answer to a signed-out visitor.
    /// </summary>
    public static Task WriteNoticeAsync(HttpContext context, string? returnUrl)
    {
        var response = context.Response;
        response.Headers.CacheControl = "no-store";
        response.ContentType = "text/html; charset=utf-8";
        var signIn = HtmlEncoder.Default.Encode(SignInPaths.SignInFor(returnUrl));
        return response.WriteAsync(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><meta name=\"color-scheme\" content=\"light dark\" />" +
            "<title>Sign in · Rigging</title><link rel=\"stylesheet\" href=\"/app.css\" /></head><body>" +
            "<div class=\"rg-signin-page\"><main class=\"rg-signin-main\"><section class=\"rg-card rg-signin\">" +
            "<h1>You're signed out</h1>" +
            "<p class=\"rg-signin-intro\">For your safety, Rigging's sign-in page only opens on its own, never inside another site.</p>" +
            $"<a class=\"rg-button rg-button-link\" href=\"{signIn}\" target=\"_blank\" rel=\"noopener\">{LinkText}</a>" +
            "<p class=\"rg-signin-links\">Then come back here and reload.</p>" +
            "</section></main></div></body></html>",
            context.RequestAborted);
    }
}
