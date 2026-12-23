using System.Text.Encodings.Web;

namespace Rigging.Web.Auth;

/// <summary>
/// A small same-origin page that moves the browser on (docs/design-signin.md §7). After a provider's callback a
/// redirect would still count as cross-site, so Rigging's SameSite=Strict cookies would look missing on the next page;
/// a navigation started by this page is same-site and carries them. Also how sign-out leaves for the provider's logout
/// page, since a form post can't be redirected off-site under <c>form-action 'self'</c>. No script: a meta refresh and a
/// link, which the content security policy allows.
/// </summary>
internal static class NavigationPage
{
    public static Task WriteAsync(HttpContext http, string target, string message)
    {
        ArgumentNullException.ThrowIfNull(http);
        var response = http.Response;
        response.StatusCode = StatusCodes.Status200OK;
        response.Headers.CacheControl = "no-store";
        response.ContentType = "text/html; charset=utf-8";
        var url = HtmlEncoder.Default.Encode(target);
        return response.WriteAsync(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\" />" +
            $"<meta http-equiv=\"refresh\" content=\"0;url={url}\" />" +
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" /><meta name=\"color-scheme\" content=\"light dark\" />" +
            "<meta name=\"referrer\" content=\"no-referrer\" />" +
            "<title>Rigging</title><link rel=\"stylesheet\" href=\"/app.css\" /></head><body>" +
            "<div class=\"rg-signin-page\"><main class=\"rg-signin-main\"><section class=\"rg-card rg-signin\">" +
            $"<p class=\"rg-signin-intro\">{HtmlEncoder.Default.Encode(message)}</p>" +
            $"<a class=\"rg-button rg-button-link\" id=\"rg-continue\" href=\"{url}\">Continue</a>" +
            "</section></main></div></body></html>",
            http.RequestAborted);
    }
}
