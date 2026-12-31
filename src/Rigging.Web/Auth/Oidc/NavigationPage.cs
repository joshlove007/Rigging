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
            StaticSignInPage.Html("Rigging",
                $"<p class=\"rg-signin-intro\">{HtmlEncoder.Default.Encode(message)}</p>" +
                $"<a class=\"rg-button rg-button-link\" id=\"rg-continue\" href=\"{url}\">Continue</a>",
                head: $"<meta http-equiv=\"refresh\" content=\"0;url={url}\" /><meta name=\"referrer\" content=\"no-referrer\" />"),
            http.RequestAborted);
    }
}
