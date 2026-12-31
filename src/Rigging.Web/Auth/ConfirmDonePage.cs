namespace Rigging.Web.Auth;

/// <summary>The last page of the small "Confirm it's you" window, after the provider's callback.</summary>
internal static class ConfirmDonePage
{
    public static Task WriteAsync(HttpContext http, bool confirmed)
    {
        ArgumentNullException.ThrowIfNull(http);
        var response = http.Response;
        response.StatusCode = StatusCodes.Status200OK;
        response.Headers.CacheControl = "no-store";
        response.ContentType = "text/html; charset=utf-8";
        var card = confirmed
            ? "<p class=\"rg-signin-intro\" data-rg-confirm-close>Done, you can close this window.</p>"
            : "<p class=\"rg-signin-error\" role=\"alert\">That didn't confirm it's you. Close this window and try again.</p>";
        return response.WriteAsync(
            StaticSignInPage.Html("Confirm it's you", card,
                head: "<script type=\"module\" src=\"/js/confirm-done.js\"></script><meta name=\"referrer\" content=\"no-referrer\" />"),
            http.RequestAborted);
    }
}
