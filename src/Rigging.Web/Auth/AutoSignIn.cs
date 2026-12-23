namespace Rigging.Web.Auth;

/// <summary>
/// "Sign in automatically with a provider": the sign-in page goes straight to it, unless asked for the local form
/// (<c>/signin?local=1</c>), after a sign-out or a failed sign-in, or when it just tried (so nothing can loop). The
/// cookies are Lax, so they come back with the provider's redirect after signing out there.
/// </summary>
internal static class AutoSignIn
{
    public const string LocalParameter = "local";

    /// <summary>Set at sign-out, so the sign-in page doesn't sign the person straight back in.</summary>
    public const string SignedOutCookie = "rigging-signed-out";

    /// <summary>Set when the page redirects, so it doesn't redirect again within a few seconds.</summary>
    public const string TriedCookie = "rigging-auto-tried";

    private static readonly TimeSpan TriedFor = TimeSpan.FromSeconds(30);

    public static bool Allowed(HttpRequest request) =>
        !request.Query.ContainsKey(LocalParameter) && !request.Query.ContainsKey(SignInStatus.Parameter) &&
        !request.Cookies.ContainsKey(SignedOutCookie) && !request.Cookies.ContainsKey(TriedCookie);

    public static void Tried(HttpContext http) => http.Response.Cookies.Append(TriedCookie, "1", Options(http, TriedFor));

    public static void SignedOut(HttpContext http) => http.Response.Cookies.Append(SignedOutCookie, "1", Options(http, null));

    public static void SignedIn(HttpContext http)
    {
        if (http.Request.Cookies.ContainsKey(SignedOutCookie))
        {
            http.Response.Cookies.Delete(SignedOutCookie, Options(http, null));
        }
    }

    private static CookieOptions Options(HttpContext http, TimeSpan? maxAge) => new()
    {
        HttpOnly = true,
        Secure = http.Request.IsHttps,
        SameSite = SameSiteMode.Lax,
        Path = "/",
        MaxAge = maxAge,
        IsEssential = true,
    };
}
