namespace Rigging.Web.Auth;

/// <summary>
/// Rigging's own cookies. Over HTTPS they're <c>__Host-</c> cookies (Secure, Path=/, no Domain, so no other host can set
/// or read them); over plain HTTP, where browsers refuse that prefix, the same name without it. Always HttpOnly and
/// SameSite=Strict.
/// </summary>
internal static class AuthCookies
{
    /// <summary>The session cookie, <c>__Host-rigging</c>.</summary>
    public const string Session = "rigging";

    /// <summary>Between the password and the code, <c>__Host-rigging-pending</c>.</summary>
    public const string Pending = "rigging-pending";

    public static string NameFor(HttpRequest request, string name) => request.IsHttps ? "__Host-" + name : name;

    public static string? Read(HttpRequest request, string name) => request.Cookies[NameFor(request, name)];

    public static void Write(HttpContext http, string name, string value, DateTimeOffset? expires) =>
        http.Response.Cookies.Append(NameFor(http.Request, name), value, Options(http.Request, expires));

    public static void Delete(HttpContext http, string name)
    {
        if (!http.Response.HasStarted && http.Request.Cookies.ContainsKey(NameFor(http.Request, name)))
        {
            http.Response.Cookies.Delete(NameFor(http.Request, name), Options(http.Request, null));
        }
    }

    private static CookieOptions Options(HttpRequest request, DateTimeOffset? expires) => new()
    {
        HttpOnly = true,
        Secure = request.IsHttps,
        SameSite = SameSiteMode.Strict,
        Path = "/",
        Expires = expires,
        IsEssential = true,
    };
}
