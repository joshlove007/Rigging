namespace Rigging.Web.Auth;

/// <summary>The sign-in addresses, and where a person may be sent back to afterwards.</summary>
internal static class SignInPaths
{
    public const string SignIn = "/signin";
    public const string Code = "/signin/code";
    public const string Setup = "/signin/setup";
    public const string SignOut = "/signout";
    public const string SignOutEverywhere = "/signout/everywhere";
    public const string ReturnUrlParameter = "returnUrl";

    /// <summary>The sign-in page, coming back to <paramref name="returnUrl"/> afterwards.</summary>
    public static string SignInFor(string? returnUrl)
    {
        var local = LocalOrHome(returnUrl);
        return local == "/" ? SignIn : $"{SignIn}?{ReturnUrlParameter}={Uri.EscapeDataString(local)}";
    }

    /// <summary>
    /// <paramref name="url"/> if it's a path on this site (not <c>//host</c> or <c>/\host</c>, which browsers treat as
    /// another site, and not a sign-in page), otherwise <c>/</c>.
    /// </summary>
    public static string LocalOrHome(string? url) =>
        url is { Length: > 0 and <= 2048 } && url[0] == '/' &&
        (url.Length == 1 || (url[1] != '/' && url[1] != '\\')) &&
        !url.Any(char.IsControl) &&
        !url.StartsWith(SignIn, StringComparison.OrdinalIgnoreCase)
            ? url
            : "/";
}
