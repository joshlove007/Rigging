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

    private static readonly Uri DummyBase = new("http://x/");

    /// <summary>
    /// <paramref name="url"/>, normalised, if it's a path on this site, otherwise <c>/</c>. It's resolved the way a
    /// browser would, so dot segments can't turn it into <c>//host</c> (another site) afterwards; backslashes, which
    /// browsers read as slashes, and the sign-in pages themselves are refused.
    /// </summary>
    public static string LocalOrHome(string? url)
    {
        if (url is not { Length: > 0 and <= 2048 } || url[0] != '/' || url.Contains('\\', StringComparison.Ordinal) ||
            url.Any(char.IsControl) || !Uri.TryCreate(DummyBase, url, out var resolved) ||
            resolved.Scheme != Uri.UriSchemeHttp || resolved.Authority != DummyBase.Authority)
        {
            return "/";
        }

        var path = resolved.AbsolutePath;
        return path.StartsWith("//", StringComparison.Ordinal) || path.StartsWith("/\\", StringComparison.Ordinal) ||
               path.StartsWith(SignIn, StringComparison.OrdinalIgnoreCase)
            ? "/"
            : resolved.PathAndQuery;
    }
}
