using System.Net;

namespace Rigging.Web.Auth;

/// <summary>Sign in with SHIP (copied from HomePort): SHIP's issuer is its address, and its errors have known causes.</summary>
internal static class ShipSignIn
{
    /// <summary>
    /// The origin of what an admin typed or pasted (an address, a host name or a discovery URL), which is what SHIP's
    /// issuer is; null when it isn't an http(s) address.
    /// </summary>
    public static string? Origin(string? address)
    {
        var text = address?.Trim() ?? string.Empty;
        if (!text.Contains("://", StringComparison.Ordinal))
        {
            text = "https://" + text;
        }

        return Uri.TryCreate(text, UriKind.Absolute, out var uri) && (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) && uri.UserInfo.Length == 0
            ? uri.GetLeftPart(UriPartial.Authority)
            : null;
    }

    /// <summary>Why SHIP's discovery answered <paramref name="status"/>, or null when there's no known cause.</summary>
    public static string? Problem(HttpStatusCode status, string origin) => status switch
    {
        HttpStatusCode.NotFound => $"SHIP's sign-in provider is off. In SHIP, open Settings, Apps (sign in with SHIP) and set the issuer to {origin}. " +
                                   "It needs the SHIP broker, so it isn't available in direct LDAP mode.",
        HttpStatusCode.ServiceUnavailable => "SHIP can't reach its broker right now. Try again in a minute.",
        _ => null,
    };
}
