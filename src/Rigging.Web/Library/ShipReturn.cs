namespace Rigging.Web.Library;

/// <summary>
/// The <c>returnUrl</c> of SHIP's install link (OwnWaters contract C28), followed only back to SHIP: its scheme, host and
/// port must be those of an address an admin saved for SHIP's sign-in.
/// </summary>
internal static class ShipReturn
{
    /// <summary>Short enough that the page's address still fits through a sign-in.</summary>
    public const int MaxLength = 512;

    /// <summary>
    /// Where "Back to SHIP" goes, or null to offer nothing. The scheme, host and port are written from
    /// <paramref name="shipAddresses"/>, never from the link, so no reading of the link's text can lead elsewhere.
    /// </summary>
    public static string? Match(string? returnUrl, IEnumerable<string?> shipAddresses)
    {
        // Printable ASCII only, and no backslash, which browsers read as a slash.
        if (returnUrl is not { Length: > 0 and <= MaxLength } || returnUrl.Any(c => c is <= ' ' or >= '\u007f' or '\\')
            || !Uri.TryCreate(returnUrl, UriKind.Absolute, out var back)
            || (back.Scheme != Uri.UriSchemeHttps && back.Scheme != Uri.UriSchemeHttp)
            || !returnUrl.StartsWith(back.Scheme + "://", StringComparison.OrdinalIgnoreCase)
            || back.UserInfo.Length != 0)
        {
            return null;
        }

        foreach (var address in shipAddresses)
        {
            if (Uri.TryCreate(address, UriKind.Absolute, out var ship) && ship.Scheme == back.Scheme && ship.Port == back.Port
                && string.Equals(ship.IdnHost, back.IdnHost, StringComparison.OrdinalIgnoreCase))
            {
                var target = ship.GetLeftPart(UriPartial.Authority) + back.PathAndQuery + back.Fragment;
                return target.Length <= MaxLength ? target : null;
            }
        }

        return null;
    }
}
