using System.Net;

namespace Rigging.Web.Auth;

/// <summary>
/// Where the local (break-glass) admin may be used: only from <c>Rigging:SignIn:LocalNetworks</c> (decision 4), at sign-in
/// and on every request of its session and tokens, judged on the verified client address. An address the proxy chain
/// couldn't vouch for never counts as local.
/// </summary>
internal static class LocalAccess
{
    public static bool Allows(HttpContext http, SignInSettings settings) =>
        settings.LocalNetworks is null ||
        (Hosting.ClientAddress.IsVerified(http) && Contains(settings.LocalNetworks, http.Connection.RemoteIpAddress));

    public static bool Contains(IReadOnlyList<IPNetwork> networks, IPAddress? address)
    {
        if (address is null)
        {
            return false;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return networks.Any(n => n.Contains(address));
    }
}
