using System.Net;

namespace Rigging.Web.HomePort;

/// <summary>
/// The system proxy (<c>HTTPS_PROXY</c> and friends) for https only. A plain http request carries its token in the clear,
/// so it goes straight to the address it was saved with, whatever <c>HTTP_PROXY</c> says.
/// </summary>
internal sealed class TlsOnlyProxy(IWebProxy inner) : IWebProxy
{
    public static TlsOnlyProxy System { get; } = new(HttpClient.DefaultProxy);

    public ICredentials? Credentials
    {
        get => inner.Credentials;
        set => inner.Credentials = value;
    }

    public Uri? GetProxy(Uri destination) => IsBypassed(destination) ? null : inner.GetProxy(destination);

    public bool IsBypassed(Uri host)
    {
        ArgumentNullException.ThrowIfNull(host);
        return host.Scheme != Uri.UriSchemeHttps || inner.IsBypassed(host);
    }
}
