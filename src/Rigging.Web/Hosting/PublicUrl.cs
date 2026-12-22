namespace Rigging.Web.Hosting;

/// <summary>
/// The one address Rigging is reached at, <c>Rigging:PublicUrl</c> (for example <c>https://rigging.example.com:8443</c>).
/// Every absolute URL Rigging builds (pairing commands, links in the Dock manifest, MCP answers) comes from here,
/// port and path included, never from the request's Host header (design §8). Inject it and call <see cref="For"/>.
/// </summary>
public sealed class PublicUrl
{
    public const string Setting = "Rigging:PublicUrl";

    public PublicUrl(IConfiguration config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config[Setting] is not { Length: > 0 } value)
        {
            return;
        }

        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) ||
            uri.Query.Length > 0 || uri.Fragment.Length > 0 || uri.UserInfo.Length > 0)
        {
            throw new InvalidOperationException(
                $"{Setting} must be an http(s) address like https://rigging.example.com:8443, without a query or user name.");
        }

        Base = uri.AbsolutePath.EndsWith('/') ? uri : new Uri(uri.AbsoluteUri + "/");
    }

    /// <summary>The configured base URL, always ending in <c>/</c>; null when it isn't set.</summary>
    public Uri? Base { get; }

    public bool IsConfigured => Base is not null;

    /// <summary>
    /// The absolute URL of <paramref name="path"/> (like <c>/agent/v1</c> or <c>signin?x=1</c>) under the public base URL.
    /// Throws when <c>Rigging:PublicUrl</c> isn't set; check <see cref="IsConfigured"/> to show a hint instead.
    /// </summary>
    public Uri For(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (Base is null)
        {
            throw new InvalidOperationException($"Set {Setting} (env Rigging__PublicUrl) to the address people and agents use to reach Rigging.");
        }

        // Relative to the base ("./" so "a:b" isn't read as a scheme), so a base path is kept and nothing can leave it.
        var result = new Uri(Base, "./" + path.TrimStart('/', '\\'));
        return result.AbsoluteUri.StartsWith(Base.AbsoluteUri, StringComparison.Ordinal)
            ? result
            : throw new ArgumentException($"'{path}' isn't a path under {Setting}.", nameof(path));
    }
}
