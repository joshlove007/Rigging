namespace Rigging.Web.Hosting;

/// <summary>
/// The one address Rigging is reached at, <c>Rigging:PublicUrl</c> (for example <c>https://rigging.example.com:8443</c>).
/// Every absolute URL Rigging builds (pairing commands, links in the Dock manifest, MCP answers) comes from here,
/// port included, never from the request's Host header (design §8). Inject it and call <see cref="For"/>.
/// In v0 the UI is served at the root of its host name, so the setting can't have a path (like /rigging).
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

        if (TryParse(value, out var uri) is { } problem)
        {
            throw new InvalidOperationException($"{Setting} {problem}");
        }

        Compose = uri;
    }

    private volatile Uri? _saved;

    /// <summary>The address from the server's settings (Compose), the floor under the one saved in Rigging.</summary>
    public Uri? Compose { get; }

    /// <summary>
    /// The address in effect: the one saved on Settings › Address and framing (<see cref="HostingSettings"/>), else
    /// <see cref="Compose"/>. Scheme, host and port, path <c>/</c>; null when neither is set.
    /// </summary>
    public Uri? Base => _saved ?? Compose;

    /// <summary>The address saved in Rigging, null when Compose's applies.</summary>
    internal Uri? Saved => _saved;

    /// <summary>Set by <see cref="HostingSettings"/> when it loads or saves; null falls back to <see cref="Compose"/>.</summary>
    internal void UseSaved(Uri? saved) => _saved = saved;

    private volatile Uri? _savedForAgents;

    /// <summary>The address for agents saved on Settings › Address and framing, null when the server's settings apply.</summary>
    internal Uri? SavedForAgents => _savedForAgents;

    internal void UseSavedForAgents(Uri? saved) => _savedForAgents = saved;

    /// <summary>
    /// Reads an address like <c>https://rigging.example.com:8443</c>: http(s), no path, query, fragment or user name.
    /// Returns what's wrong (to follow "Rigging:PublicUrl " or "The address "), or null with <paramref name="uri"/> set.
    /// </summary>
    public static string? TryParse(string? value, out Uri uri)
    {
        uri = null!;
        if (!Uri.TryCreate(value?.Trim(), UriKind.Absolute, out var parsed) ||
            (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp) ||
            parsed.Query.Length > 0 || parsed.Fragment.Length > 0 || parsed.UserInfo.Length > 0)
        {
            return "must be an http(s) address like https://rigging.example.com:8443, without a query or user name.";
        }

        if (parsed.AbsolutePath != "/")
        {
            return $"has a path ({parsed.AbsolutePath}). Rigging's web UI must be served at the root of its own host name, " +
                "like https://rigging.example.com:8443; serving it under a path isn't supported yet.";
        }

        uri = parsed;
        return null;
    }

    public bool IsConfigured => Base is not null;

    /// <summary>
    /// The absolute URL of <paramref name="path"/> (like <c>/agent/v1</c> or <c>signin?x=1</c>) under the public base URL.
    /// Throws when <c>Rigging:PublicUrl</c> isn't set; check <see cref="IsConfigured"/> to show a hint instead.
    /// </summary>
    public Uri For(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        if (Base is not { } @base)
        {
            throw new InvalidOperationException($"Set {Setting} (env Rigging__PublicUrl) to the address people and agents use to reach Rigging.");
        }

        // Relative to the base ("./" so "a:b" isn't read as a scheme), so a base path is kept and nothing can leave it.
        var result = new Uri(@base, "./" + path.TrimStart('/', '\\'));
        return result.AbsoluteUri.StartsWith(@base.AbsoluteUri, StringComparison.Ordinal)
            ? result
            : throw new ArgumentException($"'{path}' isn't a path under {Setting}.", nameof(path));
    }
}
