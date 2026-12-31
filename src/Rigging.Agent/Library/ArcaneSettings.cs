namespace Rigging.Agent.Library;

/// <summary>
/// Where Arcane is and its API key: saved from the UI, or <c>RIGGING_ARCANE_URL</c>,
/// <c>RIGGING_ARCANE_API_KEY_FILE</c> and <c>RIGGING_ARCANE_ENVIRONMENT</c>. The key stays on this host.
/// <see cref="ApiKey"/> is only set to try a key before saving it.
/// </summary>
internal sealed record ArcaneSettings(string? Url, string? ApiKeyFile, string Environment = "0", string? ApiKey = null)
{
    /// <summary>Where people open Arcane, for links; the API address when not set.</summary>
    public string? WebUrl { get; init; }

    // A record would print the key; never let it reach a log line.
    public override string ToString() => $"ArcaneSettings {{ Url = {Url} }}";

    /// <summary>Null when Arcane can be called, otherwise what's missing.</summary>
    public string? Problem()
    {
        if (Url is null || (ApiKeyFile is null && ApiKey is null))
        {
            return "Arcane isn't set up: enter its address and an API key.";
        }

        return UrlProblem(Url) ?? (ReadApiKey() is null ? "The agent can't read the Arcane API key." : null);
    }

    public static string? UrlProblem(string url) =>
        !Uri.TryCreate(url, UriKind.Absolute, out var uri) || uri.Scheme is not ("http" or "https")
            || uri.UserInfo.Length > 0 || uri.Query.Length > 0 || uri.Fragment.Length > 0
            ? "Arcane's address must be an http or https address, such as http://192.168.1.10:3552."
            : null;

    public string? ReadApiKey()
    {
        if (ApiKey is not null)
        {
            return ApiKey;
        }

        try
        {
            if (ApiKeyFile is null || new FileInfo(ApiKeyFile) is not { Exists: true, Length: <= 1024 })
            {
                return null;
            }

            var key = File.ReadAllText(ApiKeyFile).Trim();
            return key.Length > 0 && key.All(c => c is > ' ' and <= '~') ? key : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }
}
