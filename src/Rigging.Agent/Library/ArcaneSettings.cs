namespace Rigging.Agent.Library;

/// <summary>
/// Where Arcane is and the file holding its API key: <c>RIGGING_ARCANE_URL</c>, <c>RIGGING_ARCANE_API_KEY_FILE</c> and
/// <c>RIGGING_ARCANE_ENVIRONMENT</c>. The key stays on this host; nothing sends it to the control plane.
/// </summary>
internal sealed record ArcaneSettings(string? Url, string? ApiKeyFile, string Environment = "0")
{
    public static ArcaneSettings FromEnvironment() => new(
        Read("RIGGING_ARCANE_URL"), Read("RIGGING_ARCANE_API_KEY_FILE"), Read("RIGGING_ARCANE_ENVIRONMENT") ?? "0");

    /// <summary>Null when Arcane can be called, otherwise what's missing.</summary>
    public string? Problem()
    {
        if (Url is null || ApiKeyFile is null)
        {
            return "Set RIGGING_ARCANE_URL and RIGGING_ARCANE_API_KEY_FILE on the agent.";
        }

        if (!Uri.TryCreate(Url, UriKind.Absolute, out var url) || url.Scheme is not ("http" or "https")
            || url.UserInfo.Length > 0 || url.Query.Length > 0 || url.Fragment.Length > 0)
        {
            return "RIGGING_ARCANE_URL must be Arcane's http or https address.";
        }

        return ReadApiKey() is null ? "The agent can't read an API key from RIGGING_ARCANE_API_KEY_FILE." : null;
    }

    public string? ReadApiKey()
    {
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

    private static string? Read(string name) =>
        System.Environment.GetEnvironmentVariable(name) is { } value && !string.IsNullOrWhiteSpace(value) ? value.Trim() : null;
}
