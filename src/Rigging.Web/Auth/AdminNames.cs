namespace Rigging.Web.Auth;

/// <summary>Admin user names: 1 to 64 of a-z, 0-9, '.', '_' and '-', starting with a letter or digit, kept in lower case.</summary>
internal static class AdminNames
{
    public const int MaxLength = 64;

    /// <summary>The name in lower case if it's a valid user name, otherwise null.</summary>
    public static string? Normalize(string? name)
    {
        var lower = name?.Trim().ToLowerInvariant();
        return lower is { Length: > 0 and <= MaxLength } && char.IsAsciiLetterOrDigit(lower[0]) &&
               lower.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '_' or '-')
            ? lower
            : null;
    }
}
