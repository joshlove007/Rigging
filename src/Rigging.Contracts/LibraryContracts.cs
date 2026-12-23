using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Rigging.Contracts;

/// <summary>
/// <c>library.deploy</c>'s arguments. The op never deploys by itself: it records a plan that the host's admin approves
/// with <c>plans approve</c>. With <see cref="Project"/>, <see cref="Compose"/> and <see cref="ComposeSha256"/> it asks
/// for a plan; with <see cref="Code"/> it asks how that plan is doing; with nothing it asks whether the agent can deploy.
/// </summary>
public sealed record LibraryDeployArgs(
    string? Project = null, string? Compose = null, string? ComposeSha256 = null, string? Code = null);

/// <param name="Configured">Whether this agent has an Arcane address and a readable API key.</param>
/// <param name="State">One of <see cref="LibraryStates"/>, or null when only <see cref="Configured"/> was asked.</param>
/// <param name="Code">The code the host's admin approves.</param>
/// <param name="Message">Why it failed, or why Arcane isn't configured.</param>
public sealed record LibraryDeployResult(bool Configured, string? State = null, string? Code = null, string? Message = null);

public static class LibraryStates
{
    public const string Pending = "pending";
    public const string Deploying = "deploying";
    public const string Running = "running";
    public const string Failed = "failed";
    public const string Expired = "expired";
}

/// <summary>What both sides require of a plan.</summary>
public static partial class LibraryRules
{
    public const int MaxComposeBytes = 16 * 1024;

    public const string HashMismatch = "hash-mismatch";

    public static bool IsProjectName(string? name) => name is not null && ProjectName().IsMatch(name);

    public static string Hash(string compose) =>
        "sha256:" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(compose)));

    /// <summary>
    /// Plain printable ASCII and newlines only, so the text the admin reads in a terminal is exactly what's deployed: no
    /// escape sequences, bidi overrides or look-alike characters.
    /// </summary>
    public static bool IsShowable(string compose) =>
        compose is { Length: > 0 and <= MaxComposeBytes } && compose.All(c => c is '\n' or (>= ' ' and <= '~'));

    [GeneratedRegex(@"^[a-z][a-z0-9_-]{0,39}\z")]
    private static partial Regex ProjectName();
}
