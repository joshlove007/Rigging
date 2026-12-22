using System.Globalization;
using System.Security.Cryptography;

namespace Rigging.Web.Auth;

/// <summary>
/// Admin password hashes: PBKDF2-SHA256, 600,000 iterations, a 16-byte salt, stored as
/// <c>pbkdf2-sha256$600000$&lt;salt&gt;$&lt;hash&gt;</c> (base64), so the cost can be raised later without breaking old hashes.
/// </summary>
internal static class AdminPasswords
{
    public const int MinLength = 12;

    /// <summary>Longer input is refused before hashing; nobody types more, and it keeps the work bounded.</summary>
    public const int MaxLength = 1024;

    public const int Iterations = 600_000;
    private const string Scheme = "pbkdf2-sha256";
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    // Checked against when the user name doesn't exist, so a wrong name takes as long as a wrong password.
    private static readonly Lazy<string> Decoy = new(() => Hash("decoy password that never matches"));

    /// <summary>Why a new password can't be used, or null when it can.</summary>
    public static string? Problem(string? password) => password switch
    {
        null or { Length: < MinLength } => $"Use at least {MinLength} characters.",
        { Length: > MaxLength } => $"Use at most {MaxLength} characters.",
        _ => null,
    };

    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
        return string.Create(CultureInfo.InvariantCulture,
            $"{Scheme}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}");
    }

    public static bool Verify(string? password, string stored)
    {
        if (password is null or { Length: > MaxLength } ||
            stored.Split('$') is not [Scheme, var iterationText, var saltText, var hashText] ||
            !int.TryParse(iterationText, NumberStyles.None, CultureInfo.InvariantCulture, out var iterations) ||
            iterations is < 1 or > 10_000_000)
        {
            return false;
        }

        byte[] salt, expected;
        try
        {
            salt = Convert.FromBase64String(saltText);
            expected = Convert.FromBase64String(hashText);
        }
        catch (FormatException)
        {
            return false;
        }

        if (expected.Length == 0)
        {
            return false;
        }

        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    /// <summary>Spends the same time as <see cref="Verify"/> and always fails.</summary>
    public static bool VerifyDecoy(string? password)
    {
        Verify(password ?? string.Empty, Decoy.Value);
        return false;
    }
}
