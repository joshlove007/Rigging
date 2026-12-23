using System.Globalization;
using System.Security.Cryptography;

namespace Rigging.Web.Auth;

/// <summary>
/// Admin password hashes: PBKDF2-SHA256, 600,000 iterations, a 16-byte salt, stored as
/// <c>pbkdf2-sha256$600000$&lt;salt&gt;$&lt;hash&gt;</c> (base64). The format is versioned so a later cost can be told apart; today only
/// exactly this one verifies.
/// </summary>
internal static class AdminPasswords
{
    public const int MinLength = 12;

    /// <summary>Longer input never verifies; nobody types more, and it keeps the work bounded.</summary>
    public const int MaxLength = 1024;

    public const int Iterations = 600_000;
    private const string Scheme = "pbkdf2-sha256";
    private const int SaltBytes = 16;
    private const int HashBytes = 32;

    // Used to spend the time of a real check when there's nothing real to check against.
    private static readonly byte[] DecoySalt = RandomNumberGenerator.GetBytes(SaltBytes);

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

    /// <summary>How many key derivations ran on this thread; lets tests check that every path costs exactly one.</summary>
    [ThreadStatic]
    internal static int DerivationsOnThisThread;

    /// <summary>
    /// Whether <paramref name="password"/> matches <paramref name="stored"/>. A missing password counts as empty. Only the
    /// exact current format passes (600,000 iterations, a 16-byte salt, a 32-byte digest); anything else fails, after
    /// the same single derivation, so a malformed record, a missing one (an external admin) or an odd input doesn't change
    /// the timing.
    /// </summary>
    public static bool Verify(string? password, string? stored)
    {
        password ??= string.Empty;
        if (password.Length > MaxLength || !TryParse(stored, out var salt, out var expected))
        {
            Derive(password, DecoySalt);
            return false;
        }

        return CryptographicOperations.FixedTimeEquals(Derive(password, salt), expected);
    }

    /// <summary>Spends the same time as <see cref="Verify"/> and always fails; for user names that aren't accounts.</summary>
    public static bool VerifyDecoy(string? password)
    {
        Derive(password ?? string.Empty, DecoySalt);
        return false;
    }

    private static bool TryParse(string? stored, out byte[] salt, out byte[] digest)
    {
        salt = digest = [];
        if (stored?.Split('$') is not [Scheme, var iterations, var saltText, var digestText] ||
            iterations != Iterations.ToString(CultureInfo.InvariantCulture))
        {
            return false;
        }

        try
        {
            salt = Convert.FromBase64String(saltText);
            digest = Convert.FromBase64String(digestText);
        }
        catch (FormatException)
        {
            return false;
        }

        return salt.Length == SaltBytes && digest.Length == HashBytes;
    }

    // Long input is derived as empty, so the work stays bounded; it fails anyway.
    private static byte[] Derive(string password, byte[] salt)
    {
        DerivationsOnThisThread++;
        return Rfc2898DeriveBytes.Pbkdf2(password.Length > MaxLength ? string.Empty : password, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
    }
}