using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// One-time enrollment codes (docs/design-signin.md §5): every first authenticator setup needs one, so whoever wins a
/// race to the setup page can't take the account. 10 characters from an alphabet without look-alikes, valid 24 hours;
/// only the hash and the expiry are stored. Issuing a code replaces any earlier one.
/// </summary>
internal static class EnrollmentCodes
{
    public const int Length = 10;
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(24);

    // No 0/O, 1/I/L, 2/Z, 5/S or 8/B, so a code read aloud or copied by hand survives.
    private const string Alphabet = "ACDEFGHJKMNPQRTUVWXY34679";

    /// <summary>Sets a new code on <paramref name="admin"/> (the caller saves it) and returns it, shown once as XXXXX-XXXXX.</summary>
    public static string Issue(Admin admin, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(admin);
        var code = RandomNumberGenerator.GetString(Alphabet, Length);
        admin.EnrollmentCodeHash = Hash(code);
        admin.EnrollmentCodeExpiresAt = now + Lifetime;
        return code[..5] + "-" + code[5..];
    }

    /// <summary>The stored form of what someone typed, ignoring case, spaces and dashes; null when it can't be a code.</summary>
    public static string? HashTyped(string? typed)
    {
        var clean = new string([.. (typed ?? string.Empty).Where(c => c is not (' ' or '-')).Select(char.ToUpperInvariant)]);
        return clean.Length == Length && clean.All(c => Alphabet.Contains(c, StringComparison.Ordinal)) ? Hash(clean) : null;
    }

    private static string Hash(string code) => Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(code)));
}
