using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Rigging.Web.Auth;

/// <summary>
/// RFC 6238 time-based one-time passwords as authenticator apps use them: HMAC-SHA1, 6 digits, 30-second steps, one
/// step either side of now. The secret is 20 random bytes, shown to the person as base32.
/// </summary>
internal static class Totp
{
    public const int StepSeconds = 30;
    public const int Digits = 6;
    public const int Window = 1;

    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(20);

    public static long StepAt(DateTimeOffset time) => time.ToUnixTimeSeconds() / StepSeconds;

    public static string Code(ReadOnlySpan<byte> key, long step, int digits = Digits)
    {
        Span<byte> counter = stackalloc byte[8];
        BinaryPrimitives.WriteInt64BigEndian(counter, step);
        Span<byte> hash = stackalloc byte[HMACSHA1.HashSizeInBytes];
        // RFC 6238 and every authenticator app use HMAC-SHA1 here; the standard requires it.
#pragma warning disable CA5350
        HMACSHA1.HashData(key, counter, hash);
#pragma warning restore CA5350
        var offset = hash[^1] & 0x0f;
        var modulus = 1;
        for (var i = 0; i < digits; i++)
        {
            modulus *= 10;
        }

        var value = (BinaryPrimitives.ReadInt32BigEndian(hash[offset..]) & 0x7fffffff) % modulus;
        return value.ToString(new string('0', digits), CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// The step <paramref name="code"/> belongs to if it's valid at <paramref name="now"/> and newer than
    /// <paramref name="lastUsedStep"/> (a code is never accepted twice); otherwise null.
    /// </summary>
    public static long? Match(ReadOnlySpan<byte> key, string? code, DateTimeOffset now, long? lastUsedStep)
    {
        var keyBytes = key.ToArray();
        return Match(step => Code(keyBytes, step), code, now, lastUsedStep);
    }

    /// <summary>
    /// <see cref="Match(ReadOnlySpan{byte}, string?, DateTimeOffset, long?)"/> with the codes from
    /// <paramref name="codeAt"/>, so tests can make two steps share a code.
    /// </summary>
    internal static long? Match(Func<long, string> codeAt, string? code, DateTimeOffset now, long? lastUsedStep)
    {
        code = code?.Replace(" ", string.Empty, StringComparison.Ordinal).Trim();
        if (code is not { Length: Digits } || !code.All(char.IsAsciiDigit))
        {
            return null;
        }

        var given = Encoding.ASCII.GetBytes(code);
        var current = StepAt(now);
        long? match = null;
        var replayed = false;
        for (var step = current - Window; step <= current + Window; step++)
        {
            // Every step is checked, so the time taken doesn't say which one matched.
            if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(codeAt(step)), given))
            {
                continue;
            }

            if (step <= (lastUsedStep ?? long.MinValue))
            {
                replayed = true;
            }
            else
            {
                match ??= step;
            }
        }

        // Two steps can share a six-digit code. If it's the code of a step already used, it's a replay: refuse it even
        // though another step in the window has the same value.
        return replayed ? null : match;
    }

    /// <summary>The <c>otpauth://</c> link authenticator apps read from the QR code.</summary>
    public static string OtpAuthUri(string issuer, string account, ReadOnlySpan<byte> key) =>
        string.Create(CultureInfo.InvariantCulture,
            $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}?secret={ToBase32(key)}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={StepSeconds}");

    /// <summary>Ten random codes like <c>k3m9q-7xw2p</c>, shown once (recovery codes, copied from HomePort).</summary>
    public static IReadOnlyList<string> NewRecoveryCodes()
    {
        const string alphabet = "abcdefghjkmnpqrstuvwxyz23456789";
        return [.. Enumerable.Range(0, 10).Select(_ => RandomNumberGenerator.GetString(alphabet, 5) + "-" + RandomNumberGenerator.GetString(alphabet, 5))];
    }

    /// <summary>What's stored for a set of recovery codes: their SHA-256 hashes, space separated (the codes are random, so no salt is needed).</summary>
    public static string HashRecoveryCodes(IEnumerable<string> codes) => string.Join(' ', codes.Select(HashRecoveryCode));

    /// <summary>If <paramref name="code"/> is one of the stored recovery codes, the stored list without it; otherwise null.</summary>
    public static string? UseRecoveryCode(string? stored, string? code)
    {
        var normalized = code?.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(stored) || normalized is not { Length: 11 } || normalized[5] != '-')
        {
            return null;
        }

        var hash = HashRecoveryCode(normalized);
        var remaining = stored.Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        var index = remaining.FindIndex(h => CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(h), System.Text.Encoding.ASCII.GetBytes(hash)));
        if (index < 0)
        {
            return null;
        }

        remaining.RemoveAt(index);
        return string.Join(' ', remaining);
    }

    private static string HashRecoveryCode(string code) => Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(code)));

    public static string ToBase32(ReadOnlySpan<byte> bytes)
    {
        var builder = new StringBuilder((bytes.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in bytes)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                builder.Append(Base32Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            builder.Append(Base32Alphabet[(buffer << (5 - bits)) & 31]);
        }

        return builder.ToString();
    }

    public static byte[] FromBase32(string text)
    {
        var output = new List<byte>(text.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var c in text.ToUpperInvariant())
        {
            if (c is '=' or ' ')
            {
                continue;
            }

            var value = Base32Alphabet.IndexOf(c, StringComparison.Ordinal);
            if (value < 0)
            {
                throw new FormatException("Not base32 text.");
            }

            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)(buffer >> (bits - 8)));
                bits -= 8;
            }
        }

        return [.. output];
    }
}
