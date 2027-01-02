using System.Text.Json;

namespace Rigging.Web.Auth;

/// <summary>
/// What an ID token is checked against: the provider, this sign-in's nonce, and the time. <paramref name="RequestedAt"/>
/// is when Rigging started a request that asked for a new sign-in (<c>prompt=login</c>, <c>max_age=0</c>), else null.
/// </summary>
internal sealed record IdTokenExpectations(
    string Issuer,
    string ClientId,
    IReadOnlyList<string> TrustedAudiences,
    string? Nonce,
    DateTimeOffset Now,
    long? MaxAgeSeconds = null,
    bool Admin = false,
    string? TwoFactorAcr = null,
    DateTimeOffset? RequestedAt = null);

/// <summary>
/// The ID token checks of the OwnWaters sign-in profile §2.2 (docs/design-signin.md §7), run on the decoded header and
/// claims after the signature checked out. Each failure has the profile's reason token, so the profile's
/// <c>idToken</c> vectors apply as they are. ASP.NET's handler checks some of these too, more loosely (any matching
/// <c>aud</c>, five minutes of skew, no <c>iat</c> or <c>auth_time</c> rule); this is the rule that decides.
/// </summary>
internal static class IdTokenRules
{
    public static readonly TimeSpan Skew = TimeSpan.FromSeconds(60);

    /// <summary>The reason the token is refused, or null when it passes.</summary>
    public static string? Refusal(JsonElement header, JsonElement claims, IdTokenExpectations expect)
    {
        ArgumentNullException.ThrowIfNull(expect);
        var now = expect.Now.ToUnixTimeSeconds();
        var skew = (long)Skew.TotalSeconds;

        if (String(header, "alg") != "RS256")
        {
            return "algorithm";
        }

        if (!string.Equals(String(claims, "iss"), expect.Issuer, StringComparison.Ordinal))
        {
            return "issuer";
        }

        var audiences = Audiences(claims);
        if (audiences is null || !audiences.Contains(expect.ClientId, StringComparer.Ordinal) ||
            audiences.Any(a => a != expect.ClientId && !expect.TrustedAudiences.Contains(a, StringComparer.Ordinal)))
        {
            return "audience";
        }

        if (audiences.Count > 1 && !string.Equals(String(claims, "azp"), expect.ClientId, StringComparison.Ordinal))
        {
            return "azp";
        }

        if (Number(claims, "exp") is not { } exp || exp <= now - skew)
        {
            return "expired";
        }

        if (Number(claims, "iat") is not { } iat || iat > now + skew)
        {
            return "issued-in-future";
        }

        if (claims.TryGetProperty("nbf", out _) && (Number(claims, "nbf") is not { } nbf || nbf > now + skew))
        {
            return "not-yet-valid";
        }

        if (expect.Nonce is null || !string.Equals(String(claims, "nonce"), expect.Nonce, StringComparison.Ordinal))
        {
            return "nonce";
        }

        if (String(claims, "sub") is not { Length: > 0 })
        {
            return "subject";
        }

        var hasAuthTime = claims.TryGetProperty("auth_time", out _);
        var authTime = Number(claims, "auth_time");
        // prompt=login and max_age=0 ask for a new sign-in: the token says when it happened, and not before the request.
        // max_age=0 is judged only that way, since measured from now a slow second factor would make a new sign-in look
        // old. A larger max_age is measured from now, and with prompt=login both rules apply.
        var newSignIn = expect.RequestedAt is not null || expect.MaxAgeSeconds == 0;
        if ((hasAuthTime && (authTime is null || authTime > now + skew)) ||
            (expect.MaxAgeSeconds is > 0 and var maxAge && (authTime is null || now - authTime > maxAge + skew)) ||
            (newSignIn && (authTime is null || expect.RequestedAt is not { } requested || authTime < requested.ToUnixTimeSeconds() - skew)))
        {
            return "auth-time";
        }

        return expect.Admin && !ProvesMfa(claims, expect.TwoFactorAcr) ? "mfa-required" : null;
    }

    /// <summary>
    /// Whether the token proves a second factor (profile §2.3): <c>acr</c> equal to the provider's value (<c>mfa</c> by
    /// default), or <c>amr</c> containing <c>mfa</c>.
    /// </summary>
    public static bool ProvesMfa(JsonElement claims, string? twoFactorAcr)
    {
        if (String(claims, "acr") is { } acr && string.Equals(acr, twoFactorAcr ?? "mfa", StringComparison.Ordinal))
        {
            return true;
        }

        return HasMfaMethod(claims);
    }

    /// <summary>Whether <c>amr</c> contains <c>mfa</c>: a second factor used in the sign-in itself (C10).</summary>
    public static bool HasMfaMethod(JsonElement claims) =>
        claims.TryGetProperty("amr", out var amr) && amr.ValueKind == JsonValueKind.Array &&
        amr.EnumerateArray().Any(m => m.ValueKind == JsonValueKind.String && m.GetString() == "mfa");

    public static string? String(JsonElement element, string name) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    public static long? Number(JsonElement element, string name) =>
        element.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var number)
            ? number
            : null;

    private static List<string>? Audiences(JsonElement claims)
    {
        if (!claims.TryGetProperty("aud", out var aud))
        {
            return null;
        }

        if (aud.ValueKind == JsonValueKind.String)
        {
            return [aud.GetString()!];
        }

        return aud.ValueKind == JsonValueKind.Array && aud.EnumerateArray().All(a => a.ValueKind == JsonValueKind.String)
            ? [.. aud.EnumerateArray().Select(a => a.GetString()!)]
            : null;
    }
}

/// <summary>PKCE S256 (RFC 7636): <c>code_challenge = BASE64URL(SHA256(ASCII(code_verifier)))</c>.</summary>
internal static class Pkce
{
    public static string Challenge(string verifier) =>
        System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier)));
}
