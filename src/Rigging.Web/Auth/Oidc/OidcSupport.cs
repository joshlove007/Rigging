using Microsoft.IdentityModel.Tokens;

namespace Rigging.Web.Auth;

/// <summary>
/// Sign-in attempts already used, kept 15 minutes, so a callback can't be replayed even if its correlation and nonce
/// cookies were somehow still there (docs/design-signin.md §7). An attempt is the random id the challenge put in the
/// encrypted <c>state</c>, recorded once the handler has checked that state and its correlation cookie, so a made-up
/// callback takes no room; starting attempts is rate limited (<see cref="OidcSetup"/>). Bounded: when full, the oldest
/// attempt is forgotten first.
/// </summary>
internal sealed class ConsumedStates(TimeProvider time)
{
    public const int Capacity = 50_000;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, DateTimeOffset> _seen = new(StringComparer.Ordinal);
    private readonly Queue<string> _order = new();

    /// <summary>Records <paramref name="attempt"/> as used; false when it was used before (or is missing).</summary>
    public bool TryConsume(string? attempt)
    {
        if (string.IsNullOrEmpty(attempt))
        {
            return false;
        }

        var now = time.GetUtcNow();
        lock (_gate)
        {
            // Every entry lives as long, so the queue's order is also the order they run out in.
            while (_order.TryPeek(out var oldest) && _seen[oldest] <= now)
            {
                _order.Dequeue();
                _seen.Remove(oldest);
            }

            // A known attempt is refused before anything is forgotten to make room, so a full store can't let it through.
            if (_seen.ContainsKey(attempt))
            {
                return false;
            }

            while (_order.Count >= Capacity && _order.TryDequeue(out var oldest))
            {
                _seen.Remove(oldest);
            }

            _seen[attempt] = now + Lifetime;
            _order.Enqueue(attempt);
            return true;
        }
    }
}

/// <summary>
/// Key pins (docs/design-signin.md §7): the RFC 7638 SHA-256 thumbprint of the key that actually verified a token, never
/// its <c>kid</c>. With pins configured, a token signed by any other key is refused.
/// </summary>
internal static class KeyPins
{
    /// <summary>The key's RFC 7638 thumbprint (base64url), or null for a key that isn't RSA or EC.</summary>
    public static string? Thumbprint(SecurityKey? key)
    {
        var jwk = key switch
        {
            JsonWebKey json => json,
            RsaSecurityKey rsa => JsonWebKeyConverter.ConvertFromRSASecurityKey(rsa),
            X509SecurityKey x509 => JsonWebKeyConverter.ConvertFromX509SecurityKey(x509, representAsRsaKey: true),
            _ => null,
        };
        return jwk is null ? null : Base64UrlEncoder.Encode(jwk.ComputeJwkThumbprint());
    }

    /// <summary>Whether <paramref name="key"/> may sign for a provider with these pins; no pins allow any key the JWKS has.</summary>
    public static bool Allows(IReadOnlyList<string> pins, SecurityKey? key) =>
        pins.Count == 0 || (Thumbprint(key) is { } thumbprint && pins.Contains(thumbprint, StringComparer.Ordinal));
}

/// <summary>
/// The HTTP handler for talking to providers (discovery, JWKS, token endpoint): no redirects, short timeouts. Tests
/// replace it with a fake provider.
/// </summary>
internal sealed class OidcBackchannel
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public HttpMessageHandler Handler { get; init; } = new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        ConnectTimeout = TimeSpan.FromSeconds(5),
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
    };
}
