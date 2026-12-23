namespace Rigging.Web.Auth;

/// <summary>
/// Holds what an external sign-in learned about the provider's session (issuer, <c>sid</c>, the encrypted ID token) while
/// the person does Rigging's TOTP step, keyed by that sign-in's nonce, so the session made afterwards carries them (for
/// renewal hints and back-channel logout). The ID token is too big for the pending cookie. Kept in memory for the
/// pending step's 10 minutes at most and bounded; after a restart the session is made without them, and its first
/// renewal then asks for an interactive sign-in.
/// </summary>
internal sealed class ProviderSessionStash(TimeProvider time)
{
    public const int Capacity = 10_000;
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, (SignInFlow.ProviderSession Session, DateTimeOffset Until)> _entries = new(StringComparer.Ordinal);

    public void Put(string nonce, SignInFlow.ProviderSession session)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (_entries.Count >= Capacity)
            {
                foreach (var key in _entries.Where(e => e.Value.Until <= now).Select(e => e.Key).ToList())
                {
                    _entries.Remove(key);
                }

                if (_entries.Count >= Capacity)
                {
                    return;
                }
            }

            _entries[nonce] = (session, now + Lifetime);
        }
    }

    /// <summary>The provider session stored for this sign-in; null when there's none or it's expired.</summary>
    public SignInFlow.ProviderSession? Get(string nonce)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            return _entries.TryGetValue(nonce, out var entry) && entry.Until > now ? entry.Session : null;
        }
    }

    public void Remove(string nonce)
    {
        lock (_gate)
        {
            _entries.Remove(nonce);
        }
    }
}
