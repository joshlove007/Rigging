namespace Rigging.Contracts.Channel;

/// <summary>
/// Rejects messages whose timestamp is more than <see cref="Window"/> away from now, and nonces already seen. A nonce
/// is remembered until its message would be too old anyway. Each scope (a host id) has its own quota of remembered
/// nonces: past <see cref="CapacityPerScope"/> that scope's messages are refused ("busy") rather than nonces forgotten
/// early, and other scopes aren't affected.
/// </summary>
public sealed class ReplayGuard(TimeProvider time, int capacityPerScope = 10_000)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(2);

    private readonly HashSet<(string Scope, string Nonce)> _seen = [];
    private readonly Dictionary<string, int> _perScope = new(StringComparer.Ordinal);
    private readonly PriorityQueue<(string Scope, string Nonce), long> _expiries = new();
    private readonly Lock _lock = new();

    public int CapacityPerScope { get; } = capacityPerScope;

    /// <summary>Null when the message is fresh, or "stale", "replayed" or "busy".</summary>
    public string? TryAccept(string scope, long ts, string nonce)
    {
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        var window = (long)Window.TotalMilliseconds;
        if (ts < now - window || ts > now + window)
        {
            return "stale";
        }

        var key = (scope, nonce);
        lock (_lock)
        {
            while (_expiries.TryPeek(out var oldest, out var expiry) && expiry < now)
            {
                _expiries.Dequeue();
                _seen.Remove(oldest);
                if (--_perScope[oldest.Scope] == 0)
                {
                    _perScope.Remove(oldest.Scope);
                }
            }

            if (_seen.Contains(key))
            {
                return "replayed";
            }

            var count = _perScope.GetValueOrDefault(scope);
            if (count >= CapacityPerScope)
            {
                return "busy";
            }

            _seen.Add(key);
            _perScope[scope] = count + 1;
            _expiries.Enqueue(key, ts + window);
            return null;
        }
    }
}
