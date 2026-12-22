namespace Rigging.Contracts.Channel;

/// <summary>
/// Rejects messages whose timestamp is more than <see cref="Window"/> away from now, and nonces already seen. A nonce
/// is remembered until its message would be too old anyway, so memory stays bounded by traffic in the window; past
/// <see cref="Capacity"/> it refuses new messages rather than forget nonces early.
/// </summary>
public sealed class ReplayGuard(TimeProvider time, int capacity = 100_000)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(2);

    private readonly HashSet<string> _seen = new(StringComparer.Ordinal);
    private readonly PriorityQueue<string, long> _expiries = new();
    private readonly Lock _lock = new();

    public int Capacity { get; } = capacity;

    /// <summary>Null when the message is fresh, or "stale", "replayed" or "busy".</summary>
    public string? TryAccept(string scope, long ts, string nonce)
    {
        var now = time.GetUtcNow().ToUnixTimeMilliseconds();
        var window = (long)Window.TotalMilliseconds;
        if (ts < now - window || ts > now + window)
        {
            return "stale";
        }

        var key = $"{scope}\n{nonce}";
        lock (_lock)
        {
            while (_expiries.TryPeek(out var oldest, out var expiry) && expiry < now)
            {
                _expiries.Dequeue();
                _seen.Remove(oldest);
            }

            if (_seen.Contains(key))
            {
                return "replayed";
            }

            if (_seen.Count >= Capacity)
            {
                return "busy";
            }

            _seen.Add(key);
            _expiries.Enqueue(key, ts + window);
            return null;
        }
    }
}
