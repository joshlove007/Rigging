namespace Rigging.Web.Api;

/// <summary>
/// Refuses every token from a client (a <see cref="Hosting.ClientAddress"/> key) after <see cref="Limit"/> failed ones
/// within 15 minutes, so nobody can make Rigging look up tokens all day. Bounded: at most <c>capacity</c> clients are
/// tracked, and expired ones are dropped when room is needed.
/// </summary>
internal sealed class ApiTokenThrottle(TimeProvider time, int capacity = ApiTokenThrottle.DefaultCapacity)
{
    public const int DefaultCapacity = 10_000;
    public const int Limit = 10;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    private readonly Lock _gate = new();
    private readonly Dictionary<string, Entry> _failures = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _pausedAudits = new(StringComparer.Ordinal);

    /// <summary>
    /// For a real token refused only because its admin is paused (past the authorization deadline, or a break-glass
    /// token outside the local networks): whether to audit it now, once per token and reason per window, so routine
    /// polling by a paused token doesn't fill the audit trail. Such refusals never count towards the block.
    /// </summary>
    public bool FirstPausedRefusal(string key)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (_pausedAudits.TryGetValue(key, out var last) && now - last < Window)
            {
                return false;
            }

            if (!_pausedAudits.ContainsKey(key) && _pausedAudits.Count >= capacity)
            {
                foreach (var old in _pausedAudits.Where(p => now - p.Value >= Window).Select(p => p.Key).ToList())
                {
                    _pausedAudits.Remove(old);
                }

                if (_pausedAudits.Count >= capacity)
                {
                    return false;
                }
            }

            _pausedAudits[key] = now;
            return true;
        }
    }

    public bool IsBlocked(string client) => Blocked(client, report: false).Blocked;

    /// <summary>
    /// Whether <paramref name="client"/> is blocked and, when it is, whether this is the first refusal of its window, so
    /// the block is audited once per address and window, not once per request.
    /// </summary>
    public (bool Blocked, bool FirstRefusal) Check(string client) => Blocked(client, report: true);

    /// <summary>When the client's current block ends, or null when it isn't blocked.</summary>
    public DateTimeOffset? BlockedUntil(string client)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            return _failures.TryGetValue(client, out var entry) && IsBlocked(entry, now) ? entry.Start + Window : null;
        }
    }

    public void Fail(string client)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (_failures.TryGetValue(client, out var entry) && now - entry.Start < Window)
            {
                _failures[client] = entry with { Count = entry.Count + 1 };
                return;
            }

            if (!_failures.ContainsKey(client) && _failures.Count >= capacity)
            {
                foreach (var key in _failures.Where(f => now - f.Value.Start >= Window).Select(f => f.Key).ToList())
                {
                    _failures.Remove(key);
                }

                if (_failures.Count >= capacity)
                {
                    return;
                }
            }

            _failures[client] = new Entry(1, now, Reported: false);
        }
    }

    private (bool Blocked, bool FirstRefusal) Blocked(string client, bool report)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (!_failures.TryGetValue(client, out var entry) || !IsBlocked(entry, now))
            {
                return (false, false);
            }

            if (!report || entry.Reported)
            {
                return (true, false);
            }

            _failures[client] = entry with { Reported = true };
            return (true, true);
        }
    }

    private static bool IsBlocked(Entry entry, DateTimeOffset now) => now - entry.Start < Window && entry.Count >= Limit;

    private readonly record struct Entry(int Count, DateTimeOffset Start, bool Reported);
}
