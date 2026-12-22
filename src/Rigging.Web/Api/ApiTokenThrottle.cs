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
    private readonly Dictionary<string, (int Count, DateTimeOffset Start)> _failures = new(StringComparer.Ordinal);

    public bool IsBlocked(string client)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            return _failures.TryGetValue(client, out var entry) && now - entry.Start < Window && entry.Count >= Limit;
        }
    }

    public void Fail(string client)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (_failures.TryGetValue(client, out var entry) && now - entry.Start < Window)
            {
                _failures[client] = (entry.Count + 1, entry.Start);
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

            _failures[client] = (1, now);
        }
    }
}
