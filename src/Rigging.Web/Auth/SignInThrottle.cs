using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// Limits failed sign-in attempts in any 15 minutes; successful ones don't count. Passwords: 5 failures per address and
/// user name, 50 per address, and 200 per user name from everywhere. Codes: 6 failures per user name, which only someone
/// who knows the password can use up. An address is an IPv4 address or an IPv6 /64 (<see cref="ClientAddress"/>).
/// <para>
/// So nobody can lock an admin out: when a name has reached its limit, an address with no recent failures for that name
/// may still try once every 30 seconds. An attempt holds its place while it's checked and gives it back on success, so
/// parallel requests can't slip past a limit. A refused attempt records nothing, keys whose count is back to zero are
/// dropped, expired ones are pruned at most once a minute, and each table holds at most <c>capacity</c> keys: when one
/// is full, attempts that need a new key are refused (try later), while keys already there carry on.
/// </para>
/// </summary>
internal sealed class SignInThrottle(TimeProvider? time = null, int capacity = SignInThrottle.DefaultCapacity)
{
    public const int DefaultCapacity = 50_000;
    public const int AddressAndUserLimit = 5;
    public const int AddressLimit = 50;
    public const int UserLimit = 200;
    public const int CodeLimit = 6;

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan GraceInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan PruneInterval = TimeSpan.FromMinutes(1);

    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly int _capacity = capacity;
    private readonly Lock _gate = new();
    private readonly Counter _addressAndUser = new(capacity);
    private readonly Counter _address = new(capacity);
    private readonly Counter _user = new(capacity);
    private readonly Counter _code = new(capacity);
    private readonly Dictionary<string, DateTimeOffset> _graceUsed = new(StringComparer.Ordinal);
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;

    /// <summary>How many keys the throttle holds in all; for tests.</summary>
    internal int KeyCount
    {
        get
        {
            lock (_gate)
            {
                return _addressAndUser.Count + _address.Count + _user.Count + _code.Count + _graceUsed.Count;
            }
        }
    }

    public Attempt? StartPassword(HttpContext http, string userName) => StartPassword(ClientAddress.Key(http.Connection.RemoteIpAddress), userName);

    /// <summary>Starts checking a password from <paramref name="address"/> (a <see cref="ClientAddress"/> key), or returns null.</summary>
    internal Attempt? StartPassword(string address, string userName)
    {
        var user = UserKey(userName);
        var pair = address + "\n" + user;
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            PruneIfDue(now);
            if (_address.Failures(address, now) >= AddressLimit || _addressAndUser.Failures(pair, now) >= AddressAndUserLimit)
            {
                return null;
            }

            var grace = _user.Failures(user, now) >= UserLimit;
            if (grace)
            {
                // The name is under attack. An address without recent failures for it may still try now and then.
                if (_addressAndUser.Failures(pair, now) > 0 ||
                    (_graceUsed.TryGetValue(pair, out var last) && now - last < GraceInterval) ||
                    (!_graceUsed.ContainsKey(pair) && _graceUsed.Count >= _capacity))
                {
                    return null;
                }
            }

            var attempt = Take(now, (_addressAndUser, pair), (_address, address), (_user, user));
            if (grace && attempt is not null)
            {
                _graceUsed[pair] = now;
            }

            return attempt;
        }
    }

    /// <summary>Starts checking a code for this admin, or returns null when the limit is reached.</summary>
    public Attempt? StartCode(string userName)
    {
        var user = UserKey(userName);
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            PruneIfDue(now);
            return _code.Failures(user, now) >= CodeLimit ? null : Take(now, (_code, user));
        }
    }

    private static string UserKey(string userName)
    {
        var user = userName.Trim().ToLowerInvariant();
        return user.Length > 64 ? user[..64] : user;
    }

    // Called with the lock held, after the limits were checked.
    private Attempt? Take(DateTimeOffset now, params (Counter Counter, string Key)[] places)
    {
        if (places.Any(place => !place.Counter.HasRoomFor(place.Key)))
        {
            return null;
        }

        foreach (var (counter, key) in places)
        {
            counter.Add(key, now);
        }

        return new Attempt(this, places);
    }

    private void GiveBack((Counter Counter, string Key)[] places)
    {
        lock (_gate)
        {
            foreach (var (counter, key) in places)
            {
                counter.Remove(key);
            }
        }
    }

    private void PruneIfDue(DateTimeOffset now)
    {
        if (now - _lastPrune < PruneInterval)
        {
            return;
        }

        _lastPrune = now;
        _addressAndUser.Prune(now);
        _address.Prune(now);
        _user.Prune(now);
        _code.Prune(now);
        foreach (var (key, last) in _graceUsed)
        {
            if (now - last >= GraceInterval)
            {
                _graceUsed.Remove(key);
            }
        }
    }

    /// <summary>One attempt in progress. It counts as a failure unless <see cref="Succeeded"/> is called.</summary>
    public sealed class Attempt
    {
        private readonly SignInThrottle _owner;
        private readonly (Counter Counter, string Key)[] _places;
        private bool _done;

        internal Attempt(SignInThrottle owner, (Counter Counter, string Key)[] places)
        {
            _owner = owner;
            _places = places;
        }

        public void Succeeded()
        {
            if (!_done)
            {
                _done = true;
                _owner.GiveBack(_places);
            }
        }
    }

    /// <summary>Failures per key in a fixed 15-minute window. Not thread-safe; the throttle's lock guards it.</summary>
    internal sealed class Counter(int capacity)
    {
        private readonly Dictionary<string, (DateTimeOffset Start, int Count)> _buckets = new(StringComparer.Ordinal);

        public int Count => _buckets.Count;

        public int Failures(string key, DateTimeOffset now) =>
            _buckets.TryGetValue(key, out var bucket) && now - bucket.Start < Window ? bucket.Count : 0;

        public bool HasRoomFor(string key) => _buckets.ContainsKey(key) || _buckets.Count < capacity;

        public void Add(string key, DateTimeOffset now)
        {
            var count = Failures(key, now);
            _buckets[key] = (count == 0 ? now : _buckets[key].Start, count + 1);
        }

        public void Remove(string key)
        {
            if (!_buckets.TryGetValue(key, out var bucket))
            {
                return;
            }

            if (bucket.Count <= 1)
            {
                _buckets.Remove(key);
            }
            else
            {
                _buckets[key] = (bucket.Start, bucket.Count - 1);
            }
        }

        public void Prune(DateTimeOffset now)
        {
            foreach (var (key, bucket) in _buckets)
            {
                if (now - bucket.Start >= Window)
                {
                    _buckets.Remove(key);
                }
            }
        }
    }
}
