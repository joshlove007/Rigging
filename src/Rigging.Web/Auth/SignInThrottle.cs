using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// Limits failed sign-in attempts in any 15 minutes; successful ones don't count. Passwords: 5 failures per address and
/// user name, 50 per address, and 200 per user name from everywhere. Codes: 6 failures per user name, which only someone
/// who knows the password can use up. An address is an IPv4 address or an IPv6 /64 (<see cref="ClientAddress"/>).
/// <para>
/// Real accounts and made-up names hit the same limits at the same point with the same answer, so the limits don't
/// reveal which accounts exist. They're kept apart, though: real accounts go in protected tables that refuse new keys
/// when full, while made-up names go in a small table that is dropped when it fills up, and in a fixed set of hashed
/// slots for the per-name limit. A flood of made-up names therefore can't grow memory or crowd out the real admin.
/// </para>
/// <para>
/// So nobody can lock an admin out: when a name has reached its limit, an address with no recent failures for that name
/// may still try once every 30 seconds. An attempt holds its place while it's checked and gives it back on success, so
/// parallel requests can't slip past a limit. A refused attempt records nothing, entries back at zero are dropped,
/// expired ones are pruned at most once a minute, and every table is bounded.
/// </para>
/// </summary>
internal sealed class SignInThrottle(TimeProvider? time = null, int capacity = SignInThrottle.DefaultCapacity)
{
    public const int DefaultCapacity = 50_000;
    public const int UnknownPairCapacity = 10_000;
    public const int AddressAndUserLimit = 5;
    public const int AddressLimit = 50;
    public const int UserLimit = 200;
    public const int CodeLimit = 6;
    private const int UnknownNameSlots = 16_384;

    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan GraceInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan PruneInterval = TimeSpan.FromMinutes(1);

    private readonly TimeProvider _time = time ?? TimeProvider.System;
    private readonly int _capacity = capacity;
    private readonly Lock _gate = new();

    // Every failure, by address.
    private readonly Counter _address = new(capacity);

    // Real accounts only; full means new keys are refused, never that existing ones are dropped.
    private readonly Counter _addressAndUser = new(capacity);
    private readonly Counter _user = new(capacity);

    // Made-up names: (address, name) pairs in a small table that's dropped when full, and the per-name limit in slots.
    private readonly Counter _unknownPairs = new(UnknownPairCapacity);
    private readonly (DateTimeOffset Start, int Count)[] _unknownNames = new (DateTimeOffset, int)[UnknownNameSlots];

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
                return _address.Count + _addressAndUser.Count + _user.Count + _unknownPairs.Count + _code.Count + _graceUsed.Count;
            }
        }
    }

    /// <summary>
    /// Starts checking a password, or returns null when a limit is reached. Look the account up first, for every name,
    /// so the time taken doesn't depend on whether it exists; <paramref name="accountExists"/> only decides where the
    /// attempt is counted, never the answer.
    /// </summary>
    public Attempt? StartPassword(HttpContext http, string userName, bool accountExists) =>
        StartPassword(ClientAddress.Key(http.Connection.RemoteIpAddress), userName, accountExists);

    /// <summary>As above, from <paramref name="address"/> (a <see cref="ClientAddress"/> key).</summary>
    internal Attempt? StartPassword(string address, string userName, bool accountExists)
    {
        var user = UserKey(userName);
        var pair = address + "\n" + user;
        var pairs = accountExists ? _addressAndUser : _unknownPairs;
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            PruneIfDue(now);
            var forThisName = pairs.Failures(pair, now);
            if (_address.Failures(address, now) >= AddressLimit || forThisName >= AddressAndUserLimit)
            {
                return null;
            }

            var grace = (accountExists ? _user.Failures(user, now) : UnknownFailures(user, now)) >= UserLimit;
            if (grace)
            {
                // The name is under attack. An address without recent failures for it may still try now and then.
                if (forThisName > 0 ||
                    (_graceUsed.TryGetValue(pair, out var last) && now - last < GraceInterval) ||
                    (!_graceUsed.ContainsKey(pair) && _graceUsed.Count >= _capacity))
                {
                    return null;
                }
            }

            if (!_address.HasRoomFor(address) ||
                (accountExists && (!_addressAndUser.HasRoomFor(pair) || !_user.HasRoomFor(user))))
            {
                return null;
            }

            if (!accountExists && !_unknownPairs.HasRoomFor(pair))
            {
                _unknownPairs.Prune(now);
                if (!_unknownPairs.HasRoomFor(pair))
                {
                    _unknownPairs.Clear();
                }
            }

            _address.Add(address, now);
            pairs.Add(pair, now);
            if (accountExists)
            {
                _user.Add(user, now);
            }
            else
            {
                AddUnknown(user, now);
            }

            if (grace)
            {
                _graceUsed[pair] = now;
            }

            return new Attempt(this, () =>
            {
                _address.Remove(address);
                pairs.Remove(pair);
                if (accountExists)
                {
                    _user.Remove(user);
                }
                else
                {
                    RemoveUnknown(user);
                }
            });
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
            if (_code.Failures(user, now) >= CodeLimit || !_code.HasRoomFor(user))
            {
                return null;
            }

            _code.Add(user, now);
            return new Attempt(this, () => _code.Remove(user));
        }
    }

    private static string UserKey(string userName)
    {
        var user = userName.Trim().ToLowerInvariant();
        return user.Length > 64 ? user[..64] : user;
    }

    // String hashes are randomised per process, so nobody can aim many names at one slot on purpose.
    private static int Slot(string user) => (int)((uint)StringComparer.Ordinal.GetHashCode(user) % UnknownNameSlots);

    private int UnknownFailures(string user, DateTimeOffset now)
    {
        var (start, count) = _unknownNames[Slot(user)];
        return now - start < Window ? count : 0;
    }

    private void AddUnknown(string user, DateTimeOffset now)
    {
        var slot = Slot(user);
        var count = UnknownFailures(user, now);
        _unknownNames[slot] = (count == 0 ? now : _unknownNames[slot].Start, count + 1);
    }

    private void RemoveUnknown(string user)
    {
        var slot = Slot(user);
        _unknownNames[slot] = (_unknownNames[slot].Start, Math.Max(0, _unknownNames[slot].Count - 1));
    }

    private void GiveBack(Action giveBack)
    {
        lock (_gate)
        {
            giveBack();
        }
    }

    private void PruneIfDue(DateTimeOffset now)
    {
        if (now - _lastPrune < PruneInterval)
        {
            return;
        }

        _lastPrune = now;
        _address.Prune(now);
        _addressAndUser.Prune(now);
        _user.Prune(now);
        _unknownPairs.Prune(now);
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
        private readonly Action _giveBack;
        private bool _done;

        internal Attempt(SignInThrottle owner, Action giveBack)
        {
            _owner = owner;
            _giveBack = giveBack;
        }

        public void Succeeded()
        {
            if (!_done)
            {
                _done = true;
                _owner.GiveBack(_giveBack);
            }
        }
    }

    /// <summary>Failures per key in a fixed 15-minute window. Not thread-safe; the throttle's lock guards it.</summary>
    private sealed class Counter(int capacity)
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

        public void Clear() => _buckets.Clear();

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
