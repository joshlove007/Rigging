using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// Limits failed sign-in attempts; successful ones don't count. Passwords: 5 failures per address and user name, 50 per
/// address, and 200 per user name from everywhere. Codes: 6 failures per user name, which only someone who knows the
/// password can use up. An address is an IPv4 address or an IPv6 /64 (<see cref="ClientAddress"/>).
/// <para>
/// The windows are fixed, not sliding: each key's 15-minute window starts at its first failure and the count starts
/// again when it ends. So "5 per address and user name" means up to 5 failures per window that starts at the first
/// failure; in the worst case (one at the start of a window, 4 more just before it ends, 5 just after) that's about 10
/// in any 15 minutes, and the same factor of two applies to the other limits.
/// </para>
/// <para>
/// Real accounts and made-up names hit the same limits at the same point with the same answer, so the limits don't
/// reveal which accounts exist. They're kept apart, though: real accounts go in protected tables that refuse new keys
/// when full, while made-up names go in a small bounded table and in a fixed set of hashed slots for the per-name limit.
/// When that table is full, expired entries go first, then the oldest ones still under the limit; entries at the limit
/// stay until they expire. If every entry is at the limit (about 50,000 failures from at least 1,000 addresses), a new
/// made-up name is counted only against its address. A flood of made-up names therefore can't grow memory, reset a
/// throttled count or crowd out the real admin.
/// </para>
/// <para>
/// So nobody can lock an admin out: when a name has reached its limit, an address with no recent failures for that name
/// may still try once every 30 seconds. An attempt holds its place while it's checked and gives it back on success, so
/// parallel requests can't slip past a limit. A refused attempt records nothing, entries back at zero are dropped,
/// expired ones are pruned at most once a minute, and every table is bounded.
/// </para>
/// </summary>
internal sealed class SignInThrottle(
    TimeProvider? time = null, int capacity = SignInThrottle.DefaultCapacity, int unknownPairCapacity = SignInThrottle.UnknownPairCapacity)
{
    public const int DefaultCapacity = 50_000;
    public const int UnknownPairCapacity = 10_000;
    public const int AddressAndUserLimit = 5;
    public const int AddressLimit = 50;
    public const int UserLimit = 200;
    public const int CodeLimit = 6;

    /// <summary>Extra keys in the address and real-account tables that only grace attempts may use, so a clean address
    /// can still try once every 30 seconds when a flood has filled them.</summary>
    public const int GraceReserve = 1_000;

    /// <summary>
    /// Extra keys in the same tables for an attempt on a real account from an address with no failures for that name, so
    /// a flood of other names filling the address table doesn't shut the admin out of a fresh address. Bounded like the
    /// grace reserve; made-up names never get it, since that would hand the reserve to the flood.
    /// </summary>
    public const int CleanAddressReserve = 1_000;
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

    // Made-up names: (address, name) pairs in a small bounded table (see TryMakeRoom), and the per-name limit in slots.
    private readonly Counter _unknownPairs = new(unknownPairCapacity);
    private readonly (DateTimeOffset Start, int Count, long Generation)[] _unknownNames = new (DateTimeOffset, int, long)[UnknownNameSlots];
    private long _unknownGeneration;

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

    /// <summary>How many (address, made-up name) entries the throttle holds; for tests.</summary>
    internal int UnknownPairCount
    {
        get
        {
            lock (_gate)
            {
                return _unknownPairs.Count;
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

            var reserve = grace ? GraceReserve : accountExists && forThisName == 0 ? CleanAddressReserve : 0;
            if (!_address.HasRoomFor(address, reserve) ||
                (accountExists && (!_addressAndUser.HasRoomFor(pair, reserve) || !_user.HasRoomFor(user, reserve))))
            {
                return null;
            }

            // A made-up name's (address, name) count is kept if there's room. When there isn't, even after making some,
            // every entry is at its limit (a large flood), and this attempt is only counted against the address.
            var recordPair = accountExists || _unknownPairs.TryMakeRoom(pair, now, AddressAndUserLimit);

            // Each place remembers which window's bucket it took, so a late success can't give back to a newer one.
            var addressBucket = _address.Add(address, now);
            var pairBucket = recordPair ? pairs.Add(pair, now) : Counter.NoBucket;
            var nameBucket = accountExists ? _user.Add(user, now) : AddUnknown(user, now);

            if (grace)
            {
                _graceUsed[pair] = now;
            }

            return new Attempt(this, () =>
            {
                _address.Remove(address, addressBucket);
                pairs.Remove(pair, pairBucket);
                if (accountExists)
                {
                    _user.Remove(user, nameBucket);
                }
                else
                {
                    RemoveUnknown(user, nameBucket);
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

            var bucket = _code.Add(user, now);
            return new Attempt(this, () => _code.Remove(user, bucket));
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
        var (start, count, _) = _unknownNames[Slot(user)];
        return now - start < Window ? count : 0;
    }

    private long AddUnknown(string user, DateTimeOffset now)
    {
        var slot = Slot(user);
        var count = UnknownFailures(user, now);
        _unknownNames[slot] = count == 0
            ? (now, 1, ++_unknownGeneration)
            : (_unknownNames[slot].Start, count + 1, _unknownNames[slot].Generation);
        return _unknownNames[slot].Generation;
    }

    private void RemoveUnknown(string user, long generation)
    {
        var slot = Slot(user);
        var (start, count, current) = _unknownNames[slot];
        if (current == generation && count > 0)
        {
            _unknownNames[slot] = (start, count - 1, current);
        }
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

    /// <summary>
    /// Failures per key in a fixed 15-minute window that starts at the key's first failure (not a sliding one). Each new window's bucket gets its own generation, which
    /// <see cref="Add"/> returns and <see cref="Remove"/> checks. Not thread-safe; the throttle's lock guards it.
    /// </summary>
    private sealed class Counter(int capacity)
    {
        private readonly Dictionary<string, (DateTimeOffset Start, int Count, long Generation)> _buckets = new(StringComparer.Ordinal);
        private long _generation;

        /// <summary>A generation no bucket has (they start at 1), for a failure that wasn't recorded.</summary>
        public const long NoBucket = 0;

        public int Count => _buckets.Count;

        public int Failures(string key, DateTimeOffset now) =>
            _buckets.TryGetValue(key, out var bucket) && now - bucket.Start < Window ? bucket.Count : 0;

        /// <summary>Whether <paramref name="key"/> is there or fits, allowing <paramref name="reserve"/> keys past the capacity.</summary>
        public bool HasRoomFor(string key, int reserve = 0) => _buckets.ContainsKey(key) || _buckets.Count < capacity + reserve;

        /// <summary>Counts one failure and returns the generation of the bucket it went into.</summary>
        public long Add(string key, DateTimeOffset now)
        {
            var count = Failures(key, now);
            (DateTimeOffset Start, int Count, long Generation) bucket =
                count == 0 ? (now, 1, ++_generation) : (_buckets[key].Start, count + 1, _buckets[key].Generation);
            _buckets[key] = bucket;
            return bucket.Generation;
        }

        /// <summary>Gives one back, but only to the bucket of <paramref name="generation"/>; a newer window is left alone.</summary>
        public void Remove(string key, long generation)
        {
            if (!_buckets.TryGetValue(key, out var bucket) || bucket.Generation != generation)
            {
                return;
            }

            if (bucket.Count <= 1)
            {
                _buckets.Remove(key);
            }
            else
            {
                _buckets[key] = (bucket.Start, bucket.Count - 1, bucket.Generation);
            }
        }

        /// <summary>
        /// Makes room for <paramref name="key"/> if it's new and the table is full: first drop expired entries, then the
        /// oldest entry still under <paramref name="limit"/>. Entries at the limit stay until they expire, so a flood
        /// can't reset them. False when every entry is at the limit.
        /// </summary>
        public bool TryMakeRoom(string key, DateTimeOffset now, int limit)
        {
            if (HasRoomFor(key))
            {
                return true;
            }

            Prune(now);
            if (HasRoomFor(key))
            {
                return true;
            }

            string? oldest = null;
            var oldestStart = DateTimeOffset.MaxValue;
            foreach (var (candidate, bucket) in _buckets)
            {
                if (bucket.Count < limit && bucket.Start < oldestStart)
                {
                    (oldest, oldestStart) = (candidate, bucket.Start);
                }
            }

            return oldest is not null && _buckets.Remove(oldest);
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