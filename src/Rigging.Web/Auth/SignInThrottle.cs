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
/// The throttle never knows whether a name is a real account, so it can't treat one differently from a made-up name, in
/// its answers, its timing or what it keeps. Every name goes through the same tables:
/// </para>
/// <list type="bullet">
/// <item>The per-name limit lives in a fixed set of hashed slots. Slots are never dropped, so nothing can reset a name's
/// count early; two names sharing a slot only reach the limit sooner.</item>
/// <item>The address and (address, name) tables are bounded. When one is full, expired entries go first, then the
/// oldest one still under its limit; entries at the limit stay until they expire, so a flood can't reset a throttled
/// count. Dropping an entry under the limit means pushing a whole table of newer failures through, and even then the
/// per-name limit still caps the guesses on that name.</item>
/// <item>If every (address, name) entry is at the limit (about 50,000 failures), a new pair is counted only against its
/// address and its name. If every address entry is at the limit (about 2.5 million failures), a new address may only
/// make the 30-second attempts below, whatever the name.</item>
/// <item>Which (address, name) pairs have failed lately is kept apart, as many as the address table holds, for the
/// 30-second attempts below. It always has room: when full it forgets the pair whose window started first, so an
/// address only looks clean again once 50,000 newer pairs have failed, or its window has ended.</item>
/// </list>
/// <para>
/// So nobody can lock an admin out: when a name has reached its limit, or every address has, an address with no recent
/// failures for that name may still try once every 30 seconds, using a small reserve past the address table's capacity
/// if it's full. An attempt holds its place while it's checked and gives it back on success, so parallel requests can't
/// slip past a limit. A refused attempt records nothing, entries back at zero are dropped, expired ones are pruned at
/// most once a minute, and every table is bounded.
/// </para>
/// </summary>
internal sealed class SignInThrottle
{
    public const int DefaultCapacity = 50_000;
    public const int PairCapacity = 10_000;
    public const int AddressLimit = 50;
    public const int AddressAndUserLimit = 5;
    public const int UserLimit = 200;
    public const int CodeLimit = 6;
    public const int SelfServiceLimit = 5;

    /// <summary>Extra keys in the address table that only grace attempts may use, so a clean address can still try once
    /// every 30 seconds when every address entry is at its limit.</summary>
    public const int GraceReserve = 1_000;

    private const int NameSlots = 16_384;

    private static readonly TimeSpan GraceInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan PruneInterval = TimeSpan.FromMinutes(1);

    // The lockout, which Settings can change (LocalSignIn).
    private TimeSpan _window = TimeSpan.FromMinutes(15);
    private int _pairLimit = AddressAndUserLimit;

    public SignInThrottle(TimeProvider? time = null, int capacity = DefaultCapacity, int pairCapacity = PairCapacity)
    {
        _time = time ?? TimeProvider.System;
        _capacity = capacity;
        _address = new(capacity, () => _window);
        _pairs = new(pairCapacity, () => _window);
        _failed = new(capacity, () => _window);
        _code = new(capacity, () => _window);
        _selfService = new(pairCapacity, () => _window);
    }

    /// <summary>Failed attempts per address and name before a lockout, and how long it lasts.</summary>
    public void Configure(int attempts, TimeSpan lockout)
    {
        lock (_gate)
        {
            _pairLimit = attempts;
            _window = lockout;
        }
    }

    private readonly TimeProvider _time;
    private readonly int _capacity;
    private readonly Lock _gate = new();

    // Every failure, by address, and by (address, name). Both make room by dropping entries under the limit (TryMakeRoom).
    private readonly Counter _address;
    private readonly Counter _pairs;

    // Which (address, name) pairs failed in their current window, for the 30-second attempts only. It's kept apart from
    // _pairs, whose entries can be dropped or never stored in a flood, and always has room: when full it forgets the
    // pair whose window started first.
    private readonly FailureHistory _failed;

    // The per-name limit, in slots that are never dropped.
    private readonly (DateTimeOffset Start, int Count, long Generation)[] _names = new (DateTimeOffset, int, long)[NameSlots];
    private long _nameGeneration;

    // Codes are only checked for real admins, after their password, so this table only ever holds real names.
    private readonly Counter _code;
    private readonly Counter _selfService;
    private readonly Dictionary<string, DateTimeOffset> _graceUsed = new(StringComparer.Ordinal);
    private DateTimeOffset _lastPrune = DateTimeOffset.MinValue;

    /// <summary>How many keys the throttle holds in all; for tests.</summary>
    internal int KeyCount
    {
        get
        {
            lock (_gate)
            {
                return _address.Count + _pairs.Count + _failed.Count + _code.Count + _graceUsed.Count;
            }
        }
    }

    /// <summary>How many addresses the throttle holds; for tests.</summary>
    internal int AddressCount
    {
        get
        {
            lock (_gate)
            {
                return _address.Count;
            }
        }
    }

    /// <summary>How many (address, name) entries the throttle holds; for tests.</summary>
    internal int PairCount
    {
        get
        {
            lock (_gate)
            {
                return _pairs.Count;
            }
        }
    }

    /// <summary>
    /// Starts checking a password, or returns null when a limit is reached. It takes no hint about whether the account
    /// exists, so it can't treat real and made-up names differently.
    /// </summary>
    public Attempt? StartPassword(HttpContext http, string userName) =>
        StartPassword(ClientAddress.Key(http.Connection.RemoteIpAddress), userName);

    /// <summary>As above, from <paramref name="address"/> (a <see cref="ClientAddress"/> key).</summary>
    internal Attempt? StartPassword(string address, string userName)
    {
        var user = UserKey(userName);
        var pair = address + "\n" + user;
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            PruneIfDue(now);
            var forThisName = _pairs.Failures(pair, now);
            if (_address.Failures(address, now) >= AddressLimit || forThisName >= _pairLimit)
            {
                return null;
            }

            var grace = NameFailures(user, now) >= UserLimit;

            // The name is under attack. An address without recent failures for it may still try now and then.
            if (grace && !GraceAllowed(pair, forThisName, now))
            {
                return null;
            }

            // A new address takes the place of the oldest one under the limit. When every one is at the limit (a huge
            // flood), the table runs into a reserve past its capacity that only the 30-second attempts may use, whatever
            // the name, and while it's in there every attempt is one of those.
            if (_address.OverCapacity || !_address.TryMakeRoom(address, now, AddressLimit))
            {
                if ((!grace && !GraceAllowed(pair, forThisName, now)) || !_address.HasRoomFor(address, GraceReserve))
                {
                    return null;
                }

                grace = true;
            }

            // The (address, name) count is kept if there's room. When there isn't, even after making some, every entry is
            // at its limit (a large flood), and this attempt is only counted against the address and the name.
            var recordPair = _pairs.TryMakeRoom(pair, now, _pairLimit);

            // Each place remembers which window's bucket it took, so a late success can't give back to a newer one.
            var addressBucket = _address.Add(address, now);
            var pairBucket = recordPair ? _pairs.Add(pair, now) : Counter.NoBucket;
            var failedBucket = _failed.Add(pair, now);
            var nameBucket = AddName(user, now);

            if (grace)
            {
                _graceUsed[pair] = now;
            }

            return new Attempt(this, () =>
            {
                _address.Remove(address, addressBucket);
                _pairs.Remove(pair, pairBucket);
                _failed.Remove(pair, failedBucket);
                RemoveName(user, nameBucket);
            });
        }
    }

    /// <summary>
    /// Registration and recovery have their own per-address quota, so they can't use up (or be used to block) password
    /// sign-in from the same address.
    /// </summary>
    public Attempt? StartSelfService(HttpContext http, string flow)
    {
        var key = flow + "\n" + ClientAddress.Key(http.Connection.RemoteIpAddress);
        var now = _time.GetUtcNow();
        lock (_gate)
        {
            PruneIfDue(now);
            if (_selfService.Failures(key, now) >= SelfServiceLimit || !_selfService.TryMakeRoom(key, now, SelfServiceLimit))
            {
                return null;
            }

            var bucket = _selfService.Add(key, now);
            return new Attempt(this, () => _selfService.Remove(key, bucket));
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

    /// <summary>
    /// Whether a 30-second attempt is allowed for <paramref name="pair"/>: only from an address with no recent failures
    /// for the name, at most once every 30 seconds, and while the record of them has room. Recent failures are looked up
    /// in <see cref="_failed"/> as well as the pair counts, so a pair entry that was dropped or never stored doesn't make
    /// an address look clean.
    /// </summary>
    private bool GraceAllowed(string pair, int forThisName, DateTimeOffset now) =>
        forThisName == 0 && !_failed.HasFailed(pair, now) &&
        !(_graceUsed.TryGetValue(pair, out var last) && now - last < GraceInterval) &&
        (_graceUsed.ContainsKey(pair) || _graceUsed.Count < _capacity);

    private static string UserKey(string userName)
    {
        var user = userName.Trim().ToLowerInvariant();
        return user.Length > 64 ? user[..64] : user;
    }

    // String hashes are randomised per process, so nobody can aim many names at one slot on purpose.
    private static int Slot(string user) => (int)((uint)StringComparer.Ordinal.GetHashCode(user) % NameSlots);

    private int NameFailures(string user, DateTimeOffset now)
    {
        var (start, count, _) = _names[Slot(user)];
        return now - start < _window ? count : 0;
    }

    private long AddName(string user, DateTimeOffset now)
    {
        var slot = Slot(user);
        var count = NameFailures(user, now);
        _names[slot] = count == 0
            ? (now, 1, ++_nameGeneration)
            : (_names[slot].Start, count + 1, _names[slot].Generation);
        return _names[slot].Generation;
    }

    private void RemoveName(string user, long generation)
    {
        var slot = Slot(user);
        var (start, count, current) = _names[slot];
        if (current == generation && count > 0)
        {
            _names[slot] = (start, count - 1, current);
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
        _pairs.Prune(now);
        _failed.Prune(now);
        _code.Prune(now);
        _selfService.Prune(now);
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
    private sealed class Counter(int capacity, Func<TimeSpan> window)
    {
        private readonly Dictionary<string, (DateTimeOffset Start, int Count, long Generation)> _buckets = new(StringComparer.Ordinal);
        private long _generation;

        /// <summary>A generation no bucket has (they start at 1), for a failure that wasn't recorded.</summary>
        public const long NoBucket = 0;

        public int Count => _buckets.Count;

        /// <summary>Whether keys allowed past the capacity by a reserve are still there.</summary>
        public bool OverCapacity => _buckets.Count > capacity;

        public int Failures(string key, DateTimeOffset now) =>
            _buckets.TryGetValue(key, out var bucket) && now - bucket.Start < window() ? bucket.Count : 0;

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
                if (now - bucket.Start >= window())
                {
                    _buckets.Remove(key);
                }
            }
        }
    }

    /// <summary>
    /// Keys with a failure in their current window (fixed, from the first failure, like <see cref="Counter"/>), in the
    /// order their windows started. It always records a failure: when full it forgets the key whose window started
    /// first, so pushing one out takes as many newer failing keys as it holds. Not thread-safe; the throttle's lock
    /// guards it.
    /// </summary>
    private sealed class FailureHistory(int capacity, Func<TimeSpan> window)
    {
        private readonly Dictionary<string, LinkedListNode<Entry>> _entries = new(StringComparer.Ordinal);
        private readonly LinkedList<Entry> _order = new();
        private long _generation;

        public int Count => _entries.Count;

        public bool HasFailed(string key, DateTimeOffset now) =>
            _entries.TryGetValue(key, out var node) && now - node.Value.Start < window();

        /// <summary>Records one failure and returns the generation of the window it went into.</summary>
        public long Add(string key, DateTimeOffset now)
        {
            if (_entries.TryGetValue(key, out var node))
            {
                if (now - node.Value.Start < window())
                {
                    node.Value = node.Value with { Count = node.Value.Count + 1 };
                    return node.Value.Generation;
                }

                Drop(node);
            }

            if (_entries.Count >= capacity && _order.First is { } oldest)
            {
                Drop(oldest);
            }

            _entries[key] = _order.AddLast(new Entry(key, now, 1, ++_generation));
            return _generation;
        }

        /// <summary>Gives one back, but only to the window of <paramref name="generation"/>.</summary>
        public void Remove(string key, long generation)
        {
            if (!_entries.TryGetValue(key, out var node) || node.Value.Generation != generation)
            {
                return;
            }

            if (node.Value.Count <= 1)
            {
                Drop(node);
            }
            else
            {
                node.Value = node.Value with { Count = node.Value.Count - 1 };
            }
        }

        public void Prune(DateTimeOffset now)
        {
            for (var node = _order.First; node is not null;)
            {
                var next = node.Next;
                if (now - node.Value.Start >= window())
                {
                    Drop(node);
                }

                node = next;
            }
        }

        private void Drop(LinkedListNode<Entry> node)
        {
            _order.Remove(node);
            _entries.Remove(node.Value.Key);
        }

        private readonly record struct Entry(string Key, DateTimeOffset Start, int Count, long Generation);
    }
}