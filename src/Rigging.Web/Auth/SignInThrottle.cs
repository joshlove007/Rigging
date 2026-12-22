using System.Collections.Concurrent;

namespace Rigging.Web.Auth;

/// <summary>
/// Limits failed sign-in attempts in any 15 minutes; successful ones don't count. Passwords: 5 failures per address and
/// user name, 50 per address, and 200 per user name from everywhere, so nobody can lock an admin out from one address.
/// Codes: 6 failures per user name, which only someone who knows the password can use up.
/// An attempt holds its place while it's checked, so parallel requests can't slip past a limit; a success gives it back.
/// </summary>
internal sealed class SignInThrottle
{
    private readonly Counter _addressAndUser = new(5);
    private readonly Counter _address = new(50);
    private readonly Counter _user = new(200);
    private readonly Counter _code = new(6);

    /// <summary>Starts checking a password, or returns null when a limit is reached.</summary>
    public Attempt? StartPassword(HttpContext http, string userName)
    {
        var user = UserKey(userName);
        var address = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        return Start((_addressAndUser, address + "\n" + user), (_address, address), (_user, user));
    }

    /// <summary>Starts checking a code for this admin, or returns null when the limit is reached.</summary>
    public Attempt? StartCode(string userName) => Start((_code, UserKey(userName)));

    private static string UserKey(string userName)
    {
        var user = userName.Trim().ToLowerInvariant();
        return user.Length > 64 ? user[..64] : user;
    }

    private static Attempt? Start(params (Counter Counter, string Key)[] places)
    {
        var now = DateTimeOffset.UtcNow;
        for (var i = 0; i < places.Length; i++)
        {
            if (!places[i].Counter.TryTake(places[i].Key, now))
            {
                foreach (var (counter, key) in places[..i])
                {
                    counter.GiveBack(key);
                }

                return null;
            }
        }

        return new Attempt(places);
    }

    /// <summary>One attempt in progress. It counts as a failure unless <see cref="Succeeded"/> is called.</summary>
    public sealed class Attempt
    {
        private readonly (Counter Counter, string Key)[] _places;
        private bool _done;

        internal Attempt((Counter Counter, string Key)[] places) => _places = places;

        public void Succeeded()
        {
            if (_done)
            {
                return;
            }

            _done = true;
            foreach (var (counter, key) in _places)
            {
                counter.GiveBack(key);
            }
        }
    }

    /// <summary>Failures per key in a fixed 15-minute window.</summary>
    internal sealed class Counter(int limit)
    {
        private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);
        private readonly ConcurrentDictionary<string, Bucket> _buckets = new(StringComparer.Ordinal);

        public bool TryTake(string key, DateTimeOffset now)
        {
            if (_buckets.Count > 10_000)
            {
                Prune(now);
            }

            var bucket = _buckets.GetOrAdd(key, _ => new Bucket { Start = now });
            lock (bucket.Gate)
            {
                if (now - bucket.Start >= Window)
                {
                    bucket.Start = now;
                    bucket.Count = 0;
                }

                if (bucket.Count >= limit)
                {
                    return false;
                }

                bucket.Count++;
                return true;
            }
        }

        public void GiveBack(string key)
        {
            if (_buckets.TryGetValue(key, out var bucket))
            {
                lock (bucket.Gate)
                {
                    bucket.Count = Math.Max(0, bucket.Count - 1);
                }
            }
        }

        private void Prune(DateTimeOffset now)
        {
            foreach (var (key, bucket) in _buckets)
            {
                if (now - bucket.Start >= Window)
                {
                    _buckets.TryRemove(key, out _);
                }
            }
        }

        private sealed class Bucket
        {
            public readonly Lock Gate = new();
            public DateTimeOffset Start;
            public int Count;
        }
    }
}
