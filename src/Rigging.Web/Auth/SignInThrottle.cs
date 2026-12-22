using System.Threading.RateLimiting;

namespace Rigging.Web.Auth;

/// <summary>
/// Limits sign-in attempts (password or code) per address and per user name, whether or not the account exists:
/// 30 per address and 10 per user name in any 15 minutes.
/// </summary>
internal sealed class SignInThrottle : IDisposable
{
    private static readonly TimeSpan Window = TimeSpan.FromMinutes(15);

    private readonly PartitionedRateLimiter<(string Address, string UserName)> _limiter = PartitionedRateLimiter.CreateChained(
        PartitionedRateLimiter.Create<(string Address, string UserName), string>(attempt =>
            RateLimitPartition.GetFixedWindowLimiter(attempt.Address, _ => Options(30))),
        PartitionedRateLimiter.Create<(string Address, string UserName), string>(attempt =>
            RateLimitPartition.GetFixedWindowLimiter(attempt.UserName, _ => Options(10))));

    /// <summary>Uses up one attempt; false when either limit is reached.</summary>
    public bool TryAttempt(HttpContext http, string userName)
    {
        var address = http.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        var key = userName.Trim().ToLowerInvariant();
        using var lease = _limiter.AttemptAcquire((address, key.Length > 64 ? key[..64] : key));
        return lease.IsAcquired;
    }

    public void Dispose() => _limiter.Dispose();

    private static FixedWindowRateLimiterOptions Options(int permits) => new()
    {
        PermitLimit = permits,
        Window = Window,
        QueueLimit = 0,
        AutoReplenishment = true,
    };
}
