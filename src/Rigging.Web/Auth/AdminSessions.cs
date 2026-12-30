using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>A session that checked out, its admin, and whether that admin is external (has a link).</summary>
internal sealed record ValidSession(AdminSession Session, Admin Admin, bool External);

/// <summary>
/// Server-side sign-in sessions (design §8, "logout didn't end a session"). The cookie carries a random 256-bit token;
/// the database keeps only its SHA-256. A session lasts 12 hours from the last request, 7 days at most, and ends at
/// sign-out, "sign out everywhere", or when its admin is disabled. An external admin's session also stops working
/// past the admin's <see cref="Admin.AuthorizedUntil"/> (docs/design-signin.md §4), and a local admin's outside
/// <c>LocalNetworks</c> (checked per request by <see cref="AdminSessionHandler"/>).
/// </summary>
internal static class AdminSessions
{
    public static readonly TimeSpan IdleTimeout = TimeSpan.FromHours(12);
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(7);

    // Write the sliding expiry at most this often, not on every request.
    private static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

    public static string HashToken(string token) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    /// <summary>
    /// Adds a session for <paramref name="admin"/> to <paramref name="db"/> (the caller saves it, in its transaction) and
    /// returns the token for <see cref="WriteCookie"/>, which goes out only once the session is committed.
    /// </summary>
    public static string Add(
        RiggingDb db, Admin admin, HttpContext http, string method = SessionMethods.Password, string secondFactor = SecondFactors.Totp, int? rememberDays = null)
    {
        var token = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var now = DateTimeOffset.UtcNow;
        db.AdminSessions.Add(new AdminSession
        {
            Id = HashToken(token),
            AdminId = admin.Id,
            CreatedAt = now,
            LastSeenAt = now,
            ExpiresAt = now + Idle(rememberDays),
            RememberDays = rememberDays,
            UserAgent = http.Request.Headers.UserAgent.ToString() is { Length: > 0 } agent ? agent[..Math.Min(agent.Length, 256)] : null,
            Address = http.Connection.RemoteIpAddress?.ToString(),
            Method = method,
            SecondFactor = secondFactor,
        });
        return token;
    }

    /// <summary>The cookie, kept <paramref name="rememberDays"/> (else 7 days), or only until the browser closes.</summary>
    public static void WriteCookie(HttpContext http, string token, int? rememberDays = null, bool persistent = true)
    {
        AuthCookies.Write(http, AuthCookies.Session, token, persistent ? DateTimeOffset.UtcNow + Lifetime(rememberDays) : null);
        AutoSignIn.SignedIn(http);
    }

    private static TimeSpan Idle(int? rememberDays) => rememberDays is { } days ? TimeSpan.FromDays(days) : IdleTimeout;

    private static TimeSpan Lifetime(int? rememberDays) => rememberDays is { } days ? TimeSpan.FromDays(days) : MaxLifetime;

    public static bool IsValid(AdminSession session, Admin admin, bool external, DateTimeOffset now) =>
        session.RevokedAt is null && session.ExpiresAt > now && session.CreatedAt + Lifetime(session.RememberDays) > now &&
        AdminAccess.IsAuthorized(admin, external, now);

    /// <summary>
    /// The session with id <paramref name="sessionId"/> (the token's hash) and its admin, if it's still valid. With
    /// <paramref name="slide"/> (a request from the browser) the expiry moves forward, never past the absolute limit.
    /// </summary>
    public static async Task<ValidSession?> ValidateAsync(
        RiggingDb db, string sessionId, bool slide, CancellationToken cancellationToken)
    {
        var found = await db.AdminSessions
            .Where(s => s.Id == sessionId)
            .Join(db.Admins, s => s.AdminId, a => a.Id, (s, a) => new
            {
                Session = s,
                Admin = a,
                External = db.AdminLinks.Any(l => l.AdminId == a.Id),
            })
            .FirstOrDefaultAsync(cancellationToken);
        var now = DateTimeOffset.UtcNow;
        if (found is null || !IsValid(found.Session, found.Admin, found.External, now))
        {
            return null;
        }

        var valid = new ValidSession(found.Session, found.Admin, found.External);
        if (slide)
        {
            await SlideAsync(db, valid, cancellationToken);
        }

        return valid;
    }

    /// <summary>Moves a valid session's idle expiry forward (at most once a minute), never past the absolute limit.</summary>
    public static async Task SlideAsync(RiggingDb db, ValidSession valid, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(valid);
        var now = DateTimeOffset.UtcNow;
        if (now - valid.Session.LastSeenAt >= TouchInterval)
        {
            valid.Session.LastSeenAt = now;
            var absolute = valid.Session.CreatedAt + Lifetime(valid.Session.RememberDays);
            var idle = Idle(valid.Session.RememberDays);
            valid.Session.ExpiresAt = now + idle < absolute ? now + idle : absolute;
            await db.SaveChangesAsync(cancellationToken);
        }
    }

    public static Task<int> RevokeAsync(RiggingDb db, string sessionId, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        return db.AdminSessions.Where(s => s.Id == sessionId && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), cancellationToken);
    }

    /// <summary>Ends every session of one admin ("sign out everywhere", disable, two-factor reset).</summary>
    public static Task<int> RevokeAllAsync(RiggingDb db, int adminId, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        return db.AdminSessions.Where(s => s.AdminId == adminId && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), cancellationToken);
    }
}
