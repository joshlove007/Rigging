using System.Security.Claims;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// A live page (Blazor circuit) keeps the sign-in it started with and only rechecks it every minute
/// (<see cref="SessionRevalidation"/>). Before any change, check the session against the database again with this, so a
/// sign-out, a disable or an expiry stops writes at once.
/// </summary>
internal static class LiveSession
{
    /// <summary>The audit actor ("admin josh") if <paramref name="user"/>'s session is still valid right now, otherwise null.</summary>
    public static async Task<string?> ActorAsync(RiggingDb db, ClaimsPrincipal user, CancellationToken cancellationToken = default)
    {
        if (user.FindFirst(AdminClaims.SessionId)?.Value is not { } sessionId)
        {
            return null;
        }

        return await AdminSessions.ValidateAsync(db, sessionId, slide: false, cancellationToken) is { } found
            ? $"admin {found.Admin.UserName}"
            : null;
    }
}
