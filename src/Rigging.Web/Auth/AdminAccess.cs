using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// Whether an admin's account may act right now, wherever the request comes from (sessions, live pages and API tokens
/// all ask this). An external admin needs an unexpired <see cref="Admin.AuthorizedUntil"/>: a null deadline means not
/// authorized, never "no deadline" (docs/design-signin.md §4).
/// </summary>
internal static class AdminAccess
{
    public static bool IsAuthorized(Admin admin, bool external, DateTimeOffset now) =>
        !admin.Disabled && admin.Status == AdminStatuses.Active && (!external || admin.AuthorizedUntil > now);

    /// <summary>Whether this is a usable local admin (enabled, with a password and an authenticator, no link) and the only one.</summary>
    public static async Task<bool> IsLastLocalAdminAsync(RiggingDb db, Admin admin, CancellationToken ct = default) =>
        !admin.Disabled && admin.PasswordHash is not null && admin.TotpSecretProtected is not null &&
        !await db.AdminLinks.AnyAsync(l => l.AdminId == admin.Id, ct) &&
        !await db.Admins.AnyAsync(a => a.Id != admin.Id && !a.Disabled && a.PasswordHash != null && a.TotpSecretProtected != null &&
                                       !db.AdminLinks.Any(l => l.AdminId == a.Id), ct);
}
