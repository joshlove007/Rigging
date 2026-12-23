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
}
