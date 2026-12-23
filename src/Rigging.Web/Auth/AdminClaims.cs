using System.Globalization;
using System.Security.Claims;

namespace Rigging.Web.Auth;

/// <summary>Who's signed in, as the claims <see cref="AdminSessionHandler"/> puts on the request.</summary>
public static class AdminClaims
{
    /// <summary>The session's id (the hash of its token), so sign-out and revalidation can find it.</summary>
    public const string SessionId = "rigging:sid";

    /// <summary>Present when the session belongs to a local (break-glass) admin, for the banner.</summary>
    public const string BreakGlass = "rigging:breakglass";

    internal static ClaimsPrincipal Principal(int adminId, string userName, string sessionId, string scheme, bool breakGlass = false)
    {
        List<Claim> claims =
        [
            new(ClaimTypes.NameIdentifier, adminId.ToString(CultureInfo.InvariantCulture)),
            new(ClaimTypes.Name, userName),
            new(SessionId, sessionId),
        ];
        if (breakGlass)
        {
            claims.Add(new Claim(BreakGlass, "true"));
        }

        return new ClaimsPrincipal(new ClaimsIdentity(claims, scheme));
    }

    /// <summary>Whether this is a local (break-glass) admin's session.</summary>
    public static bool IsBreakGlass(this ClaimsPrincipal user) => user.HasClaim(BreakGlass, "true");

    /// <summary>The signed-in admin's id, or null.</summary>
    public static int? AdminId(this ClaimsPrincipal user) =>
        int.TryParse(user.FindFirst(ClaimTypes.NameIdentifier)?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ? id : null;

    /// <summary>The signed-in admin's user name, or null.</summary>
    public static string? AdminName(this ClaimsPrincipal user) =>
        user.Identity?.IsAuthenticated == true ? user.FindFirst(ClaimTypes.Name)?.Value : null;

    /// <summary>The audit actor for this admin, "admin josh".</summary>
    public static string AuditActor(this ClaimsPrincipal user) => $"admin {user.AdminName() ?? "unknown"}";
}
