using Microsoft.AspNetCore.Antiforgery;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// <c>POST /signout</c> ends this session; <c>POST /signout/everywhere</c> ends every session of the signed-in admin.
/// Both are form posts from the account menu and need its antiforgery token.
/// </summary>
internal static class SignOutEndpoints
{
    public static void MapSignOut(this IEndpointRouteBuilder app)
    {
        app.MapPost(SignInPaths.SignOut, (HttpContext http, RiggingDb db, IAntiforgery antiforgery) =>
            SignOutAsync(http, db, antiforgery, everywhere: false));
        app.MapPost(SignInPaths.SignOutEverywhere, (HttpContext http, RiggingDb db, IAntiforgery antiforgery) =>
            SignOutAsync(http, db, antiforgery, everywhere: true));
    }

    private static async Task<IResult> SignOutAsync(HttpContext http, RiggingDb db, IAntiforgery antiforgery, bool everywhere)
    {
        if (!await antiforgery.IsRequestValidAsync(http))
        {
            return Results.BadRequest();
        }

        if (everywhere && http.User.AdminId() is { } adminId)
        {
            await AdminSessions.RevokeAllAsync(db, adminId, http.RequestAborted);
        }
        else if (http.User.FindFirst(AdminClaims.SessionId)?.Value is { } sessionId)
        {
            await AdminSessions.RevokeAsync(db, sessionId, http.RequestAborted);
        }

        AuditLog.Add(db, http, http.User.AuditActor(), "admin.signout", everywhere ? "everywhere" : null);
        await db.SaveChangesAsync(http.RequestAborted);
        AuthCookies.Delete(http, AuthCookies.Session);
        return Results.Redirect(SignInPaths.SignIn);
    }
}
