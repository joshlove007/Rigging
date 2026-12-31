using System.Security.Cryptography;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Framing;
using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// <c>POST /signout</c> ends this session; <c>POST /signout/everywhere</c> ends every session of the signed-in admin.
/// Both are form posts from the account menu and need its antiforgery token. Signing out of a session that came from an
/// OIDC provider with <c>SignOutAtProvider</c> also goes on to the provider's <c>end_session_endpoint</c>
/// (RP-initiated logout, with <c>id_token_hint</c> and <c>post_logout_redirect_uri=&lt;PublicUrl&gt;/signin</c>), through a
/// small page, since a form post can't be redirected to another site under <c>form-action 'self'</c>.
/// </summary>
internal static class SignOutEndpoints
{
    public static void MapSignOut(this IEndpointRouteBuilder app)
    {
        app.MapPost(SignInPaths.SignOut, (HttpContext http, RiggingDb db, IAntiforgery antiforgery, FramedPostTokens framed) =>
            SignOutAsync(http, db, antiforgery, framed, everywhere: false));
        app.MapPost(SignInPaths.SignOutEverywhere, (HttpContext http, RiggingDb db, IAntiforgery antiforgery, FramedPostTokens framed) =>
            SignOutAsync(http, db, antiforgery, framed, everywhere: true));
    }

    private static async Task<IResult> SignOutAsync(
        HttpContext http, RiggingDb db, IAntiforgery antiforgery, FramedPostTokens framed, bool everywhere)
    {
        if (!await antiforgery.IsRequestValidAsync(http))
        {
            return Results.BadRequest();
        }

        // From a frame, only for a click the Dock §12.2 guard passed; ending every session, not at all.
        if (everywhere && FramedSignIn.IsFramed(http.Request) || !await framed.AllowsAsync(http.Request, "signout"))
        {
            return Results.Text(FramedSubmits.Refused, statusCode: StatusCodes.Status400BadRequest);
        }

        if (everywhere && http.User.AdminId() is { } adminId)
        {
            await AdminSessions.RevokeAllAsync(db, adminId, http.RequestAborted);
        }
        string? providerLogout = null;
        if (!everywhere && http.User.FindFirst(AdminClaims.SessionId)?.Value is { } sessionId)
        {
            var session = await db.AdminSessions.AsNoTracking().FirstOrDefaultAsync(s => s.Id == sessionId, http.RequestAborted);
            await AdminSessions.RevokeAsync(db, sessionId, http.RequestAborted);
            providerLogout = session is null ? null : await ProviderLogoutAsync(http, session);
        }

        AuditLog.Add(db, http, http.User.AuditActor(), "admin.signout", everywhere ? "everywhere" : providerLogout is null ? null : "and at the provider");
        await db.SaveChangesAsync(http.RequestAborted);
        AuthCookies.Delete(http, AuthCookies.Session);
        AutoSignIn.SignedOut(http);
        if (providerLogout is not null)
        {
            await NavigationPage.WriteAsync(http, providerLogout, "Signed out of Rigging. Signing you out at your provider too.");
            return Results.Empty;
        }

        return Results.Redirect(SignInPaths.SignIn);
    }

    /// <summary>The provider's logout address for this session, or null when there's none to go to.</summary>
    private static async Task<string?> ProviderLogoutAsync(HttpContext http, AdminSession session)
    {
        var services = http.RequestServices;
        var settings = services.GetRequiredService<SignInSettings>();
        var publicUrl = services.GetRequiredService<PublicUrl>();
        if (!session.Method.StartsWith("oidc:", StringComparison.Ordinal) || !publicUrl.IsConfigured ||
            settings.Provider(session.Method["oidc:".Length..]) is not { Enabled: true, SignOutAtProvider: true } provider ||
            // A provider id pointed at another issuer since: its token and identity never go to the new one.
            session.ProviderIssuer != provider.Issuer)
        {
            return null;
        }

        try
        {
            var options = services.GetRequiredService<IOptionsMonitor<OpenIdConnectOptions>>().Get(provider.Scheme);
            var configuration = await options.ConfigurationManager!.GetConfigurationAsync(http.RequestAborted);
            if (!Uri.TryCreate(configuration.EndSessionEndpoint, UriKind.Absolute, out var endSession) || endSession.Scheme != Uri.UriSchemeHttps)
            {
                return null;
            }

            var query = new Dictionary<string, string?>
            {
                ["client_id"] = provider.ClientId,
                ["post_logout_redirect_uri"] = publicUrl.For(SignInPaths.SignIn).AbsoluteUri,
            };
            if (session.IdTokenProtected is { } stored)
            {
                query["id_token_hint"] = services.GetRequiredService<IDataProtectionProvider>()
                    .CreateProtector(ExternalSignIn.IdTokenPurpose).Unprotect(stored);
            }

            return Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(endSession.AbsoluteUri, query);
        }
        catch (Exception e) when (e is InvalidOperationException or HttpRequestException or CryptographicException or IOException)
        {
            // The provider can't be reached (or the hint can't be read): Rigging's own sign-out still happened.
            return null;
        }
    }
}
