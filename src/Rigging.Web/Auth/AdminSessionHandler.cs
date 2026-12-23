using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// Checks the session cookie against <see cref="AdminSession"/> on every request. A missing, revoked or expired session,
/// or a disabled admin, means not signed in, and so does an external admin past its authorization deadline, or a local
/// (break-glass) admin's session used from outside <c>LocalNetworks</c>. Pages then go to the sign-in page; API calls get
/// 401. A live page's connection comes through here too, so its address is checked when it connects.
/// </summary>
internal sealed class AdminSessionHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, RiggingDb db, SignInSettings settings)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "RiggingSession";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // Tokens are 43 characters; anything far off isn't one of ours.
        if (AuthCookies.Read(Request, AuthCookies.Session) is not { Length: > 0 and <= 128 } token)
        {
            return AuthenticateResult.NoResult();
        }

        if (await AdminSessions.ValidateAsync(db, AdminSessions.HashToken(token), slide: false, Context.RequestAborted) is not { } found)
        {
            AuthCookies.Delete(Context, AuthCookies.Session);
            return AuthenticateResult.NoResult();
        }

        // The cookie stays: the same session works again from the local network. Checked before the expiry slides, so a
        // copied cookie used from outside can't keep the session alive.
        if (!found.External && !LocalAccess.Allows(Context, settings))
        {
            return AuthenticateResult.NoResult();
        }

        await AdminSessions.SlideAsync(db, found, Context.RequestAborted);

        var principal = AdminClaims.Principal(found.Admin.Id, found.Admin.UserName, found.Session.Id, Scheme.Name, breakGlass: !found.External);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (PageRequests.IsPage(Request))
        {
            Response.Redirect(SignInPaths.SignInFor(Request.PathBase + Request.Path + Request.QueryString));
        }
        else
        {
            Response.StatusCode = StatusCodes.Status401Unauthorized;
        }

        return Task.CompletedTask;
    }
}
