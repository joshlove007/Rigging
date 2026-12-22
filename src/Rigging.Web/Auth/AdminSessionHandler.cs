using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// Checks the session cookie against <see cref="AdminSession"/> on every request. A missing, revoked or expired session,
/// or a disabled admin, means not signed in. Pages then go to the sign-in page; API calls get 401.
/// </summary>
internal sealed class AdminSessionHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder, RiggingDb db)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "RiggingSession";

    // Paths that are called by programs, not people: they get a plain 401 instead of a redirect.
    private static readonly string[] ProgramPaths = ["/api", "/agent", "/mcp", "/_blazor", "/openapi", "/.well-known"];

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        // Tokens are 43 characters; anything far off isn't one of ours.
        if (AuthCookies.Read(Request, AuthCookies.Session) is not { Length: > 0 and <= 128 } token)
        {
            return AuthenticateResult.NoResult();
        }

        if (await AdminSessions.ValidateAsync(db, AdminSessions.HashToken(token), slide: true, Context.RequestAborted) is not { } found)
        {
            AuthCookies.Delete(Context, AuthCookies.Session);
            return AuthenticateResult.NoResult();
        }

        var principal = AdminClaims.Principal(found.Admin.Id, found.Admin.UserName, found.Session.Id, Scheme.Name);
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (IsPageRequest(Request))
        {
            Response.Redirect(SignInPaths.SignInFor(Request.PathBase + Request.Path + Request.QueryString));
        }
        else
        {
            Response.StatusCode = StatusCodes.Status401Unauthorized;
        }

        return Task.CompletedTask;
    }

    private static bool IsPageRequest(HttpRequest request) =>
        (HttpMethods.IsGet(request.Method) || HttpMethods.IsHead(request.Method)) &&
        !ProgramPaths.Any(prefix => request.Path.StartsWithSegments(prefix, StringComparison.OrdinalIgnoreCase));
}
