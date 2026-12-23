using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;
using Rigging.Web.Audit;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

namespace Rigging.Web.Api;

/// <summary>
/// <c>Authorization: Bearer rg_...</c> on <c>/api</c>, <c>/mcp</c> and <c>/openapi</c> only (<see cref="ApiAuth.Paths"/>).
/// Refused tokens count against the client (<see cref="ApiTokenThrottle"/>); a refusal is logged with its reason and,
/// only when the token is one of ours, its prefix. The token is never logged.
/// </summary>
internal sealed partial class ApiTokenHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    RiggingDb db,
    ApiTokenThrottle throttle,
    TimeProvider time,
    SignInSettings settings)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "RiggingToken";

    private const string ThrottledKey = "Rigging.ApiTokenThrottled";
    private const string RefusedKey = "Rigging.ApiTokenRefused";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!ApiAuth.IsApiPath(Request.Path) ||
            !AuthenticationHeaderValue.TryParse(Request.Headers.Authorization, out var header) ||
            !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase))
        {
            return AuthenticateResult.NoResult();
        }

        var client = ClientAddress.Key(Context.Connection.RemoteIpAddress);
        var (blocked, firstRefusal) = throttle.Check(client);
        if (blocked)
        {
            Context.Items[ThrottledKey] = true;
            if (firstRefusal && throttle.BlockedUntil(client) is { } until)
            {
                // Once per address and window, keyed by the address only: the bearer value never goes anywhere.
                AuditLog.Add(db, Context, AuditLog.System, "apitoken.throttled", string.Create(CultureInfo.InvariantCulture,
                    $"{client}: every token refused until {until.UtcDateTime:yyyy-MM-dd HH:mm} UTC after {ApiTokenThrottle.Limit} refused tokens"));
                await db.SaveChangesAsync(Context.RequestAborted);
            }

            return AuthenticateResult.Fail("Too many refused tokens from this client.");
        }

        var now = time.GetUtcNow();
        var (valid, reason, prefix) = await ApiTokens.ValidateAsync(
            db, header.Parameter, Context.Connection.RemoteIpAddress, ClientAddress.IsVerified(Context), settings, now, Context.RequestAborted);
        if (valid is null)
        {
            // A real token whose admin is only paused (an external admin between renewals, a break-glass token outside
            // the local networks) is routine, not guessing: it never counts towards blocking the address.
            var paused = reason is "admin-not-authorized" or "outside-local-networks";
            if (!paused)
            {
                throttle.Fail(client);
            }

            LogRefused(Logger, reason, prefix ?? "-", client);
            // Only the shape decides the sentence; unknown, revoked, expired and disabled all read the same.
            Context.Items[RefusedKey] = reason == "malformed" ? ApiError.NotAToken : ApiError.TokenRefused;
            if (prefix is not null && (!paused || throttle.FirstPausedRefusal(prefix + "\n" + reason)))
            {
                // A real token that's revoked, expired, used from an address outside its limit, or whose admin is
                // disabled: worth a line in the audit trail.
                AuditLog.Add(db, Context, $"token {prefix}", "apitoken.refused", reason);
                await db.SaveChangesAsync(Context.RequestAborted);
            }

            return AuthenticateResult.Fail("The API token was refused.");
        }

        await ApiTokens.TouchAsync(db, valid.Token, Context.Connection.RemoteIpAddress?.ToString(), now, Context.RequestAborted);
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, valid.Admin.Id.ToString(CultureInfo.InvariantCulture)),
            new(ClaimTypes.Name, valid.Admin.UserName),
            new(ApiAuth.TokenIdClaim, valid.Token.Id.ToString(CultureInfo.InvariantCulture)),
            new(ApiAuth.TokenNameClaim, valid.Token.Name),
        };
        claims.AddRange(ApiTokens.ScopeList(valid.Token.Scopes).Select(s => new Claim(ApiAuth.ScopeClaim, s)));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }

    protected override Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.Headers.WWWAuthenticate = "Bearer";
        var error = Context.Items.ContainsKey(ThrottledKey) ? ApiError.Throttled
            : Context.Items[RefusedKey] as ApiError ?? ApiError.AuthRequired;
        return ApiProblems.WriteAsync(Context, error);
    }

    protected override Task HandleForbiddenAsync(AuthenticationProperties properties) =>
        ApiProblems.WriteAsync(Context, ApiError.Scope);

    [LoggerMessage(LogLevel.Information, "API token refused ({Reason}), prefix {Prefix}, client {Client}")]
    private static partial void LogRefused(ILogger logger, string reason, string prefix, string client);
}
