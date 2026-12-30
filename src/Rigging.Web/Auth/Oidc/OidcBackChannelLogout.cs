using System.Buffers.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>Who a valid logout token signs out: a provider session (<see cref="Sid"/>), else every session of <see cref="Sub"/>.</summary>
internal sealed record LogoutRequest(string? Sid, string? Sub, string Jti);

/// <summary>
/// OpenID Connect Back-Channel Logout, copied from HomePort (Auth/Oidc/OidcLogoutToken): the provider posts a signed
/// <c>logout_token</c> to <c>/signin/oidc/&lt;id&gt;/backchannel-logout</c>.
/// </summary>
internal static class OidcBackChannelLogout
{
    public const string Path = "/signin/oidc/{provider}/backchannel-logout";

    public const string BackChannelEvent = "http://schemas.openid.net/event/backchannel-logout";

    private const string Policy = "oidc-logout";

    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan Skew = TimeSpan.FromMinutes(2);

    public static string PathFor(string provider) => $"/signin/oidc/{provider}/backchannel-logout";

    public static void AddLimit(RateLimiterOptions limiter) => limiter.AddPolicy(Policy, http => RateLimitPartition.GetFixedWindowLimiter(
        "oidc-logout:" + ClientAddress.Key(http.Connection.RemoteIpAddress),
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 120, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));

    public static void Map(IEndpointRouteBuilder app) =>
        app.MapPost(Path, async (string provider, HttpContext http, SignInSettings settings, IOptionsMonitor<OpenIdConnectOptions> options,
            ConsumedStates consumed, RiggingDb db, TimeProvider time) =>
        {
            http.Response.Headers.CacheControl = "no-store";
            if (settings.Provider(provider) is not { Enabled: true, BackChannelLogout: true } found)
            {
                return Results.NotFound();
            }

            var ct = http.RequestAborted;
            var token = http.Request.HasFormContentType && http.Request.ContentLength is <= 32_768
                ? (await http.Request.ReadFormAsync(ct))["logout_token"].ToString()
                : string.Empty;
            var request = await ValidateAsync(found, options.Get(found.Scheme), token, time.GetUtcNow(), ct);
            if (request is null || !consumed.TryConsume($"logout:{found.Id}:{request.Jti}"))
            {
                return Results.BadRequest();
            }

            await SignOutAsync(db, http, found, request, time.GetUtcNow(), ct);
            return Results.Ok();
        }).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(Policy);

    private static async Task<LogoutRequest?> ValidateAsync(
        SignInProvider provider, OpenIdConnectOptions options, string logoutToken, DateTimeOffset now, CancellationToken ct)
    {
        // Anyone can post here: a token that doesn't even claim to be from this provider for Rigging is turned away
        // before any signature work (or reading the provider's keys again).
        var handler = new JsonWebTokenHandler();
        if (logoutToken.Length == 0 || !handler.CanReadToken(logoutToken) || options.ConfigurationManager is not { } manager)
        {
            return null;
        }

        try
        {
            var claimed = new JsonWebToken(logoutToken);
            if (claimed.Issuer != provider.Issuer || !claimed.Audiences.Contains(provider.ClientId, StringComparer.Ordinal))
            {
                return null;
            }

            var result = await ValidateSignatureAsync(handler, options, logoutToken, ct);
            if (result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                manager.RequestRefresh();
                result = await ValidateSignatureAsync(handler, options, logoutToken, ct);
            }

            if (!result.IsValid || result.SecurityToken is not JsonWebToken token)
            {
                return null;
            }

            using var payload = JsonDocument.Parse(Base64Url.DecodeFromChars(token.EncodedPayload));
            return Check(payload.RootElement, provider.ClientId!, now);
        }
        catch (Exception e) when (e is ArgumentException or SecurityTokenException or JsonException or InvalidOperationException or HttpRequestException or IOException)
        {
            return null;
        }
    }

    private static async Task<TokenValidationResult> ValidateSignatureAsync(
        JsonWebTokenHandler handler, OpenIdConnectOptions options, string token, CancellationToken ct)
    {
        var configuration = await options.ConfigurationManager!.GetConfigurationAsync(ct);
        var parameters = options.TokenValidationParameters.Clone();
        parameters.IssuerSigningKeys = configuration.SigningKeys;
        // A logout token needn't expire; its age is checked from iat.
        parameters.ValidateLifetime = false;
        parameters.RequireExpirationTime = false;
        return await handler.ValidateTokenAsync(token, parameters);
    }

    /// <summary>The claim checks of the specification's §2.6, after the signature, issuer and audience.</summary>
    internal static LogoutRequest? Check(JsonElement claims, string clientId, DateTimeOffset now)
    {
        static string? Text(JsonElement claims, string name) =>
            claims.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text ? text : null;
        static DateTimeOffset? Time(JsonElement claims, string name) =>
            claims.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var seconds) &&
            seconds is > 0 and < 253402300800 ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;

        var bad =
            (claims.TryGetProperty("azp", out _) && Text(claims, "azp") != clientId) ||
            Time(claims, "iat") is not { } issued || issued > now + Skew || issued < now - MaxAge - Skew ||
            (claims.TryGetProperty("exp", out _) && (Time(claims, "exp") is not { } expires || expires < now - Skew)) ||
            // With a nonce it would be an ID token.
            claims.TryGetProperty("nonce", out _) ||
            !claims.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Object ||
            !events.TryGetProperty(BackChannelEvent, out var logout) || logout.ValueKind != JsonValueKind.Object;
        var jti = Text(claims, "jti");
        var sid = Text(claims, "sid");
        var sub = Text(claims, "sub");
        return bad || jti is not { Length: <= 500 } || (sid is null && sub is null) ? null : new LogoutRequest(sid, sub, jti);
    }

    private static async Task SignOutAsync(
        RiggingDb db, HttpContext http, SignInProvider provider, LogoutRequest request, DateTimeOffset now, CancellationToken ct)
    {
        int ended;
        if (request.Sid is { } sid)
        {
            var method = provider.Method;
            var issuer = provider.Issuer;
            ended = await db.AdminSessions.Where(s => s.Method == method && s.ProviderIssuer == issuer && s.ProviderSid == sid && s.RevokedAt == null)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), ct);
        }
        else
        {
            // Entra's links are by object id, not sub; it has no back-channel logout.
            await using var transaction = await db.Database.BeginTransactionAsync(ct);
            await IdentityRevocations.RecordAsync(db, provider.Id, provider.Issuer!, request.Sub!, RevocationKinds.Logout, now, ct);
            var link = await db.AdminLinks.AsNoTracking()
                .FirstOrDefaultAsync(l => l.Provider == provider.Id && l.Issuer == provider.Issuer && l.Subject == request.Sub, ct);
            ended = 0;
            if (link is not null)
            {
                await db.Admins.Where(a => a.Id == link.AdminId).ExecuteUpdateAsync(s => s.SetProperty(a => a.AuthorizedUntil, (DateTimeOffset?)null), ct);
                ended = await AdminSessions.RevokeAllAsync(db, link.AdminId, ct);
            }

            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }

        AuditLog.Add(db, http, AuditLog.System, "admin.signout.provider", $"{provider.Id}: {ended} session(s) ended by back-channel logout");
        await db.SaveChangesAsync(ct);
    }
}
