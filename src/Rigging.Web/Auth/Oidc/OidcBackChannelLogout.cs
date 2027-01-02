using System.Buffers.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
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
    public const string Path = "/signin/oidc/{provider}/backchannel";

    public const string BackChannelEvent = "http://schemas.openid.net/event/backchannel-logout";

    private const string Policy = "oidc-logout";

    private static readonly TimeSpan MaxAge = TimeSpan.FromMinutes(5);

    private static readonly TimeSpan Skew = TimeSpan.FromMinutes(1);

    public static string PathFor(string provider) => $"/signin/oidc/{provider}/backchannel";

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
            var token = await ReadTokenAsync(http.Request, ct);
            var request = await ValidateAsync(found, options.Get(found.Scheme), token, time.GetUtcNow(), ct);
            // Remembered per provider (so per issuer), so one can't block another's logout.
            if (request is null || !consumed.TryConsume($"logout:{found.Id}:{request.Jti}"))
            {
                return Results.BadRequest();
            }

            await SignOutAsync(db, http, found, request, time.GetUtcNow(), ct);
            return Results.Ok();
        }).AllowAnonymous().DisableAntiforgery().RequireRateLimiting(Policy);

    // Bounded as it's read: a chunked request says nothing about its length.
    private static async Task<string> ReadTokenAsync(HttpRequest request, CancellationToken ct)
    {
        if (request.ContentType?.StartsWith("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase) != true)
        {
            return string.Empty;
        }

        try
        {
            using var reader = new FormReader(request.Body) { ValueCountLimit = 4, KeyLengthLimit = 64, ValueLengthLimit = 32_768 };
            return (await reader.ReadFormAsync(ct)).GetValueOrDefault("logout_token").ToString();
        }
        catch (InvalidDataException)
        {
            return string.Empty;
        }
    }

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
            return Check(payload.RootElement, provider.ClientId!, provider.TrustedAudiences, now);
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
        // exp and iat are checked with the logout token's own rules.
        parameters.ValidateLifetime = false;
        parameters.RequireExpirationTime = false;
        return await handler.ValidateTokenAsync(token, parameters);
    }

    /// <summary>
    /// The claim checks of the specification's §2.6, after the signature, issuer and that <c>aud</c> names Rigging. Any
    /// other audience has to be one the provider's settings trust, as for an ID token (OwnWaters sign-in profile §2.6).
    /// </summary>
    internal static LogoutRequest? Check(JsonElement claims, string clientId, IReadOnlyList<string> trustedAudiences, DateTimeOffset now)
    {
        static string? Text(JsonElement claims, string name) =>
            claims.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String && value.GetString() is { Length: > 0 } text ? text : null;
        static DateTimeOffset? Time(JsonElement claims, string name) =>
            claims.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.Number && value.TryGetInt64(out var seconds) &&
            seconds is > 0 and < 253402300800 ? DateTimeOffset.FromUnixTimeSeconds(seconds) : null;

        var bad =
            (claims.TryGetProperty("aud", out var aud) && aud.ValueKind == JsonValueKind.Array && aud.EnumerateArray().Any(a =>
                a.ValueKind != JsonValueKind.String || (a.GetString() != clientId && !trustedAudiences.Contains(a.GetString(), StringComparer.Ordinal)))) ||
            (claims.TryGetProperty("azp", out _) && Text(claims, "azp") != clientId) ||
            Time(claims, "iat") is not { } issued || issued > now + Skew || issued < now - MaxAge ||
            Time(claims, "exp") is not { } expires || expires < now - Skew ||
            // With a nonce it would be an ID token.
            claims.TryGetProperty("nonce", out _) ||
            !claims.TryGetProperty("events", out var events) || events.ValueKind != JsonValueKind.Object ||
            !events.TryGetProperty(BackChannelEvent, out var logout) || logout.ValueKind != JsonValueKind.Object;
        var jti = Text(claims, "jti");
        var sid = Text(claims, "sid");
        var sub = Text(claims, "sub");
        return bad || jti is not { Length: <= 500 } || (sid is null && sub is null) ? null : new LogoutRequest(sid, sub, jti);
    }

    /// <summary>
    /// docs/design-signin.md section 6: end the (issuer, sid) sessions, or all of (issuer, sub) without a sid, and pause the
    /// admin (API tokens and other sessions) until a later sign-in. A sub is also remembered, so a sign-in under way can't
    /// finish.
    /// </summary>
    private static async Task SignOutAsync(
        RiggingDb db, HttpContext http, SignInProvider provider, LogoutRequest request, DateTimeOffset now, CancellationToken ct)
    {
        var issuer = provider.Issuer!;
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var admins = new HashSet<int>();
        if (request.Sub is { } sub)
        {
            await IdentityRevocations.RecordAsync(db, provider.Id, issuer, sub, RevocationKinds.Logout, now, ct);
            admins.UnionWith(await db.AdminLinks.AsNoTracking().Where(l => l.Provider == provider.Id && l.Issuer == issuer && l.Subject == sub)
                .Select(l => l.AdminId).ToListAsync(ct));
        }

        var ended = 0;
        if (request.Sid is { } sid)
        {
            var method = provider.Method;
            var sessions = db.AdminSessions.Where(s => s.Method == method && s.ProviderIssuer == issuer && s.ProviderSid == sid && s.RevokedAt == null);
            admins.UnionWith(await sessions.Select(s => s.AdminId).ToListAsync(ct));
            ended = await sessions.ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), ct);
        }

        foreach (var id in admins)
        {
            await db.Admins.Where(a => a.Id == id).ExecuteUpdateAsync(
                s => s.SetProperty(a => a.AuthorizedUntil, (DateTimeOffset?)null).SetProperty(a => a.DeauthorizedAt, now), ct);
            if (request.Sid is null)
            {
                ended += await AdminSessions.RevokeAllAsync(db, id, ct);
            }
        }

        AuditLog.Add(db, http, AuditLog.System, "admin.signout.provider", $"{provider.Id}: {ended} session(s) ended by back-channel logout");
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
    }
}
