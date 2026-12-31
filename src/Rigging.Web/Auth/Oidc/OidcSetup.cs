using System.Collections.Concurrent;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Rigging.Web.Audit;
using Rigging.Web.Hosting;

namespace Rigging.Web.Auth;

/// <summary>
/// Sign-in through OIDC providers (docs/design-signin.md §7, R2): one ASP.NET OpenIdConnect scheme per enabled provider
/// (set up in Settings, <see cref="SignInProviderStore"/>), started at <c>GET /signin/oidc/&lt;id&gt;</c> and coming back to
/// <c>/signin/oidc/&lt;id&gt;/callback</c>. Authorization code flow with PKCE S256, <c>response_mode=query</c> (a top-level
/// GET, so a gate's Lax cookie is sent), and Lax, 10-minute correlation and nonce cookies (<c>__Host-</c> over https).
/// </summary>
internal static partial class OidcSetup
{
    public const string ChallengePath = "/signin/oidc/{provider}";

    /// <summary>Sign-in attempts one address may start per minute: each can cost a token request and an audit entry.</summary>
    public const int AttemptsPerMinute = 20;

    private const string ChallengePolicy = "oidc-challenge";

    public static void AddRiggingOidc(this IServiceCollection services)
    {
        services.TryAddSingleton<OidcBackchannel>();
        services.TryAddSingleton<ConsumedStates>();
        services.TryAddSingleton<OidcKeyNotes>();
        services.AddScoped<OidcEvents>();
        services.AddScoped<AccountLinker>();
        services.AddRateLimiter(limiter => limiter.AddPolicy(ChallengePolicy, http => RateLimitPartition.GetFixedWindowLimiter(
            "oidc:" + ClientAddress.Key(http.Connection.RemoteIpAddress),
            _ => new FixedWindowRateLimiterOptions { PermitLimit = AttemptsPerMinute, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 })));
        services.AddRateLimiter(OidcBackChannelLogout.AddLimit);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<OpenIdConnectOptions>, OpenIdConnectPostConfigureOptions>());
        services.AddSingleton<IConfigureOptions<OpenIdConnectOptions>, OidcOptionsSetup>();
        // One scheme per enabled provider, added and removed by the store as providers change.
        services.AddSingleton<SignInProviderStore>();
    }

    /// <summary><c>GET /signin/oidc/&lt;id&gt;?returnUrl=</c> starts a sign-in with that provider; anyone may open it.</summary>
    public static void MapRiggingOidc(this IEndpointRouteBuilder app)
    {
        OidcBackChannelLogout.Map(app);
        app.MapGet(ChallengePath, async (string provider, string? returnUrl, string? link, string? confirm, StepUp stepUp, HttpContext http, SignInSettings settings, Data.RiggingDb db, TimeProvider time, ILoggerFactory loggers, Microsoft.AspNetCore.DataProtection.IDataProtectionProvider protection) =>
        {
            if (settings.Provider(provider) is not { Enabled: true } found)
            {
                return Results.NotFound();
            }

            // "Confirm it's you", in a small window opened for one confirm by this session (StepUp).
            var window = confirm is null ? null : stepUp.Window(confirm, http.User.FindFirst(AdminClaims.SessionId)?.Value);
            if (confirm is not null && window is null)
            {
                await ConfirmDonePage.WriteAsync(http, confirmed: false);
                return Results.Empty;
            }

            var sso = await SsoSwitch.ReadAsync(db, http.RequestAborted);
            if (sso.Off)
            {
                if (window is not null)
                {
                    window.Answer(false);
                    await ConfirmDonePage.WriteAsync(http, confirmed: false);
                    return Results.Empty;
                }

                return Results.Redirect(SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Off);
            }

            // Carried in the encrypted state: where to go afterwards, when the attempt started and the SSO generation
            // then, so anything that takes access away meanwhile wins (ExternalSignIn).
            var properties = new AuthenticationProperties();
            properties.Items[OidcEvents.ReturnUrlItem] = SignInPaths.LocalOrHome(returnUrl);
            properties.Items[OidcEvents.StartedItem] = time.GetUtcNow().UtcTicks.ToString(System.Globalization.CultureInfo.InvariantCulture);
            properties.Items[OidcEvents.GenerationItem] = sso.Generation.ToString(System.Globalization.CultureInfo.InvariantCulture);
            properties.Items[OidcEvents.AttemptItem] = System.Buffers.Text.Base64Url.EncodeToString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
            if (link is not null)
            {
                var session = http.User.FindFirst(AdminClaims.SessionId)?.Value;
                if (!AccountLinker.IntentMatches(protection, link, session))
                {
                    return Results.Redirect("/account?result=expired");
                }

                properties.Items[OidcEvents.LinkItem] = session;
            }
            else if (window is not null)
            {
                properties.Items[OidcEvents.StepUpItem] = window.SessionId;
                properties.Items[OidcEvents.WindowItem] = window.Id;
            }
            try
            {
                await http.ChallengeAsync(found.Scheme, properties);
                return Results.Empty;
            }
            catch (Exception e) when (e is InvalidOperationException or HttpRequestException || (e is OperationCanceledException && !http.RequestAborted.IsCancellationRequested))
            {
                // Its discovery document couldn't be read: the provider is down, or the settings point at the wrong place.
                LogUnreachable(loggers.CreateLogger(typeof(OidcSetup)), found.Id, e);
                AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"{found.Id}: the provider couldn't be reached");
                await db.SaveChangesAsync(http.RequestAborted);
                if (window is not null)
                {
                    window.Answer(false);
                    await ConfirmDonePage.WriteAsync(http, confirmed: false);
                    return Results.Empty;
                }

                return Results.Redirect(SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Failed);
            }
        }).AllowAnonymous().RequireRateLimiting(ChallengePolicy);
    }

    [LoggerMessage(LogLevel.Warning, "Sign-in provider {Provider} couldn't be reached")]
    private static partial void LogUnreachable(ILogger logger, string provider, Exception exception);

    /// <summary>Configures each provider's OpenIdConnect options from its settings.</summary>
    private sealed class OidcOptionsSetup(SignInSettings settings, OidcBackchannel backchannel, PublicUrl publicUrl, OidcKeyNotes keyNotes)
        : IConfigureNamedOptions<OpenIdConnectOptions>
    {
        public void Configure(OpenIdConnectOptions options) => Configure(Options.DefaultName, options);

        public void Configure(string? name, OpenIdConnectOptions options)
        {
            if (settings.Providers.Values.FirstOrDefault(p => p.Scheme == name) is not { } provider)
            {
                return;
            }

            options.MetadataAddress = provider.MetadataAddress;
            options.RequireHttpsMetadata = true;
            options.ClientId = provider.ClientId;
            options.ResponseType = OpenIdConnectResponseType.Code;
            options.ResponseMode = OpenIdConnectResponseMode.Query;
            options.UsePkce = true;
            options.CallbackPath = provider.CallbackPath;
            // RP logout is SignOutEndpoints' (and back-channel logout gets its own endpoint), so the handler serves no
            // /signout-oidc or /signout-callback-oidc of its own.
            options.RemoteSignOutPath = PathString.Empty;
            options.SignedOutCallbackPath = PathString.Empty;
            options.SaveTokens = false;
            options.GetClaimsFromUserInfoEndpoint = false;
            options.MapInboundClaims = false;
            options.Scope.Clear();
            foreach (var scope in provider.Scopes.Append("openid").Distinct(StringComparer.Ordinal))
            {
                options.Scope.Add(scope);
            }

            // Sign-in finishes in OidcEvents, never through the handler's own cookie sign-in.
            options.SignInScheme = AdminSessionHandler.SchemeName;
            options.EventsType = typeof(OidcEvents);
            options.BackchannelHttpHandler = backchannel.Handler;
            options.BackchannelTimeout = OidcBackchannel.Timeout;
            // An unknown kid refetches the keys at most once a minute.
            options.RefreshInterval = TimeSpan.FromMinutes(1);
            options.RemoteAuthenticationTimeout = TimeSpan.FromMinutes(10);
            // No pushed authorization requests: the handler would send them with only ClientSecret, which Rigging never
            // sets (its client authentication is ClientCredentials, at the token endpoint).
            options.PushedAuthorizationBehavior = PushedAuthorizationBehavior.Disable;
            options.TokenValidationParameters = new TokenValidationParameters
            {
                ValidIssuer = provider.Issuer,
                ValidAudience = provider.ClientId,
                ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                ClockSkew = IdTokenRules.Skew,
                RequireSignedTokens = true,
                NameClaimType = "preferred_username",
                // Key pins: the handler hands this the key that verified the signature, so an unpinned key never passes.
                // No key at all (no signature) never passes either, pins or not.
                ValidateIssuerSigningKey = true,
                IssuerSigningKeyValidator = (key, _, _) => key is not null && (KeyPins.Allows(provider.PinnedKeys, key) || keyNotes.Refuse(provider, key)),
            };

            // Lax, so the cookies come back with the provider's top-level redirect; __Host- (Secure, Path=/) over https.
            var https = publicUrl.Base?.Scheme == Uri.UriSchemeHttps;
            foreach (var cookie in new[] { options.CorrelationCookie, options.NonceCookie })
            {
                cookie.SameSite = SameSiteMode.Lax;
                cookie.HttpOnly = true;
                cookie.Path = "/";
                cookie.SecurePolicy = https ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
                cookie.Expiration = TimeSpan.FromMinutes(10);
            }

            options.CorrelationCookie.Name = (https ? "__Host-" : string.Empty) + "rigging-oidc-c.";
            options.NonceCookie.Name = (https ? "__Host-" : string.Empty) + "rigging-oidc-n.";
        }
    }
}

/// <summary>
/// Keys a provider's JWKS lists, or signed with, that aren't pinned: logged and shown on Settings, so a pre-announced next
/// key can be pinned before it starts signing, and a key that already signs (a refused sign-in) can be pinned at all
/// (docs/design-signin.md §7). Read at sign-in and whenever Settings opens; kept in memory.
/// </summary>
internal sealed partial class OidcKeyNotes(ILogger<OidcKeyNotes> logger, OidcBackchannel backchannel, TimeProvider time)
{
    /// <summary>How often Settings may read a provider's keys afresh.</summary>
    public static readonly TimeSpan FreshReadInterval = TimeSpan.FromMinutes(1);

    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, bool>> _unpinned = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastFreshRead = new(StringComparer.Ordinal);

    /// <summary>Forgets what was seen for a provider that changed.</summary>
    public void Forget(string provider)
    {
        _unpinned.TryRemove(provider, out _);
        _lastFreshRead.TryRemove(provider, out _);
    }

    /// <summary>Unpinned key thumbprints seen per provider id.</summary>
    public IReadOnlyDictionary<string, IReadOnlyList<string>> Unpinned =>
        _unpinned.ToDictionary(p => p.Key, p => (IReadOnlyList<string>)[.. p.Value.Keys.Order(StringComparer.Ordinal)], StringComparer.Ordinal);

    public async Task NoteAsync(SignInProvider provider, OpenIdConnectOptions options, CancellationToken ct)
    {
        if (provider.PinnedKeys.Count == 0 || options.ConfigurationManager is null)
        {
            return;
        }

        Note(provider, (await options.ConfigurationManager.GetConfigurationAsync(ct)).SigningKeys);
    }

    private void Note(SignInProvider provider, IEnumerable<SecurityKey> keys)
    {
        foreach (var key in keys)
        {
            if (KeyPins.Thumbprint(key) is { } thumbprint && !provider.PinnedKeys.Contains(thumbprint, StringComparer.Ordinal) &&
                _unpinned.GetOrAdd(provider.Id, _ => new(StringComparer.Ordinal)).TryAdd(thumbprint, true))
            {
                LogUnpinned(logger, provider.Id, thumbprint);
            }
        }
    }

    /// <summary>Every provider with pins, its keys read again (Settings calls this); one that can't be reached is skipped.</summary>
    public async Task NoteAllAsync(SignInSettings settings, CancellationToken ct)
    {
        foreach (var provider in settings.Providers.Values.Where(p => p.Enabled && p.PinnedKeys.Count > 0 && p.MetadataAddress is not null))
        {
            // The keys as they are now, not as the handler cached them at the last sign-in; at most once a minute each.
            var now = time.GetUtcNow();
            if (_lastFreshRead.TryGetValue(provider.Id, out var last) && now - last < FreshReadInterval)
            {
                continue;
            }

            _lastFreshRead[provider.Id] = now;
            try
            {
                using var client = new HttpClient(backchannel.Handler, disposeHandler: false) { Timeout = OidcBackchannel.Timeout };
                var configuration = await OpenIdConnectConfigurationRetriever.GetAsync(
                    provider.MetadataAddress, new Microsoft.IdentityModel.Protocols.HttpDocumentRetriever(client) { RequireHttps = true }, ct);
                // Only the provider's own document: the same issuer the sign-in checks.
                if (configuration.Issuer == provider.Issuer)
                {
                    Note(provider, configuration.SigningKeys);
                }
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                // Best effort, for display: Settings still opens whatever the provider answered (or didn't, in time).
                // The sign-in itself reports an unreachable or broken provider.
            }
        }
    }

    /// <summary>The pin check's refusal: notes the key that verified a token but isn't pinned, and refuses it.</summary>
    public bool Refuse(SignInProvider provider, SecurityKey key)
    {
        if (KeyPins.Thumbprint(key) is { } thumbprint)
        {
            _unpinned.GetOrAdd(provider.Id, _ => new(StringComparer.Ordinal)).TryAdd(thumbprint, true);
            LogRefused(logger, provider.Id, thumbprint);
        }

        return false;
    }

    [LoggerMessage(LogLevel.Warning, "Sign-in provider {Provider} signed an ID token with a key that isn't pinned: {Thumbprint}. Its sign-ins are refused until the key is pinned.")]
    private static partial void LogRefused(ILogger logger, string provider, string thumbprint);

    [LoggerMessage(LogLevel.Warning, "Sign-in provider {Provider} lists a signing key that isn't pinned: {Thumbprint}. Pin it before it starts signing.")]
    private static partial void LogUnpinned(ILogger logger, string provider, string thumbprint);
}
