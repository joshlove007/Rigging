using System.Buffers.Text;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Rigging.Web.Audit;

namespace Rigging.Web.Auth;

/// <summary>
/// What Rigging does at each step of an OIDC sign-in (docs/design-signin.md §7), on top of ASP.NET's OpenIdConnect
/// handler (code flow, PKCE S256, <c>state</c>, <c>nonce</c>, signature and lifetime checks): asks SHIP for MFA, refuses a
/// <c>state</c> seen before, redeems the code with the provider's client authentication, applies the profile's ID token
/// rules and Entra's tenant check (key pins are the handler's signing key check, see OidcSetup), and then finishes the sign-in itself (<see cref="ExternalSignIn"/>) instead
/// of the handler's cookie sign-in. Every failure is audited and lands on the sign-in page with one plain sentence.
/// </summary>
internal sealed partial class OidcEvents(
    SignInSettings settings,
    ExternalSignIn externalSignIn,
    ConsumedStates consumedStates,
    OidcKeyNotes keyNotes,
    Data.RiggingDb db,
    TimeProvider time,
    Hosting.PublicUrl publicUrl,
    Microsoft.AspNetCore.DataProtection.IDataProtectionProvider protection,
    Profiles.AvatarHttp avatars,
    AccountLinker linker,
    StepUp stepUp,
    ILogger<OidcEvents> logger) : OpenIdConnectEvents
{
    public const string ReturnUrlItem = "rigging.returnUrl";
    public const string StartedItem = "rigging.started";
    public const string GenerationItem = "rigging.generation";
    public const string AttemptItem = "rigging.attempt";
    public const string LinkItem = "rigging.link";
    public const string StepUpItem = "rigging.stepup";
    public const string WindowItem = "rigging.window";

    private const int MaxTokenResponseBytes = 256 * 1024;

    public override Task RedirectToIdentityProvider(RedirectContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        // SHIP (and any provider with an acr value configured) is asked for a second factor up front.
        if (ProviderOf(context.Scheme.Name)?.TwoFactorAcr is { } acr)
        {
            context.ProtocolMessage.AcrValues = acr;
        }

        // A step-up must be a sign-in made just now, not a provider session from earlier.
        if (context.Properties.Items.ContainsKey(StepUpItem))
        {
            context.ProtocolMessage.Prompt = OpenIdConnectPrompt.Login;
            context.ProtocolMessage.MaxAge = "0";
        }

        // The browser goes to the provider's sign-in page only over https, whatever discovery says. Thrown, so the
        // challenge endpoint answers it like an unreachable provider.
        if (!Uri.TryCreate(context.ProtocolMessage.IssuerAddress, UriKind.Absolute, out var authorize) || authorize.Scheme != Uri.UriSchemeHttps)
        {
            throw new InvalidOperationException("The provider's authorization endpoint isn't an https address.");
        }

        // Said explicitly, so the provider answers with a top-level GET whatever its own default.
        context.ProtocolMessage.ResponseMode = OpenIdConnectResponseMode.Query;

        // The callback address comes from Rigging:PublicUrl (port included), never from the request's Host header. The
        // handler keeps this value for the code redemption, so both say the same.
        context.ProtocolMessage.RedirectUri = publicUrl.For(context.Options.CallbackPath).AbsoluteUri;

        return Task.CompletedTask;
    }

    public override Task MessageReceived(MessageReceivedContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        // Rigging asks for response_mode=query, so a callback is a GET; a form post is someone else's.
        if (!HttpMethods.IsGet(context.Request.Method))
        {
            context.Fail("the callback wasn't a GET");
        }

        return Task.CompletedTask;
    }

    public override async Task AuthorizationCodeReceived(AuthorizationCodeReceivedContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var http = context.HttpContext;
        var ct = http.RequestAborted;
        if (ProviderOf(context.Scheme.Name) is not { Enabled: true } provider ||
            // Changed while this request ran: the new secret never goes to the old provider's token endpoint.
            context.Options.MetadataAddress != provider.MetadataAddress || context.Options.ClientId != provider.ClientId)
        {
            context.Fail("the provider was changed or removed during this sign-in");
            return;
        }

        var attempt = Attempt(context.Properties);
        // Neither the handler nor the cookies bound an attempt's age on the server, so Rigging does: an attempt is
        // good for RemoteAuthenticationTimeout, shorter than ConsumedStates remembers it, so a replay is always caught.
        var started = context.Properties is null ? null : Ticks(context.Properties.Items, StartedItem);
        var age = started is null ? TimeSpan.MaxValue : time.GetUtcNow() - new DateTimeOffset(started.Value, TimeSpan.Zero);
        if (age < TimeSpan.Zero || age > context.Options.RemoteAuthenticationTimeout)
        {
            context.HandleResponse();
            await FailAsync(http, provider, "sign-in attempt expired", context.Properties);
            return;
        }

        // The handler has checked the state and its correlation cookie by now. Each attempt redeems a code once, even if
        // its cookies were somehow kept and the provider would take the code twice.
        if (!consumedStates.TryConsume(attempt))
        {
            context.HandleResponse();
            await FailAsync(http, provider, "sign-in attempt used before", context.Properties);
            return;
        }

        string? failure = null;
        try
        {
            var configuration = await context.Options.ConfigurationManager!.GetConfigurationAsync(ct);
            // The credentials, the code and the PKCE verifier only ever go over https, whatever discovery says.
            if (!Uri.TryCreate(configuration.TokenEndpoint, UriKind.Absolute, out var tokenEndpoint) || tokenEndpoint.Scheme != Uri.UriSchemeHttps)
            {
                throw new InvalidOperationException("The provider's token endpoint isn't an https address.");
            }

            var form = context.TokenEndpointRequest!.Parameters.ToDictionary(p => p.Key, p => p.Value, StringComparer.Ordinal);
            using var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint);
            ClientCredentials.Apply(provider, protection, configuration.TokenEndpoint, request, form, time.GetUtcNow());
            request.Content = new FormUrlEncodedContent(form);
            // One deadline for the whole exchange: the handler's timeout stops counting once the headers are in.
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(OidcBackchannel.Timeout);
            using var response = await context.Options.Backchannel.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            var body = await ReadLimitedAsync(response, deadline.Token);
            var message = body is null ? null : TryMessage(body);
            if (!response.IsSuccessStatusCode || message is null || message.Error is not null || message.IdToken is null)
            {
                failure = $"token endpoint answered {(int)response.StatusCode} {Code(message?.Error)}";
            }
            else
            {
                context.HandleCodeRedemption(message);
            }
        }
        catch (Exception e) when (e is HttpRequestException or InvalidOperationException or IOException or System.Security.Cryptography.CryptographicException ||
                                  (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            LogTokenEndpoint(logger, provider.Id, e);
            failure = "token endpoint unreachable or client credentials unreadable";
        }

        // Answered here rather than with Fail, which would lose the attempt (and so the audit) on the way.
        if (failure is not null)
        {
            context.HandleResponse();
            await FailAsync(http, provider, failure, context.Properties);
        }
    }

    public override async Task TokenValidated(TokenValidatedContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        var http = context.HttpContext;
        if (ProviderOf(context.Scheme.Name) is not { Enabled: true } provider)
        {
            context.Fail("the provider was changed or removed during this sign-in");
            return;
        }

        context.HandleResponse();
        var items = context.Properties?.Items ?? new Dictionary<string, string?>();

        // The code flow handler doesn't insist on a signature (a token straight from the token endpoint), but the profile
        // does: an ID token without one is refused here, and one with one had it checked by the handler.
        if (!HasSignature(context.TokenEndpointResponse?.IdToken))
        {
            await FailAsync(http, provider, "the ID token isn't signed", context.Properties);
            return;
        }

        if (Decode(context.SecurityToken) is not var (header, claims))
        {
            await FailAsync(http, provider, "the ID token couldn't be read", context.Properties);
            return;
        }

        var now = time.GetUtcNow();
        var steppingUp = items.TryGetValue(StepUpItem, out var stepUpSession) && stepUpSession is not null;
        var expect = new IdTokenExpectations(provider.Issuer!, provider.ClientId!, provider.TrustedAudiences, context.Nonce, now);
        if (IdTokenRules.Refusal(header, claims, expect) is { } rule)
        {
            await FailAsync(http, provider, $"ID token refused ({rule})", context.Properties);
            return;
        }

        await keyNotes.NoteAsync(provider, context.Options, http.RequestAborted);

        string subject;
        if (provider.LinksByObjectId)
        {
            // Entra: only the configured tenant, and the person by object id, since Entra's sub differs per application.
            if (!Guid.TryParse(IdTokenRules.String(claims, "tid"), out var tid) || tid.ToString("D") != provider.TenantId ||
                !Guid.TryParse(IdTokenRules.String(claims, "oid"), out var oid))
            {
                await FailAsync(http, provider, "ID token from another tenant, or without an object id", context.Properties);
                return;
            }

            subject = oid.ToString("D");
        }
        else
        {
            subject = IdTokenRules.String(claims, "sub")!;
        }

        // Proof of MFA comes from the ID token only, never from claims userinfo adds (a group claim set to "amr", say).
        var mfa = IdTokenRules.ProvesMfa(claims, provider.TwoFactorAcr);
        DateTimeOffset? secondFactorAt = IdTokenRules.Number(claims, "auth_time") is { } at && IdTokenRules.HasMfaMethod(claims)
            ? DateTimeOffset.FromUnixTimeSeconds(Math.Clamp(at, 0, now.ToUnixTimeSeconds()))
            : null;

        // A confirm asked for a new sign-in (prompt=login, max_age=0). Whether the provider did one is asked of the ID
        // token before userinfo adds anything: the profile's §2.2 rule for that request, then confirm-its-you's stricter
        // one, later than the start with no allowance before it. A "no" isn't a failure by itself: confirm-its-you lets a
        // recent sign-in to Rigging stand in for a provider other than SHIP that can't, on an account with nothing else.
        var begun = Ticks(items, StartedItem) is { } ticks ? new DateTimeOffset(ticks, TimeSpan.Zero) : now;
        var signedInAgain = steppingUp
            && IdTokenRules.Refusal(header, claims, expect with { RequestedAt = begun, MaxAgeSeconds = 0 }) is null
            && StepUp.SignedInFor(IdTokenRules.Number(claims, "auth_time"), begun, now);

        // Claims the ID token lacks may come from userinfo.
        claims = await WithUserInfoAsync(context, provider, claims);

        var groups = GroupMapping.FromClaims(claims.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone(), StringComparer.Ordinal), provider.GroupClaim);
        if (steppingUp)
        {
            var window = stepUp.Window(items.TryGetValue(WindowItem, out var windowId) ? windowId : null, stepUpSession);
            var confirmed = false;
            if (window is not null)
            {
                confirmed = await stepUp.ConfirmProviderAsync(
                    db, stepUpSession!, provider, subject, groups, mfa, signedInAgain, begun, Ticks(items, GenerationItem) ?? -1,
                    window.Scope, http.Connection.RemoteIpAddress?.ToString(), http.RequestAborted);
                window.Answer(confirmed);
            }

            await ConfirmDonePage.WriteAsync(http, confirmed);
            return;
        }

        if (items.TryGetValue(LinkItem, out var linking) && linking is not null)
        {
            // "Link my account" from the account page, not a sign-in.
            var result = await linker.LinkAsync(linking, provider, subject, groups, mfa, Ticks(items, GenerationItem) ?? -1, http.RequestAborted);
            var back = result == AccountLinker.Linked
                ? SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Linked
                : "/account?result=" + result;
            await NavigationPage.WriteAsync(http, back, result == AccountLinker.Linked ? "Linked." : "That didn't work.");
            return;
        }

        var person = new ExternalIdentity(
            provider.Id,
            provider.Issuer!,
            subject,
            IdTokenRules.String(claims, ProviderPreset.Find(provider.Preset)?.LoginClaim ?? "preferred_username")
                ?? IdTokenRules.String(claims, "preferred_username") ?? IdTokenRules.String(claims, "upn"),
            groups,
            mfa,
            Ticks(items, StartedItem) is { } started ? new DateTimeOffset(started, TimeSpan.Zero) : now,
            Ticks(items, GenerationItem) ?? -1,
            SignInPaths.LocalOrHome(items.TryGetValue(ReturnUrlItem, out var returnTo) ? returnTo : null),
            IdTokenRules.String(claims, "sid"),
            context.TokenEndpointResponse?.IdToken,
            ProfileOf(provider, claims, context.TokenEndpointResponse?.AccessToken),
            SecondFactorAt: secondFactorAt);

        ExternalOutcome outcome;
        try
        {
            outcome = await externalSignIn.CompleteAsync(http, person);
        }
        catch (DbUpdateException)
        {
            // Another sign-in of the same person got there first (two tabs creating one account, say).
            await FailAsync(http, provider, "the sign-in couldn't be saved", context.Properties);
            return;
        }

        var (target, message) = outcome switch
        {
            ExternalOutcome.SignedIn => (person.ReturnUrl!, "Signed in."),
            ExternalOutcome.NeedsCode => (SignInPaths.Code, "One more step: the code from your authenticator app."),
            ExternalOutcome.NeedsSetup => (SignInPaths.Setup, "One more step: set up two-factor sign-in."),
            ExternalOutcome.AwaitingApproval => (SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Pending, "Your account waits for an admin's approval."),
            _ => (SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Refused, "That didn't work."),
        };

        // A page, not a redirect: the next request must count as same-site to carry Rigging's Strict cookies.
        await NavigationPage.WriteAsync(http, target, message);
    }

    public override async Task RemoteFailure(RemoteFailureContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        context.HandleResponse();
        var provider = ProviderOf(context.Scheme.Name);
        // The provider's own error code if it sent one (access_denied, ...), else what Rigging refused; never a token.
        var reason = context.Request.Query["error"].ToString() is { Length: > 0 } error
            ? $"the provider answered {Code(error)}"
            : Short(context.Failure?.Message);
        if (await RefusedConfirmAsync(context.HttpContext, provider?.Id ?? context.Scheme.Name, reason, context.Properties))
        {
            return;
        }

        await RecordFailureAsync(context.HttpContext, provider?.Id ?? context.Scheme.Name, reason, Attempt(context.Properties));
        context.Response.Redirect(SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Failed);
    }

    // Homelab providers put groups and names in userinfo rather than the ID token. Only missing claims are taken, only
    // for the same subject, and never from a provider with pinned keys (userinfo isn't signed).
    private async Task<JsonElement> WithUserInfoAsync(TokenValidatedContext context, SignInProvider provider, JsonElement claims)
    {
        var token = context.TokenEndpointResponse?.AccessToken;
        if (provider.LinksByObjectId || provider.PinnedKeys.Count > 0 || token is null)
        {
            return claims;
        }

        var ct = context.HttpContext.RequestAborted;
        try
        {
            var endpoint = (await context.Options.ConfigurationManager!.GetConfigurationAsync(ct)).UserInfoEndpoint;
            if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
            {
                return claims;
            }

            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
            deadline.CancelAfter(OidcBackchannel.Timeout);
            using var response = await context.Options.Backchannel.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
            if (!response.IsSuccessStatusCode || await ReadLimitedAsync(response, deadline.Token) is not { } body)
            {
                return claims;
            }

            var info = JsonElement.Parse(body);
            if (info.ValueKind != JsonValueKind.Object || IdTokenRules.String(info, "sub") != IdTokenRules.String(claims, "sub"))
            {
                return claims;
            }

            var merged = claims.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone(), StringComparer.Ordinal);
            string[] wanted = ["name", "preferred_username", "username", "email", "picture", provider.GroupClaim, "_claim_names", "hasgroups", "_ship_groups_truncated"];
            foreach (var claim in wanted)
            {
                if (!merged.ContainsKey(claim) && info.TryGetProperty(claim, out var value))
                {
                    merged[claim] = value.Clone();
                }
            }

            return JsonSerializer.SerializeToElement(merged);
        }
        catch (Exception e) when (e is HttpRequestException or InvalidOperationException or IOException or JsonException ||
                                  (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            LogUserInfo(logger, provider.Id, e);
            return claims;
        }
    }

    // Entra's picture comes from Microsoft Graph (the access token is for Graph); others name it in "picture".
    private Profiles.ProviderProfile ProfileOf(SignInProvider provider, JsonElement claims, string? accessToken)
    {
        var picture = IdTokenRules.String(claims, "picture");
        var host = Uri.TryCreate(provider.Issuer, UriKind.Absolute, out var issuer) ? issuer.IdnHost : null;
        Func<CancellationToken, Task<byte[]?>>? photo =
            provider.Preset == "entra" && accessToken is not null ? ct => avatars.GetGraphPhotoAsync(accessToken, ct)
            : picture is not null ? ct => avatars.DownloadPictureAsync(picture, host, ct)
            : null;
        return new Profiles.ProviderProfile(IdTokenRules.String(claims, "name"), IdTokenRules.String(claims, "email"), photo);
    }

    private static bool HasSignature(string? jwt) =>
        jwt?.Split('.') is [{ Length: > 0 }, { Length: > 0 }, { Length: > 0 }];

    private static string? Attempt(AuthenticationProperties? properties) =>
        properties?.Items.TryGetValue(AttemptItem, out var attempt) == true ? attempt : null;

    private SignInProvider? ProviderOf(string scheme) =>
        settings.Providers.Values.FirstOrDefault(p => p.Scheme == scheme);

    private async Task FailAsync(HttpContext http, SignInProvider provider, string reason, AuthenticationProperties? properties)
    {
        if (await RefusedConfirmAsync(http, provider.Id, reason, properties))
        {
            return;
        }

        await RecordFailureAsync(http, provider.Id, reason, Attempt(properties));
        http.Response.Redirect(SignInPaths.SignIn + "?" + SignInStatus.Parameter + "=" + SignInStatus.Failed);
    }

    // A failed "Confirm it's you" isn't a failed sign-in: the person is still signed in. It's recorded as a failed
    // confirm, and its window says so.
    private async Task<bool> RefusedConfirmAsync(HttpContext http, string provider, string reason, AuthenticationProperties? properties)
    {
        if (properties?.Items.TryGetValue(StepUpItem, out var session) != true || session is null)
        {
            return false;
        }

        LogRemoteFailure(logger, provider, reason);
        // Audited once per attempt, as a failed sign-in is.
        if (Attempt(properties) is { } attempt && consumedStates.TryConsume("failed:" + attempt))
        {
            await stepUp.RefusedAsync(db, session, $"{provider}: {reason}", http.Connection.RemoteIpAddress?.ToString(), http.RequestAborted);
        }

        properties.Items.TryGetValue(WindowItem, out var windowId);
        stepUp.Window(windowId, session)?.Answer(false);
        await ConfirmDonePage.WriteAsync(http, confirmed: false);
        return true;
    }

    /// <summary>
    /// Logs a failed sign-in, and audits it once per attempt Rigging started (its state decrypted): anyone can make up a
    /// callback, or send one again, and starting attempts is rate limited.
    /// </summary>
    private async Task RecordFailureAsync(HttpContext http, string provider, string reason, string? attempt)
    {
        LogRemoteFailure(logger, provider, reason);
        if (attempt is not null && consumedStates.TryConsume("failed:" + attempt))
        {
            // Whatever a failed sign-in left unsaved must not ride along with its audit entry.
            db.ChangeTracker.Clear();
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"{provider}: {reason}");
            try
            {
                await db.SaveChangesAsync(http.RequestAborted);
            }
            catch (DbUpdateException e)
            {
                LogAuditFailed(logger, provider, e);
            }
        }
    }

    private static (JsonElement Header, JsonElement Claims)? Decode(Microsoft.IdentityModel.Tokens.SecurityToken? token)
    {
        try
        {
            return token switch
            {
                JsonWebToken jwt => (Json(jwt.EncodedHeader), Json(jwt.EncodedPayload)),
                // What the handler hands to TokenValidated, whichever validator it used.
                System.IdentityModel.Tokens.Jwt.JwtSecurityToken jwt => (Json(jwt.RawHeader), Json(jwt.RawPayload)),
                _ => null,
            };
        }
        catch (Exception e) when (e is JsonException or FormatException)
        {
            return null;
        }

        static JsonElement Json(string part) => JsonElement.Parse(Base64Url.DecodeFromChars(part));
    }

    private static long? Ticks(IDictionary<string, string?> items, string key) =>
        long.TryParse(items.TryGetValue(key, out var text) ? text : null, NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) ? value : null;

    private static OpenIdConnectMessage? TryMessage(string body)
    {
        try
        {
            return new OpenIdConnectMessage(body);
        }
        catch (Exception e) when (e is ArgumentException or JsonException or FormatException)
        {
            return null;
        }
    }

    private static async Task<string?> ReadLimitedAsync(HttpResponseMessage response, CancellationToken ct)
    {
        if (response.Content.Headers.ContentLength > MaxTokenResponseBytes)
        {
            return null;
        }

        var buffer = new byte[MaxTokenResponseBytes + 1];
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var read = 0;
        int n;
        while (read < buffer.Length && (n = await stream.ReadAsync(buffer.AsMemory(read), ct)) > 0)
        {
            read += n;
        }

        return read > MaxTokenResponseBytes ? null : System.Text.Encoding.UTF8.GetString(buffer, 0, read);
    }

    // A provider's error code in the audit; anything that isn't a plain code is cut short.
    private static string Code(string? value) => value is { Length: > 0 and <= 40 } && SafeCode().IsMatch(value) ? value : "an unexpected error";

    private static string Short(string? message) =>
        message is null ? "the callback didn't check out" : message.Length <= 120 ? message : message[..120];

    [GeneratedRegex("^[A-Za-z0-9_.-]+$")]
    private static partial Regex SafeCode();

    [LoggerMessage(LogLevel.Warning, "Sign-in provider {Provider}'s userinfo couldn't be read; using the ID token only")]
    private static partial void LogUserInfo(ILogger logger, string provider, Exception exception);

    [LoggerMessage(LogLevel.Warning, "Token request to sign-in provider {Provider} failed")]
    private static partial void LogTokenEndpoint(ILogger logger, string provider, Exception exception);

    [LoggerMessage(LogLevel.Warning, "The audit entry for a failed sign-in through {Provider} couldn't be saved")]
    private static partial void LogAuditFailed(ILogger logger, string provider, Exception exception);

    [LoggerMessage(LogLevel.Information, "Sign-in through {Provider} failed: {Reason}")]
    private static partial void LogRemoteFailure(ILogger logger, string provider, string reason);
}

/// <summary>Why the sign-in page was opened again after a provider: shown as one plain sentence.</summary>
internal static class SignInStatus
{
    public const string Parameter = "status";
    public const string Pending = "pending";
    public const string Refused = "refused";
    public const string Failed = "failed";
    public const string Off = "off";
    public const string Linked = "linked";

    public static string? Message(string? status) => status switch
    {
        Linked => "Your account is linked. Sign in with your provider from now on.",
        Pending => "Your account was created and waits for an admin's approval (admin approve <name>).",
        Refused => "That didn't work. Your account at the provider isn't allowed into Rigging, or isn't linked to an admin here.",
        Failed => "That didn't work. Try again; if it keeps failing, an admin can see why in the audit trail.",
        Off => "Sign-in through providers is switched off. Use a local admin from the local network.",
        _ => null,
    };
}
