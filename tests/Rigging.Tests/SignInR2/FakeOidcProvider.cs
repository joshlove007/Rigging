using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Rigging.Web.Auth;

namespace Rigging.Tests.SignInR2;

/// <summary>
/// An OIDC provider in memory, plugged in as the handler's backchannel: discovery, JWKS, the token endpoint (checking
/// PKCE and the client's authentication) and an end-session address. The browser half (the authorize endpoint) is
/// played by the test with <see cref="Authorize"/>, which issues a code for the request Rigging sent.
/// </summary>
public sealed class FakeOidcProvider
{
    private static readonly string[] Code = ["code"];
    private static readonly string[] Public = ["public"];
    private static readonly string[] Rs256 = ["RS256"];
    private static readonly string[] S256 = ["S256"];

    private readonly ConcurrentDictionary<string, Grant> _codes = new(StringComparer.Ordinal);

    public FakeOidcProvider(string issuer, string clientId)
    {
        Issuer = issuer;
        ClientId = clientId;
        SigningKey = NewKey("key-1");
        JwksKeys = [SigningKey];
    }

    public string Issuer { get; }

    public string ClientId { get; }

    /// <summary>Where discovery sends the browser to sign in; a real browser test serves it over HTTPS.</summary>
    public string? AuthorizationEndpoint { get; set; }

    /// <summary>Issues ID tokens that say RS256 but carry no signature.</summary>
    public bool UnsignedTokens { get; set; }

    /// <summary>Answers discovery with an HTML page instead, as a provider behind a misbehaving proxy might.</summary>
    public bool HtmlDiscovery { get; set; }

    /// <summary>The token endpoint discovery names; a test can make it a plain http one.</summary>
    public string? TokenEndpoint { get; set; }

    /// <summary>Where discovery sends the browser to sign out.</summary>
    public string? EndSessionEndpoint { get; set; }

    /// <summary>The key ID tokens are signed with.</summary>
    public RsaSecurityKey SigningKey { get; set; }

    /// <summary>The keys the JWKS lists.</summary>
    public List<RsaSecurityKey> JwksKeys { get; set; }

    /// <summary>The client secret the token endpoint expects in an HTTP Basic header; null when it takes an assertion.</summary>
    public string? ExpectedSecret { get; set; }

    /// <summary>Checks a client assertion (certificate credentials); null when it takes a secret.</summary>
    public Func<string, string, bool>? CheckAssertion { get; set; }

    /// <summary>Changes the claims of the next ID tokens (after the defaults are filled in).</summary>
    public Action<Dictionary<string, object?>>? Claims { get; set; }

    /// <summary>The last authorize request's parameters.</summary>
    public IReadOnlyDictionary<string, string> LastAuthorize { get; private set; } = new Dictionary<string, string>();

    public int TokenRequests { get; private set; }

    /// <summary>A broken provider that takes a code twice, so a test can see Rigging refuse the second callback itself.</summary>
    public bool CodesWorkTwice { get; set; }

    public string? LastTokenRequestAuthorization { get; private set; }

    /// <summary>What userinfo answers (the token's subject is added); null leaves it out of discovery.</summary>
    public Dictionary<string, object>? UserInfo { get; set; }

    private string _lastSubject = string.Empty;

    public static RsaSecurityKey NewKey(string kid) => new(RSA.Create(2048)) { KeyId = kid };

    /// <summary>Plays the authorize endpoint for Rigging's redirect: a code for this person, and the callback URL to open.</summary>
    public string Authorize(Uri authorizeRequest, string subject)
    {
        var query = QueryHelpers.ParseQuery(authorizeRequest.Query).ToDictionary(p => p.Key, p => p.Value.ToString(), StringComparer.Ordinal);
        LastAuthorize = query;
        var code = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
        _codes[code] = new Grant(subject, query["nonce"], query["code_challenge"], query["code_challenge_method"], query["redirect_uri"],
            query.GetValueOrDefault("prompt") == "login");
        return QueryHelpers.AddQueryString(query["redirect_uri"], new Dictionary<string, string?> { ["code"] = code, ["state"] = query["state"] });
    }

    public async Task<HttpResponseMessage> HandleAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var path = request.RequestUri!.GetLeftPart(UriPartial.Path);
        if (path == Issuer + "/.well-known/openid-configuration" && HtmlDiscovery)
        {
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("<html>Bad gateway</html>", Encoding.UTF8, "text/html") };
        }

        if (path == Issuer + "/userinfo" && UserInfo is { } info)
        {
            return Json(new Dictionary<string, object>(info) { ["sub"] = _lastSubject });
        }

        if (path == Issuer + "/.well-known/openid-configuration")
        {
            var discovery = new Dictionary<string, object>
            {
                ["issuer"] = Issuer,
                ["authorization_endpoint"] = AuthorizationEndpoint ?? Issuer + "/authorize",
                ["token_endpoint"] = TokenEndpoint ?? Issuer + "/token",
                ["jwks_uri"] = Issuer + "/jwks",
                ["end_session_endpoint"] = EndSessionEndpoint ?? Issuer + "/logout",
                // Listed so a client that would push its authorize request is caught: the fake refuses it.
                ["pushed_authorization_request_endpoint"] = Issuer + "/par",
                ["response_types_supported"] = Code,
                ["subject_types_supported"] = Public,
                ["id_token_signing_alg_values_supported"] = Rs256,
                ["code_challenge_methods_supported"] = S256,
            };
            if (UserInfo is not null)
            {
                discovery["userinfo_endpoint"] = Issuer + "/userinfo";
            }

            return Json(discovery);
        }

        if (path == Issuer + "/jwks")
        {
            return Json(new Dictionary<string, object>
            {
                ["keys"] = JwksKeys.Select(k =>
                {
                    var jwk = JsonWebKeyConverter.ConvertFromRSASecurityKey(k);
                    return new Dictionary<string, string> { ["kty"] = "RSA", ["use"] = "sig", ["alg"] = "RS256", ["kid"] = k.KeyId, ["n"] = jwk.N, ["e"] = jwk.E };
                }).ToArray(),
            });
        }

        if (path == Issuer + "/token" && request.Method == HttpMethod.Post)
        {
            TokenRequests++;
            LastTokenRequestAuthorization = request.Headers.Authorization?.ToString();
            var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken))
                .ToDictionary(p => p.Key, p => p.Value.ToString(), StringComparer.Ordinal);
            if (!ClientAuthenticated(request.Headers.Authorization, form))
            {
                return Error(HttpStatusCode.Unauthorized, "invalid_client");
            }

            // A code works once, for the redirect URI and PKCE challenge it was issued for.
            if (!form.TryGetValue("code", out var code) || !(CodesWorkTwice ? _codes.TryGetValue(code, out var grant) : _codes.TryRemove(code, out grant)) ||
                form.GetValueOrDefault("redirect_uri") != grant.RedirectUri || grant.ChallengeMethod != "S256" ||
                !form.TryGetValue("code_verifier", out var verifier) || Pkce.Challenge(verifier) != grant.Challenge)
            {
                return Error(HttpStatusCode.BadRequest, "invalid_grant");
            }

            return Json(new Dictionary<string, object>
            {
                ["token_type"] = "Bearer",
                ["access_token"] = "access-token",
                ["expires_in"] = 300,
                ["id_token"] = IdToken(grant),
            });
        }

        return new HttpResponseMessage(HttpStatusCode.NotFound);
    }

    private bool ClientAuthenticated(AuthenticationHeaderValue? authorization, Dictionary<string, string> form)
    {
        if (form.ContainsKey("client_secret"))
        {
            return false;
        }

        if (ExpectedSecret is not null)
        {
            // RFC 6749 section 2.3.1: both parts are form-encoded before they go in the header.
            if (authorization is not { Scheme: "Basic", Parameter: { } parameter } ||
                Encoding.UTF8.GetString(Convert.FromBase64String(parameter)).Split(':') is not [var id, var secret])
            {
                return false;
            }

            return Uri.UnescapeDataString(id) == ClientId && Uri.UnescapeDataString(secret) == ExpectedSecret;
        }

        return CheckAssertion is not null && form.GetValueOrDefault("client_assertion_type") == ClientCredentials.AssertionType &&
               form.TryGetValue("client_assertion", out var assertion) && CheckAssertion(assertion, Issuer + "/token");
    }

    private string IdToken(Grant grant)
    {
        _lastSubject = grant.Subject;
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var claims = new Dictionary<string, object?>
        {
            ["iss"] = Issuer,
            ["aud"] = ClientId,
            ["sub"] = grant.Subject,
            ["nonce"] = grant.Nonce,
            ["iat"] = now,
            ["exp"] = now + 300,
            // Asked to sign them in again, the sign-in is after the request: the next second, since auth_time has no
            // fraction and these tests answer at once.
            ["auth_time"] = grant.SignInAsked ? now + 1 : now - 5,
            ["sid"] = "provider-session-" + grant.Subject,
            ["preferred_username"] = grant.Subject + "@example.com",
        };
        Claims?.Invoke(claims);
        var payload = claims.Where(c => c.Value is not null).ToDictionary(c => c.Key, c => c.Value!);
        if (UnsignedTokens)
        {
            var header = Base64UrlEncoder.Encode(JsonSerializer.Serialize(new { alg = "RS256", typ = "JWT", kid = SigningKey.KeyId }));
            return header + "." + Base64UrlEncoder.Encode(JsonSerializer.Serialize(payload)) + ".";
        }

        return new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(
            JsonSerializer.Serialize(payload), new SigningCredentials(SigningKey, SecurityAlgorithms.RsaSha256));
    }

    private static HttpResponseMessage Json(object body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };

    private static HttpResponseMessage Error(HttpStatusCode status, string error) =>
        new(status) { Content = new StringContent(JsonSerializer.Serialize(new { error }), Encoding.UTF8, "application/json") };

    private sealed record Grant(string Subject, string Nonce, string Challenge, string ChallengeMethod, string RedirectUri, bool SignInAsked);
}

/// <summary>The backchannel for several fake providers, each answering for its own issuer.</summary>
public sealed class FakeOidcProviders(params FakeOidcProvider[] providers) : HttpMessageHandler
{
    /// <summary>Every address Rigging sent a request to, in order.</summary>
    public ConcurrentQueue<Uri> Requests { get; } = new();

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
        Record(request).FirstOrDefault(p => request.RequestUri!.AbsoluteUri.StartsWith(p.Issuer + "/", StringComparison.Ordinal)) is { } provider
            ? provider.HandleAsync(request, cancellationToken)
            : Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));

    private FakeOidcProvider[] Record(HttpRequestMessage request)
    {
        Requests.Enqueue(request.RequestUri!);
        return providers;
    }
}