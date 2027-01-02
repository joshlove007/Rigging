using System.Buffers.Text;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Rigging.Web.Auth;
using Rigging.Web.Auth.Ldap;
using static Rigging.Tests.SignInR2.OidcFixture;

namespace Rigging.Tests.SignInR2;

/// <summary>
/// The rest of the OwnWaters sign-in profile's vectors a relying party runs (tests/vectors/README.md): <c>logoutToken</c>,
/// <c>renewal.client</c> and the three LDAP sections.
/// </summary>
public sealed class ProfileVectorSectionTests
{
    private static readonly JsonElement Vectors =
        JsonElement.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "ownwaters-sign-in-vectors.json")));

    public static TheoryData<int> FilterCases => Indexes(Vectors.GetProperty("ldapFilterEscape"));

    public static TheoryData<int> DnCases => Indexes(Vectors.GetProperty("ldapDnEscape"));

    public static TheoryData<int> BindCases => Indexes(Vectors.GetProperty("ldapBind"));

    public static TheoryData<string> RenewalCases =>
        [.. Vectors.GetProperty("renewal").GetProperty("client").EnumerateArray().Select(c => c.GetProperty("name").GetString()!)];

    // A section a newer profile adds has to be run here, or named as the provider's own, before its copy can come in.
    [Fact]
    public void Every_section_is_run_or_is_the_providers()
    {
        string[] run = ["idToken", "pkce", "groupMapping", "objectGuid", "logoutToken", "ldapFilterEscape", "ldapDnEscape", "ldapBind", "renewal"];
        // providerAmr is what SHIP puts in a token; Rigging only reads one. renewal.provider is SHIP's too.
        string[] providers = ["providerAmr"];
        var sections = Vectors.EnumerateObject().Select(p => p.Name).Except(["profile", "version", "notes"]);

        Assert.Equal(run.Concat(providers).Order(StringComparer.Ordinal), sections.Order(StringComparer.Ordinal));
        Assert.Equal(["client", "context", "provider"], Vectors.GetProperty("renewal").EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal));
    }

    [Theory]
    [MemberData(nameof(FilterCases))]
    public void Ldap_filter_escaping(int index)
    {
        var testCase = Vectors.GetProperty("ldapFilterEscape")[index];

        Assert.Equal(testCase.GetProperty("output").GetString(), LdapFilter.Escape(testCase.GetProperty("input").GetString()!));
    }

    // The one place Rigging writes a value into a DN. A login name with DN characters is refused instead (direct bind).
    [Theory]
    [MemberData(nameof(DnCases))]
    public void Ldap_dn_escaping(int index)
    {
        var testCase = Vectors.GetProperty("ldapDnEscape")[index];

        Assert.Equal(testCase.GetProperty("output").GetString(), LdapNames.Rfc4514Value(testCase.GetProperty("input").GetString()!));
    }

    // With no server configured, a bind that gets as far as looking for one answers "unreachable".
    [Theory]
    [MemberData(nameof(BindCases))]
    public async Task Ldap_bind(int index)
    {
        var testCase = Vectors.GetProperty("ldapBind")[index];

        var result = await new LdapGateway().BindAsync(new LdapSettings([], 636), "jdoe@example.com", testCase.GetProperty("password").GetString()!, null, Ct);

        var expect = testCase.GetProperty("expect");
        Assert.Equal(expect.ValueKind == JsonValueKind.String ? LdapBindStatus.Unreachable : LdapBindStatus.InvalidCredentials, result.Status);
    }

    [Theory]
    [MemberData(nameof(RenewalCases))]
    public void Renewal_client(string name)
    {
        var section = Vectors.GetProperty("renewal");
        var context = section.GetProperty("context");
        var testCase = section.GetProperty("client").EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);
        var answer = testCase.GetProperty("answer");
        var hint = context.GetProperty("hintSub").GetString()!;

        string? Text(string property) => answer.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
        bool Flag(string property) => answer.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.True;

        TokenExchange? exchange = null;
        if (Text("exchangeError") is { } failed)
        {
            exchange = failed == "timeout" ? new TokenExchange(null)
                : failed.StartsWith("http-", StringComparison.Ordinal) ? new TokenExchange(int.Parse(failed[5..], System.Globalization.CultureInfo.InvariantCulture))
                : new TokenExchange(400, failed);
        }
        else if (Flag("code"))
        {
            // Rigging's table maps one group, to admin; "operator" is a role it doesn't have, so its group is unmapped.
            var claims = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            if (Flag("groupsTruncated"))
            {
                claims["_ship_groups_truncated"] = JsonSerializer.SerializeToElement(true);
            }
            else if (!Flag("groupsMissing"))
            {
                var role = answer.TryGetProperty("role", out var r) ? r.ValueKind == JsonValueKind.Null ? "none" : r.GetString() : "admin";
                claims["groups"] = JsonSerializer.SerializeToElement(new[] { role == "admin" ? "Admins" : "Others" });
            }

            exchange = new TokenExchange(
                200,
                IdTokenValid: Text("idTokenRejected") is null,
                Subject: Text("sub"),
                Groups: GroupMapping.FromClaims(claims, "groups"),
                SecondFactorProven: !answer.TryGetProperty("secondFactor", out var second) || second.GetBoolean());
        }

        // The one role difference (tests/vectors/README.md): what would keep a lower role asks for a new sign-in here.
        var expected = testCase.GetProperty("expect").GetString() switch
        {
            "renewed" => RenewalResult.Renewed,
            "sign-in-again" or "renewed-lower-role" or "renewed-same-role" => RenewalResult.SignInAgain,
            "outage" => RenewalResult.Outage,
            "end-access" => RenewalResult.EndAccess,
            var other => throw new InvalidOperationException($"An expectation Rigging doesn't know: {other}"),
        };
        // The grace running out is AuthorizationRenewal's to apply, once (RenewalTests); the answer itself is an outage.
        if (Flag("graceExpired"))
        {
            expected = RenewalResult.Outage;
        }

        foreach (var rule in new[] { TwoFactorRule.Provider, TwoFactorRule.ProviderOrTotp })
        {
            var provider = new SignInProvider(
                "ship", true, "ship", "SHIP", "https://ship.example.com", null, "rigging", "secret", null, null, [], "groups",
                new Dictionary<string, string> { ["Admins"] = "admin" }, rule, "mfa", [], [], 8, false, false,
                DeniedMeansDeprovision: testCase.GetProperty("providerFollowsRules3And4").GetBoolean());

            var result = PromptNone.Map(Text("error"), Flag("timeout"), exchange, hint, provider, Rigging.Web.Data.LinkGrants.Jit);

            Assert.True(expected == result.Result, $"{name} ({rule}): {result}");
        }
    }

    // Through the real endpoint, so the signature, alg, iss, aud and replay rules are the ones production applies.
    [Fact]
    public async Task Logout_token()
    {
        await using var fixture = new OidcFixture();
        var store = fixture.App.Services.GetRequiredService<SignInProviderStore>();
        var ship = fixture.App.Services.GetRequiredService<SignInSettings>().Provider("ship")!;
        Assert.Null(await store.SaveAsync(ship with { BackChannelLogout = true }, null, create: false, "admin test", null, Ct));

        var section = Vectors.GetProperty("logoutToken");
        var context = section.GetProperty("context");
        var wrong = new List<string>();
        var number = 0;

        foreach (var testCase in section.GetProperty("cases").EnumerateArray())
        {
            var name = testCase.GetProperty("name").GetString()!;
            var claims = Claims(section, testCase, ++number);
            var expect = testCase.GetProperty("expect");
            var accept = expect.ValueKind == JsonValueKind.String;
            var seen = context.GetProperty("seenJti").EnumerateArray().Any(j => (string?)claims["jti"] == $"{j.GetString()}-{number}");
            if (seen)
            {
                var first = (JsonObject)claims.DeepClone();
                Assert.Equal(HttpStatusCode.OK, await LogoutAsync(fixture, Sign(fixture, first)));
            }

            var alg = testCase.TryGetProperty("header", out var header) && header.TryGetProperty("alg", out var a) ? a.GetString() : "RS256";
            var status = await LogoutAsync(fixture, alg == "none" ? Unsigned(claims) : Sign(fixture, claims));
            if (status != (accept ? HttpStatusCode.OK : HttpStatusCode.BadRequest))
            {
                wrong.Add($"{name}: {status}");
            }
        }

        Assert.Empty(wrong);
        Assert.Equal(section.GetProperty("cases").GetArrayLength(), number);

        // What the vectors don't reach: "aud as in §2.2" (an extra audience nobody trusts), and an age just over 300 s.
        var extra = Claims(section, section.GetProperty("cases")[0], ++number);
        extra["aud"] = new JsonArray("rigging", "another-app");
        Assert.Equal(HttpStatusCode.BadRequest, await LogoutAsync(fixture, Sign(fixture, extra)));

        var old = Claims(section, section.GetProperty("cases")[0], ++number);
        old["iat"] = (long)old["iat"]! - 330;
        Assert.Equal(HttpStatusCode.BadRequest, await LogoutAsync(fixture, Sign(fixture, old)));

        // The same extra audience once the app trusts it; another one is still refused.
        ship = fixture.App.Services.GetRequiredService<SignInSettings>().Provider("ship")!;
        Assert.Null(await store.SaveAsync(ship with { TrustedAudiences = ["another-app"] }, null, create: false, "admin test", null, Ct));

        var trusted = Claims(section, section.GetProperty("cases")[0], ++number);
        trusted["aud"] = new JsonArray("rigging", "another-app");
        Assert.Equal(HttpStatusCode.OK, await LogoutAsync(fixture, Sign(fixture, trusted)));

        var third = Claims(section, section.GetProperty("cases")[0], ++number);
        third["aud"] = new JsonArray("rigging", "another-app", "a-third-app");
        Assert.Equal(HttpStatusCode.BadRequest, await LogoutAsync(fixture, Sign(fixture, third)));
    }

    // A case's claims over the base's (§7), with the vectors' issuer and clock moved to the fake provider's and now.
    private static JsonObject Claims(JsonElement section, JsonElement testCase, int number)
    {
        var context = section.GetProperty("context");
        var claims = JsonNode.Parse(section.GetProperty("base").GetProperty("claims").GetRawText())!.AsObject();
        if (testCase.TryGetProperty("claims", out var changes))
        {
            foreach (var change in changes.EnumerateObject())
            {
                claims.Remove(change.Name);
                if (change.Value.ValueKind != JsonValueKind.Null)
                {
                    claims[change.Name] = JsonNode.Parse(change.Value.GetRawText());
                }
            }
        }

        var shift = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - context.GetProperty("now").GetInt64();
        foreach (var time in new[] { "iat", "exp" })
        {
            if (claims[time] is { } value)
            {
                claims[time] = (long)value + shift;
            }
        }

        if ((string?)claims["iss"] == context.GetProperty("issuer").GetString())
        {
            claims["iss"] = "https://ship.test";
        }

        // Each case its own id, so one accepted case doesn't make the next a replay.
        if (claims["jti"] is { } jti)
        {
            claims["jti"] = $"{(string?)jti}-{number}";
        }

        return claims;
    }

    private static string Sign(OidcFixture fixture, JsonObject claims) =>
        new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(
            claims.ToJsonString(), new SigningCredentials(fixture.Ship.SigningKey, SecurityAlgorithms.RsaSha256));

    private static string Unsigned(JsonObject claims) =>
        Base64Url.EncodeToString(Encoding.UTF8.GetBytes("""{"alg":"none","typ":"JWT"}""")) + "." +
        Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims.ToJsonString())) + ".";

    private static async Task<HttpStatusCode> LogoutAsync(OidcFixture fixture, string token)
    {
        using var provider = fixture.CookielessClient();
        using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = token });
        using var response = await provider.PostAsync(new Uri("/signin/oidc/ship/backchannel", UriKind.Relative), content, Ct);
        return response.StatusCode;
    }

    private static TheoryData<int> Indexes(JsonElement cases) => [.. Enumerable.Range(0, cases.GetArrayLength())];
}
