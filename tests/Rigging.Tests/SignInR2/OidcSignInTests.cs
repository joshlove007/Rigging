using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.SignInR2.OidcFixture;

namespace Rigging.Tests.SignInR2;

/// <summary>Sign-in through OIDC providers end to end against fakes (docs/design-signin.md §7, R2).</summary>
public sealed class OidcSignInTests(OidcFixture fixture) : IClassFixture<OidcFixture>
{
    [Fact]
    public async Task A_mapped_ship_person_with_mfa_gets_an_admin_account_and_a_session()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; c["amr"] = new[] { "pwd", "mfa" }; };
        using var client = fixture.Client();

        using var callback = await SignInAsync(client, "ship", fixture.Ship, "guid-ship-1", "/settings?tab=1");

        Assert.Equal("/settings?tab=1", await NavigationTargetAsync(callback));
        using var page = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var admin = await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "guid-ship-1", Ct));
        Assert.Equal((AdminStatuses.Active, "oidc:ship"), (admin.Status, admin.Origin));
        var link = await DbAsync(db => db.AdminLinks.SingleAsync(l => l.AdminId == admin.Id, Ct));
        Assert.Equal(("https://ship.test", "guid-ship-1"), (link.Issuer, link.Subject));
        var session = await DbAsync(db => db.AdminSessions.SingleAsync(s => s.AdminId == admin.Id, Ct));
        Assert.Equal(("oidc:ship", SecondFactors.Provider, "provider-session-guid-ship-1"), (session.Method, session.SecondFactor, session.ProviderSid));
    }

    [Fact]
    public async Task The_request_to_the_provider_is_code_flow_with_pkce_state_nonce_and_mfa_asked_for()
    {
        using var client = fixture.Client();
        using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);

        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(start.Headers.Location!.Query);
        Assert.StartsWith("https://ship.test/authorize?", start.Headers.Location.AbsoluteUri, StringComparison.Ordinal);
        Assert.Equal("code", query["response_type"]);
        Assert.Equal("query", query["response_mode"]);
        Assert.Equal("S256", query["code_challenge_method"]);
        Assert.Equal(43, query["code_challenge"].ToString().Length);
        Assert.Equal("mfa", query["acr_values"]);
        Assert.Equal("https://localhost/signin/oidc/ship/callback", query["redirect_uri"]);
        Assert.False(string.IsNullOrEmpty(query["state"]));
        Assert.False(string.IsNullOrEmpty(query["nonce"]));
        // The correlation and nonce cookies come back with the provider's top-level redirect: Lax, __Host-, short-lived.
        var cookies = start.Headers.GetValues("Set-Cookie").ToList();
        Assert.Equal(2, cookies.Count(c => c.StartsWith("__Host-rigging-oidc-", StringComparison.Ordinal)));
        Assert.All(cookies, c => Assert.Contains("samesite=lax", c, StringComparison.OrdinalIgnoreCase));
        Assert.All(cookies, c => Assert.Contains("secure", c, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task A_callback_can_only_be_used_once()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        // Everything else would let the replay through: the same correlation and nonce cookies, and a code that works twice.
        fixture.Ship.CodesWorkTwice = true;
        try
        {
            using var client = fixture.CookielessClient();
            using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
            var cookies = string.Join("; ", start.Headers.GetValues("Set-Cookie").Select(c => c.Split(';')[0]));
            var callback = new Uri(fixture.Ship.Authorize(start.Headers.Location!, "guid-replay"));

            using var first = await SendWithCookiesAsync(client, callback, cookies);
            Assert.Equal("/", await NavigationTargetAsync(first));
            using var again = await SendWithCookiesAsync(client, callback, cookies);

            Assert.Equal(HttpStatusCode.Redirect, again.StatusCode);
            Assert.Equal("/signin?status=failed", again.Headers.Location?.OriginalString);
            Assert.True(await DbAsync(db => db.Audit.AnyAsync(a => a.Action == "admin.signin.failed" && a.Details == "ship: sign-in attempt used before", Ct)));
        }
        finally
        {
            fixture.Ship.CodesWorkTwice = false;
        }

        static async Task<HttpResponseMessage> SendWithCookiesAsync(HttpClient client, Uri callback, string cookies)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, callback.PathAndQuery);
            request.Headers.Add("Cookie", cookies);
            return await client.SendAsync(request, Ct);
        }
    }

    [Fact]
    public void Completed_attempts_stay_refused_and_a_full_store_forgets_the_oldest()
    {
        var store = new ConsumedStates(TimeProvider.System);
        Assert.True(store.TryConsume("first"));
        Assert.False(store.TryConsume("first"));
        Assert.False(store.TryConsume(null));

        for (var i = 1; i < ConsumedStates.Capacity; i++)
        {
            Assert.True(store.TryConsume("attempt-" + i));
        }

        // Full, and the oldest attempt sent again: still refused, not forgotten to make room for itself.
        Assert.False(store.TryConsume("first"));

        // Full: a new attempt still signs in, and the oldest is the one forgotten.
        Assert.True(store.TryConsume("one more"));
        Assert.False(store.TryConsume("attempt-2"));
        Assert.True(store.TryConsume("first"));
    }

    [Fact]
    public async Task A_callback_after_ten_minutes_is_refused_even_when_everything_else_would_pass()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        fixture.Ship.CodesWorkTwice = true;
        try
        {
            using var client = fixture.Client();
            using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
            var callback = new Uri(fixture.Ship.Authorize(start.Headers.Location!, "guid-late"));

            // Later than the attempt may live, and later than Rigging remembers used attempts.
            fixture.Time.Shift = ConsumedStates.Lifetime + TimeSpan.FromMinutes(1);
            using var late = await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct);

            Assert.Equal(HttpStatusCode.Redirect, late.StatusCode);
            Assert.Equal("/signin?status=failed", late.Headers.Location?.OriginalString);
            Assert.True(await DbAsync(db => db.Audit.AnyAsync(a => a.Details == "ship: sign-in attempt expired", Ct)));
            Assert.False(await DbAsync(db => db.AdminLinks.AnyAsync(l => l.Subject == "guid-late", Ct)));
        }
        finally
        {
            fixture.Time.Shift = TimeSpan.Zero;
            fixture.Ship.CodesWorkTwice = false;
        }
    }

    public static TheoryData<string> BadTokens => ["wrong issuer", "other audience", "untrusted extra audience", "wrong nonce", "expired", "issued in the future", "auth_time in the future", "no sub"];

    [Theory]
    [MemberData(nameof(BadTokens))]
    public async Task A_token_that_breaks_a_profile_rule_signs_nobody_in(string what)
    {
        fixture.Ship.Claims = c =>
        {
            c["groups"] = new[] { "Rigging-Admins" };
            c["acr"] = "mfa";
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            switch (what)
            {
                case "wrong issuer": c["iss"] = "https://ship.test/"; break;
                case "other audience": c["aud"] = "other-app"; break;
                case "untrusted extra audience": c["aud"] = new[] { "rigging", "other-app" }; c["azp"] = "rigging"; break;
                case "wrong nonce": c["nonce"] = "something-else"; break;
                case "expired": c["exp"] = now - 120; break;
                case "issued in the future": c["iat"] = now + 120; break;
                case "auth_time in the future": c["auth_time"] = now + 3600; break;
                default: c["sub"] = null; break;
            }
        };
        using var client = fixture.Client();
        var subject = "guid-bad-" + what.Replace(' ', '-');

        using var callback = await SignInAsync(client, "ship", fixture.Ship, subject);

        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal("/signin?status=failed", callback.Headers.Location?.OriginalString);
        Assert.False(await DbAsync(db => db.AdminLinks.AnyAsync(l => l.Subject == subject, Ct)));
    }

    [Fact]
    public async Task One_address_may_start_only_so_many_sign_ins_a_minute()
    {
        using var client = fixture.Client();
        for (var i = 0; i < OidcSetup.AttemptsPerMinute; i++)
        {
            using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        }

        using var refused = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
    }

    [Fact]
    public async Task An_id_token_without_a_signature_signs_nobody_in()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        fixture.Ship.UnsignedTokens = true;
        try
        {
            using var callback = await SignInAsync(fixture.Client(), "ship", fixture.Ship, "guid-unsigned");

            Assert.Equal("/signin?status=failed", callback.Headers.Location?.OriginalString);
            Assert.False(await DbAsync(db => db.AdminLinks.AnyAsync(l => l.Subject == "guid-unsigned", Ct)));
        }
        finally
        {
            fixture.Ship.UnsignedTokens = false;
        }
    }

    [Fact]
    public async Task The_browser_is_never_sent_to_a_plain_http_sign_in_page()
    {
        using var start = await fixture.Client().GetAsync(new Uri("/signin/oidc/plainauthorize", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        Assert.Equal("/signin?status=failed", start.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Credentials_and_the_code_never_go_to_a_plain_http_token_endpoint()
    {
        using var callback = await SignInAsync(fixture.Client(), "plaintoken", fixture.PlainToken, "guid-plain");

        Assert.Equal("/signin?status=failed", callback.Headers.Location?.OriginalString);
        Assert.Contains(fixture.Backchannel.Requests, u => u.Host == "plain-token.test");
        Assert.DoesNotContain(fixture.Backchannel.Requests, u => u.Scheme != Uri.UriSchemeHttps);
    }

    [Fact]
    public async Task A_provider_that_cant_be_reached_lands_on_the_sign_in_page()
    {
        using var start = await fixture.Client().GetAsync(new Uri("/signin/oidc/down", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        Assert.Equal("/signin?status=failed", start.Headers.Location?.OriginalString);
        Assert.True(await DbAsync(db => db.Audit.AnyAsync(a => a.Details == "down: the provider couldn't be reached", Ct)));
    }

    [Theory]
    [InlineData("/signout-oidc")]
    [InlineData("/signout-callback-oidc")]
    public async Task The_handler_serves_no_sign_out_paths_of_its_own(string path)
    {
        using var response = await fixture.Client().GetAsync(new Uri(path, UriKind.Relative), Ct);

        // Rigging's own answer to a page nobody signed in for, not the handler's.
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/signin", response.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    /// <summary>
    /// A provider needs the public address, but its absence no longer stops the start (review on #120): the providers
    /// stay off and the local account signs in. HostingSettingsTests checks the rest.
    /// </summary>
    [Fact]
    public async Task An_enabled_provider_needs_the_public_url()
    {
        await using var root = new RiggingFactory();
        await using var app = root.WithWebHostBuilder(builder => builder
            .UseSetting("Rigging:SignIn:Providers:x:Enabled", "true")
            .UseSetting("Rigging:SignIn:Providers:x:Issuer", "https://x.test")
            .UseSetting("Rigging:SignIn:Providers:x:ClientId", "x")
            .UseSetting("Rigging:SignIn:Providers:x:ClientSecretFile", "/run/secrets/x"));

        using var client = app.CreateClient();
        Assert.False(app.Services.GetRequiredService<SignInSettings>().Providers["x"].Enabled);
    }

    [Fact]
    public async Task Ship_without_a_second_factor_signs_nobody_in()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "pwd"; c["amr"] = new[] { "pwd" }; };
        using var client = fixture.Client();

        using var callback = await SignInAsync(client, "ship", fixture.Ship, "guid-no-mfa");

        Assert.Equal("/signin?status=refused", await NavigationTargetAsync(callback));
        Assert.False(await DbAsync(db => db.AdminLinks.AnyAsync(l => l.Subject == "guid-no-mfa", Ct)));
    }

    [Fact]
    public async Task Two_first_sign_ins_of_one_person_at_once_make_one_account()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        var callbacks = new List<(HttpClient Client, Uri Callback)>();
        for (var i = 0; i < 4; i++)
        {
            var client = fixture.Client();
            using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
            callbacks.Add((client, new Uri(fixture.Ship.Authorize(start.Headers.Location!, "guid-two-tabs"))));
        }

        var answers = await Task.WhenAll(callbacks.Select(c => c.Client.GetAsync(new Uri(c.Callback.PathAndQuery, UriKind.Relative), Ct)));

        // Whichever lose the race land on the sign-in page; none gets an error page.
        Assert.All(answers, a => Assert.True(a.StatusCode is HttpStatusCode.OK or HttpStatusCode.Redirect, a.StatusCode.ToString()));
        Assert.Contains(answers, a => a.StatusCode == HttpStatusCode.OK);
        Assert.Equal(1, await DbAsync(db => db.AdminLinks.CountAsync(l => l.Subject == "guid-two-tabs", Ct)));
        foreach (var (client, _) in callbacks)
        {
            client.Dispose();
        }

        foreach (var answer in answers)
        {
            answer.Dispose();
        }
    }

    [Fact]
    public async Task The_client_secret_goes_in_a_basic_header_and_never_in_the_form()
    {
        fixture.Ship.Claims = c => c["groups"] = new[] { "Domain Users" };
        using var client = fixture.Client();

        using var callback = await SignInAsync(client, "ship", fixture.Ship, "guid-basic");

        // Refused for its groups, which is after the token request succeeded.
        Assert.Equal("/signin?status=refused", await NavigationTargetAsync(callback));
        Assert.StartsWith("Basic ", fixture.Ship.LastTokenRequestAuthorization, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Entra_signs_in_by_tenant_and_object_id_with_a_certificate_assertion()
    {
        var oid = Guid.NewGuid().ToString("D");
        fixture.Entra.Claims = c =>
        {
            c["tid"] = Tenant;
            c["oid"] = oid.ToUpperInvariant();
            c["roles"] = new[] { "Rigging.Admin" };
            c["amr"] = new[] { "pwd", "mfa" };
            c["preferred_username"] = "Entra.Person@example.com";
        };
        using var client = fixture.Client();

        using var callback = await SignInAsync(client, "entra", fixture.Entra, "pairwise-sub-differs-per-app");

        Assert.Equal("/settings", await NavigationTargetAsync(callback));
        var link = await DbAsync(db => db.AdminLinks.SingleAsync(l => l.Provider == "entra" && l.Subject == oid, Ct));
        Assert.Equal($"https://login.microsoftonline.com/{Tenant}/v2.0", link.Issuer);
        Assert.Equal("entra.person", (await DbAsync(db => db.Admins.SingleAsync(a => a.Id == link.AdminId, Ct))).UserName);
        Assert.Null(fixture.Entra.LastTokenRequestAuthorization);
    }

    [Fact]
    public async Task An_entra_admin_linked_with_the_cli_in_upper_case_signs_in_to_that_account()
    {
        var oid = Guid.NewGuid();
        using var output = new StringWriter();
        using var error = new StringWriter();
        var linked = await AdminCli.RunAsync(
            ["admin", "link", "prelinked", "entra", oid.ToString("D").ToUpperInvariant(), $"--Rigging:DataPath={fixture.Root.DataPath}",
             "--Rigging:SignIn:Providers:entra:Preset=entra", $"--Rigging:SignIn:Providers:entra:TenantId={Tenant}"],
            TextReader.Null, output, error);
        Assert.True(linked == 0, error.ToString());
        fixture.Entra.Claims = c =>
        {
            c["tid"] = Tenant;
            c["oid"] = oid.ToString("D");
            c["roles"] = new[] { "Rigging.Admin" };
            c["amr"] = new[] { "pwd", "mfa" };
            c["preferred_username"] = "someone.else@example.com";
        };

        using var callback = await SignInAsync(fixture.Client(), "entra", fixture.Entra, "pairwise-prelinked");

        Assert.Equal("/settings", await NavigationTargetAsync(callback));
        var admin = await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "prelinked", Ct));
        Assert.True(await DbAsync(db => db.AdminSessions.AnyAsync(s => s.AdminId == admin.Id, Ct)));
        Assert.False(await DbAsync(db => db.Admins.AnyAsync(a => a.UserName == "someone.else", Ct)));
    }

    [Theory]
    [InlineData("another tenant")]
    [InlineData("no object id")]
    public async Task Entra_tokens_from_another_tenant_or_without_an_object_id_are_refused(string what)
    {
        fixture.Entra.Claims = c =>
        {
            c["tid"] = what == "another tenant" ? Guid.NewGuid().ToString("D") : Tenant;
            c["oid"] = what == "no object id" ? null : Guid.NewGuid().ToString("D");
            c["roles"] = new[] { "Rigging.Admin" };
            c["amr"] = new[] { "mfa" };
        };
        using var client = fixture.Client();

        using var callback = await SignInAsync(client, "entra", fixture.Entra, "sub-" + what.Replace(' ', '-'));

        Assert.Equal("/signin?status=failed", callback.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Entra_without_mfa_proof_waits_for_approval_then_goes_to_rigging_totp()
    {
        var oid = Guid.NewGuid().ToString("D");
        fixture.Entra.Claims = c => { c["tid"] = Tenant; c["oid"] = oid; c["roles"] = new[] { "Rigging.Admin" }; c["amr"] = new[] { "pwd" }; c["preferred_username"] = "nomfa@example.com"; };
        using var client = fixture.Client();

        using (var first = await SignInAsync(client, "entra", fixture.Entra, "s1"))
        {
            Assert.Equal("/signin?status=pending", await NavigationTargetAsync(first));
        }

        await DbAsync(db => db.Admins.Where(a => a.UserName == "nomfa").ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, AdminStatuses.Active), Ct));
        using var second = await SignInAsync(client, "entra", fixture.Entra, "s1");

        // Rigging's own second factor: the setup, which needs an enrollment code; not signed in yet.
        Assert.Equal(SignInPaths.Setup, await NavigationTargetAsync(second));
        Assert.Null((await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "nomfa", Ct))).AuthorizedUntil);
        using var setup = await client.GetAsync(new Uri(SignInPaths.Setup, UriKind.Relative), Ct);
        Assert.Contains("Enrollment code", await setup.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_the_pinned_key_may_sign()
    {
        fixture.Pinned.Claims = c => { c["groups"] = new[] { "Admins" }; c["amr"] = new[] { "mfa" }; };
        var pinned = fixture.Pinned.SigningKey;
        var next = fixture.PinnedNext;
        try
        {
            using (var ok = await SignInAsync(fixture.Client(), "pinned", fixture.Pinned, "pin-ok"))
            {
                Assert.Equal("/settings", await NavigationTargetAsync(ok));
            }

            // The announced next key is noted for Settings, and a token it signs is refused until it's pinned.
            Assert.Contains(KeyPins.Thumbprint(next), fixture.App.Services.GetRequiredService<OidcKeyNotes>().Unpinned["pinned"]);
            fixture.Pinned.SigningKey = next;
            using var refused = await SignInAsync(fixture.Client(), "pinned", fixture.Pinned, "pin-refused");
            Assert.Equal("/signin?status=failed", refused.Headers.Location?.OriginalString);
        }
        finally
        {
            fixture.Pinned.SigningKey = pinned;
        }
    }

    [Fact]
    public async Task Settings_reads_the_keys_again_so_a_key_announced_later_shows()
    {
        var services = fixture.App.Services;
        var notes = services.GetRequiredService<OidcKeyNotes>();
        var settings = services.GetRequiredService<SignInSettings>();
        // Read once, as a sign-in would, before the provider announces its next key.
        await services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>>()
            .Get("oidc-rotating").ConfigurationManager!.GetConfigurationAsync(Ct);
        var next = FakeOidcProvider.NewKey("announced-later");
        fixture.Rotating.JwksKeys = [fixture.Rotating.SigningKey, next];

        // Opening Settings reads them afresh: at most once a minute, so past any page another test opened.
        fixture.Time.Shift = fixture.NextFreshReadShift();
        try
        {
            await notes.NoteAllAsync(settings, Ct);
        }
        finally
        {
            fixture.Time.Shift = TimeSpan.Zero;
        }

        Assert.Contains(KeyPins.Thumbprint(next), notes.Unpinned["rotating"]);
    }

    [Fact]
    public async Task Settings_opens_whatever_a_provider_answers_for_its_keys()
    {
        var services = fixture.App.Services;
        fixture.Rotating.HtmlDiscovery = true;
        fixture.Time.Shift = fixture.NextFreshReadShift();
        try
        {
            await services.GetRequiredService<OidcKeyNotes>().NoteAllAsync(services.GetRequiredService<SignInSettings>(), Ct);
        }
        finally
        {
            fixture.Time.Shift = TimeSpan.Zero;
            fixture.Rotating.HtmlDiscovery = false;
        }
    }

    [Fact]
    public void A_key_the_pins_refuse_is_noted_so_it_can_be_pinned()
    {
        var parameters = fixture.App.Services.GetRequiredService<Microsoft.Extensions.Options.IOptionsMonitor<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>>()
            .Get("oidc-pinned").TokenValidationParameters;
        var rotated = FakeOidcProvider.NewKey("rotated-without-warning");

        Assert.True(parameters.IssuerSigningKeyValidator(fixture.Pinned.SigningKey, null, parameters));
        Assert.False(parameters.IssuerSigningKeyValidator(rotated, null, parameters));
        Assert.Contains(KeyPins.Thumbprint(rotated), fixture.App.Services.GetRequiredService<OidcKeyNotes>().Unpinned["pinned"]);
    }

    [Fact]
    public async Task An_error_from_the_provider_is_audited_and_lands_on_the_sign_in_page()
    {
        using var client = fixture.Client();
        using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
        var state = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(start.Headers.Location!.Query)["state"];

        using var callback = await client.GetAsync(new Uri($"/signin/oidc/ship/callback?error=access_denied&state={Uri.EscapeDataString(state!)}", UriKind.Relative), Ct);

        Assert.Equal("/signin?status=failed", callback.Headers.Location?.OriginalString);
        Assert.True(await DbAsync(db => db.Audit.AnyAsync(a => a.Action == "admin.signin.failed" && a.Details == "ship: the provider answered access_denied", Ct)));
        using var page = await client.GetAsync(callback.Headers.Location, Ct);
        Assert.Contains("That didn&#x27;t work.", await page.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Signing_out_of_an_oidc_session_goes_on_to_the_provider()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        var cookies = new CookieContainer();
        using var client = fixture.Client(cookies);
        using (await SignInAsync(client, "ship", fixture.Ship, "guid-logout"))
        {
        }

        var token = cookies.GetCookies(new Uri("https://localhost"))["__Host-rigging"]!.Value;
        var admin = await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "guid-logout", Ct));
        using var signOut = await WebAuth.WebAuthSupport.PostAsAdminAsync(fixture.App, fixture.Client(), SignInPaths.SignOut, admin, token);
        var target = new Uri(await NavigationTargetAsync(signOut));

        Assert.Equal("https://ship.test/logout", target.GetLeftPart(UriPartial.Path));
        var query = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(target.Query);
        Assert.Equal("https://localhost/signin", query["post_logout_redirect_uri"]);
        Assert.Equal("rigging", query["client_id"]);
        Assert.Equal("guid-logout", new JsonWebToken(query["id_token_hint"]!).Subject);
        Assert.True(await DbAsync(db => db.AdminSessions.AnyAsync(s => s.AdminId == admin.Id && s.RevokedAt != null, Ct)));
        using var after = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
    }

    [Fact]
    public async Task A_session_from_the_providers_old_issuer_signs_out_here_only()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        var cookies = new CookieContainer();
        using var client = fixture.Client(cookies);
        using (await SignInAsync(client, "ship", fixture.Ship, "guid-repointed"))
        {
        }

        // As if Providers:ship had pointed at another issuer when this session began.
        var admin = await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "guid-repointed", Ct));
        await DbAsync(db => db.AdminSessions.Where(s => s.AdminId == admin.Id).ExecuteUpdateAsync(s => s.SetProperty(x => x.ProviderIssuer, "https://old-ship.test"), Ct));
        var token = cookies.GetCookies(new Uri("https://localhost"))["__Host-rigging"]!.Value;

        using var signOut = await WebAuth.WebAuthSupport.PostAsAdminAsync(fixture.App, fixture.Client(), SignInPaths.SignOut, admin, token);

        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        Assert.Equal(SignInPaths.SignIn, signOut.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task The_sign_in_page_offers_each_provider_and_none_while_sso_is_off()
    {
        using var client = fixture.Client();
        var page = await client.GetStringAsync(new Uri("/signin?returnUrl=%2Fapps", UriKind.Relative), Ct);
        Assert.Contains("href=\"/signin/oidc/ship?returnUrl=%2Fapps\"", page, StringComparison.Ordinal);
        Assert.Contains("Sign in with Microsoft", page, StringComparison.Ordinal);

        await DbAsync(async db => { await SsoSwitch.SetAsync(db, off: true, DateTimeOffset.UtcNow, Ct); return await db.SaveChangesAsync(Ct); });
        try
        {
            Assert.DoesNotContain("Sign in with", await client.GetStringAsync(new Uri("/signin", UriKind.Relative), Ct), StringComparison.Ordinal);
            using var start = await client.GetAsync(new Uri("/signin/oidc/ship", UriKind.Relative), Ct);
            Assert.Equal("/signin?status=off", start.Headers.Location?.OriginalString);
        }
        finally
        {
            await DbAsync(async db => { await SsoSwitch.SetAsync(db, off: false, DateTimeOffset.UtcNow, Ct); return await db.SaveChangesAsync(Ct); });
        }
    }

    private async Task<T> DbAsync<T>(Func<RiggingDb, Task<T>> action)
    {
        await using var scope = fixture.App.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }
}

/// <summary>The OwnWaters sign-in profile's <c>idToken</c> and <c>pkce</c> vectors (tests/vectors/README.md).</summary>
public sealed class ProfileVectorR2Tests
{
    private static readonly JsonElement Vectors =
        JsonElement.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "vectors", "ownwaters-sign-in-vectors.json")));

    public static TheoryData<string> IdTokenCases =>
        [.. Vectors.GetProperty("idToken").GetProperty("cases").EnumerateArray().Select(c => c.GetProperty("name").GetString()!)];

    [Theory]
    [MemberData(nameof(IdTokenCases))]
    public void Id_token(string name)
    {
        var section = Vectors.GetProperty("idToken");
        var context = section.GetProperty("context");
        var baseCase = section.GetProperty("base");
        var testCase = section.GetProperty("cases").EnumerateArray().Single(c => c.GetProperty("name").GetString() == name);

        var header = Merge(baseCase.GetProperty("header"), testCase, "header");
        var claims = Merge(baseCase.GetProperty("claims"), testCase, "claims");
        var admin = (testCase.TryGetProperty("admin", out var a) ? a : baseCase.GetProperty("admin")).GetBoolean();
        var maxAgeElement = testCase.TryGetProperty("maxAge", out var m) ? m : baseCase.GetProperty("maxAge");
        var prompt = testCase.TryGetProperty("prompt", out var p) ? p.GetString() : null;
        var expect = new IdTokenExpectations(
            context.GetProperty("issuer").GetString()!,
            context.GetProperty("clientId").GetString()!,
            [.. context.GetProperty("trustedAudiences").EnumerateArray().Select(t => t.GetString()!)],
            context.GetProperty("nonce").GetString(),
            DateTimeOffset.FromUnixTimeSeconds(context.GetProperty("now").GetInt64()),
            maxAgeElement.ValueKind == JsonValueKind.Number ? maxAgeElement.GetInt64() : null,
            admin,
            RequestedAt: testCase.TryGetProperty("requestedAt", out var requested) ? DateTimeOffset.FromUnixTimeSeconds(requested.GetInt64()) : null);

        var refusal = IdTokenRules.Refusal(header, claims, expect);

        var expected = testCase.GetProperty("expect");
        Assert.Equal(expected.ValueKind == JsonValueKind.String ? null : expected.GetProperty("reject").GetString(), refusal);
    }

    [Fact]
    public void Pkce()
    {
        var pkce = Vectors.GetProperty("pkce").EnumerateArray().Single();
        Assert.Equal(pkce.GetProperty("challenge").GetString(), Rigging.Web.Auth.Pkce.Challenge(pkce.GetProperty("verifier").GetString()!));
    }

    // The profile's §7: a case's keys replace the base's one level deep, and a key set to null is removed.
    private static JsonElement Merge(JsonElement baseValues, JsonElement testCase, string property)
    {
        var merged = baseValues.EnumerateObject().ToDictionary(p => p.Name, p => (JsonElement?)p.Value, StringComparer.Ordinal);
        if (testCase.TryGetProperty(property, out var changes) && changes.ValueKind == JsonValueKind.Object)
        {
            foreach (var change in changes.EnumerateObject())
            {
                merged[change.Name] = change.Value.ValueKind == JsonValueKind.Null ? null : change.Value;
            }
        }

        return JsonSerializer.SerializeToElement(merged.Where(p => p.Value is not null).ToDictionary(p => p.Key, p => p.Value!.Value));
    }
}
