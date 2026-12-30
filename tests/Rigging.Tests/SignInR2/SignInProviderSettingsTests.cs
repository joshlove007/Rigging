using System.Net;
using System.Security.Cryptography.X509Certificates;
using IDataProtectionProvider = Microsoft.AspNetCore.DataProtection.IDataProtectionProvider;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Rigging.Tests.WebAuth;
using Rigging.Web.Auth;
using Rigging.Web.Auth.Profiles;
using Rigging.Web.Data;
using static Rigging.Tests.SignInR2.OidcFixture;

namespace Rigging.Tests.SignInR2;

/// <summary>Providers set up in Settings: imported once, changed without a restart, and automatic sign-in.</summary>
public sealed class SignInProviderSettingsTests : IAsyncLifetime
{
    private readonly OidcFixture _fixture = new();

    private SignInProviderStore Store => _fixture.App.Services.GetRequiredService<SignInProviderStore>();

    private SignInSettings Settings => _fixture.App.Services.GetRequiredService<SignInSettings>();

    public ValueTask InitializeAsync() => ValueTask.CompletedTask;

    public ValueTask DisposeAsync() => _fixture.DisposeAsync();

    [Fact]
    public async Task Configured_providers_are_imported_once_and_then_the_database_wins()
    {
        Assert.Contains("down", Settings.Providers.Keys);
        Assert.Null(await Store.DeleteAsync("down", "admin test", null, Ct));

        // A restart with the same settings, one of them now broken: the deleted provider stays deleted, the broken one no
        // longer matters, and the imported certificate file still works.
        await using var restarted = _fixture.App.WithWebHostBuilder(b => b.UseSetting("Rigging:SignIn:Providers:ship:RecheckHours", "99"));
        using var client = restarted.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        _fixture.Entra.Claims = c => { c["roles"] = new[] { "Rigging.Admin" }; c["tid"] = Tenant; c["oid"] = "0f4e2a77-0000-4000-8000-0000000000aa"; c["amr"] = new[] { "mfa" }; };

        using var callback = await SignInAsync(client, "entra", _fixture.Entra, "entra-sub");

        Assert.DoesNotContain("down", restarted.Services.GetRequiredService<SignInSettings>().Providers.Keys);
        Assert.Equal("/settings", await NavigationTargetAsync(callback));
    }

    [Fact]
    public async Task A_provider_saved_in_settings_signs_people_in_at_once_and_disabling_it_ends_access()
    {
        var added = SignInSettings.NewProvider("added", null) with
        {
            Enabled = true,
            Issuer = "https://ship.test",
            ClientId = "rigging",
            GroupMappings = new Dictionary<string, string> { ["Rigging-Admins"] = "admin" },
        };
        Assert.Null(await Store.SaveAsync(added, Secret, create: true, "admin test", null, Ct));
        var row = await DbAsync(db => db.Settings.SingleAsync(s => s.Key == "signin.provider.added", Ct));
        Assert.DoesNotContain(Secret, row.Value, StringComparison.Ordinal);

        _fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["amr"] = new[] { "mfa" }; };
        using var client = _fixture.Client();
        using var callback = await SignInAsync(client, "added", _fixture.Ship, "guid-added");
        Assert.Equal("/settings", await NavigationTargetAsync(callback));
        using (var request = new HttpRequestMessage(HttpMethod.Get, "/settings/sign-in/added"))
        {
            request.Headers.Add("Sec-Fetch-Dest", "document");
            using var page = await client.SendAsync(request, Ct);
            var html = await page.Content.ReadAsStringAsync(Ct);
            Assert.Contains("https://localhost/signin/oidc/added/callback", html, StringComparison.Ordinal);
            Assert.DoesNotContain(Secret, html, StringComparison.Ordinal);
        }

        var saved = Settings.Provider("added")!;
        // The stored secret never goes to a different address.
        Assert.Equal(
            "Enter the client secret again: the provider's address changed.",
            await Store.SaveAsync(saved with { Issuer = "https://elsewhere.test" }, null, create: false, "admin test", null, Ct));

        var generation = (await DbAsync(db => SsoSwitch.ReadAsync(db, Ct))).Generation;
        Assert.Null(await Store.SaveAsync(saved with { Enabled = false }, null, create: false, "admin test", null, Ct));
        // Attempts under way, first-time ones too, can't finish.
        Assert.True((await DbAsync(db => SsoSwitch.ReadAsync(db, Ct))).Generation > generation);
        using var challenge = await client.GetAsync(new Uri("/signin/oidc/added", UriKind.Relative), Ct);
        Assert.DoesNotContain("ship.test", challenge.Headers.Location?.OriginalString ?? string.Empty, StringComparison.Ordinal);
        using var after = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
    }

    [Fact]
    public async Task Automatic_sign_in_redirects_except_for_the_local_form_a_failure_or_a_sign_out()
    {
        await Store.SetAutoAsync("ship", "admin test", null, Ct);
        using var signedIn = _fixture.CookielessClient();
        var admin = new Admin { UserName = "josh", CreatedAt = DateTimeOffset.UtcNow, CredentialStamp = "s" };
        var token = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16));
        await using (var scope = _fixture.App.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            db.Admins.Add(admin);
            await db.SaveChangesAsync(Ct);
            db.AdminSessions.Add(new AdminSession
            {
                Id = AdminSessions.HashToken(token), AdminId = admin.Id, CreatedAt = DateTimeOffset.UtcNow,
                LastSeenAt = DateTimeOffset.UtcNow, ExpiresAt = DateTimeOffset.UtcNow.AddHours(1),
            });
            await db.SaveChangesAsync(Ct);
        }

        using (var client = _fixture.Client())
        {
            using var first = await client.GetAsync(new Uri("/signin?returnUrl=%2Faudit", UriKind.Relative), Ct);
            Assert.Equal("/signin/oidc/ship?returnUrl=%2Faudit", Path(first.Headers.Location));
            // Straight back (a failure that didn't say so, or Back in the browser): the page, not another redirect.
            using var again = await client.GetAsync(new Uri("/signin", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        }

        foreach (var path in new[] { "/signin?local=1", "/signin?status=failed" })
        {
            using var client = _fixture.Client();
            using var page = await client.GetAsync(new Uri(path, UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        }

        using var signOut = await WebAuthSupport.PostAsAdminAsync(_fixture.App, signedIn, "/signout", admin, token);
        var cookie = signOut.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith(AutoSignIn.SignedOutCookie, StringComparison.Ordinal));
        using var request = new HttpRequestMessage(HttpMethod.Get, "/signin");
        request.Headers.Add("Cookie", cookie.Split(';')[0]);
        using var afterSignOut = await signedIn.SendAsync(request, Ct);
        Assert.Equal(HttpStatusCode.OK, afterSignOut.StatusCode);
    }

    [Fact]
    public async Task A_certificate_made_in_settings_signs_the_token_request()
    {
        Assert.Null(await Store.CreateCertificateAsync("entra", "admin test", null, Ct));
        _fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        using var client = _fixture.Client();
        using (var callback = await SignInAsync(client, "ship", _fixture.Ship, "guid-cert"))
        {
            await NavigationTargetAsync(callback);
        }

        var cer = await client.GetByteArrayAsync(new Uri("/settings/sign-in/entra/certificate.cer", UriKind.Relative), Ct);
        using var certificate = X509CertificateLoader.LoadCertificate(cer);
        Assert.False(certificate.HasPrivateKey);
        _fixture.Entra.CheckAssertion = (assertion, endpoint) => new JsonWebTokenHandler().ValidateTokenAsync(assertion, new TokenValidationParameters
        {
            ValidIssuer = "entra-client",
            ValidAudience = endpoint,
            IssuerSigningKey = new X509SecurityKey(certificate),
        }).GetAwaiter().GetResult().IsValid;
        _fixture.Entra.Claims = c => { c["roles"] = new[] { "Rigging.Admin" }; c["tid"] = Tenant; c["oid"] = "0f4e2a77-0000-4000-8000-0000000000bb"; c["amr"] = new[] { "mfa" }; };

        using var entraClient = _fixture.Client();
        using var entra = await SignInAsync(entraClient, "entra", _fixture.Entra, "entra-cert");
        Assert.Equal("/settings", await NavigationTargetAsync(entra));
        // The keys that sign this app's tokens, not just the tenant's (HomePort).
        Assert.Contains(_fixture.Backchannel.Requests, r => r.Query == "?appid=entra-client");
    }

    [Fact]
    public async Task An_existing_local_admin_is_linked_by_name_only_when_allowed_with_proof_of_mfa_and_another_local_admin_remains()
    {
        await AddLocalAdminAsync("lina");
        var ship = Settings.Provider("ship")!;
        Assert.Null(await Store.SaveAsync(ship with { LinkByUserName = true }, null, create: false, "admin test", null, Ct));
        _fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["preferred_username"] = "lina@example.com"; c["acr"] = "mfa"; };

        using (var alone = await SignInAsync(_fixture.Client(), "ship", _fixture.Ship, "guid-lina"))
        {
            Assert.Equal("/signin?status=refused", await NavigationTargetAsync(alone));
        }

        await AddLocalAdminAsync("spare");
        using var linked = await SignInAsync(_fixture.Client(), "ship", _fixture.Ship, "guid-lina");

        Assert.Equal("/settings", await NavigationTargetAsync(linked));
        var after = await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "lina", Ct));
        Assert.Equal((null, "oidc:ship"), (after.PasswordHash, after.Origin));
    }

    [Fact]
    public async Task Link_my_account_links_the_signed_in_admin_and_groups_can_come_from_userinfo()
    {
        var container = new CookieContainer();
        var admin = await AddLocalAdminAsync("kim");
        await AddLocalAdminAsync("spare");
        var token = "kim-session-token";
        var sessionId = AdminSessions.HashToken(token);
        await DbAsync(async db =>
        {
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession { Id = sessionId, AdminId = admin, CreatedAt = now, LastSeenAt = now, ExpiresAt = now.AddHours(1) });
            return await db.SaveChangesAsync(Ct);
        });
        container.Add(new Uri("https://localhost"), new Cookie("__Host-rigging", token, "/") { Secure = true });
        using var client = _fixture.Client(container);
        var intent = AccountLinker.Intent(_fixture.App.Services.GetRequiredService<IDataProtectionProvider>(), sessionId);
        // Groups only in userinfo, as some homelab providers send them.
        _fixture.Ship.UserInfo = new() { ["groups"] = new[] { "Rigging-Admins" } };
        _fixture.Ship.Claims = c => c["acr"] = "mfa";
        try
        {
            // Without the account page's intent (another site, a sibling subdomain), nothing starts.
            using (var forged = await client.GetAsync(new Uri("/signin/oidc/ship?link=made-up", UriKind.Relative), Ct))
            {
                Assert.Equal("/account?result=expired", Path(forged.Headers.Location));
            }

            using var start = await client.GetAsync(new Uri($"/signin/oidc/ship?link={Uri.EscapeDataString(intent)}", UriKind.Relative), Ct);
            var callback = new Uri(_fixture.Ship.Authorize(start.Headers.Location!, "guid-kim"));
            using var done = await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct);

            Assert.Equal("/signin?status=linked", await NavigationTargetAsync(done));
            var link = await DbAsync(db => db.AdminLinks.SingleAsync(l => l.AdminId == admin, Ct));
            Assert.Equal(("ship", "guid-kim", LinkGrants.Cli), (link.Provider, link.Subject, link.Grant));
        }
        finally
        {
            _fixture.Ship.UserInfo = null;
        }
    }

    private Task<int> AddLocalAdminAsync(string name) => DbAsync(async db =>
    {
        var admin = new Admin { UserName = name, PasswordHash = "x", TotpSecretProtected = "y", CredentialStamp = "s", CreatedAt = DateTimeOffset.UtcNow };
        db.Admins.Add(admin);
        await db.SaveChangesAsync(Ct);
        return admin.Id;
    });

    [Fact]
    public async Task A_back_channel_logout_ends_the_session_once()
    {
        Assert.Null(await Store.SaveAsync(Settings.Provider("ship")! with { BackChannelLogout = true }, null, create: false, "admin test", null, Ct));
        _fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        using var client = _fixture.Client();
        using (var callback = await SignInAsync(client, "ship", _fixture.Ship, "guid-bcl"))
        {
            await NavigationTargetAsync(callback);
        }

        string Token(RsaSecurityKey key) => new JsonWebTokenHandler().CreateToken(new SecurityTokenDescriptor
        {
            Issuer = "https://ship.test",
            Audience = "rigging",
            IssuedAt = DateTime.UtcNow,
            Expires = DateTime.UtcNow.AddMinutes(2),
            Claims = new Dictionary<string, object>
            {
                ["sid"] = "provider-session-guid-bcl",
                ["jti"] = Guid.NewGuid().ToString(),
                ["events"] = new Dictionary<string, object> { ["http://schemas.openid.net/event/backchannel-logout"] = new Dictionary<string, object>() },
            },
            SigningCredentials = new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
        async Task<HttpStatusCode> LogoutAsync(string token)
        {
            using var provider = _fixture.CookielessClient();
            using var content = new FormUrlEncodedContent(new Dictionary<string, string> { ["logout_token"] = token });
            using var response = await provider.PostAsync(new Uri("/signin/oidc/ship/backchannel", UriKind.Relative), content, Ct);
            return response.StatusCode;
        }

        Assert.Equal(HttpStatusCode.BadRequest, await LogoutAsync(Token(FakeOidcProvider.NewKey("key-1"))));
        using (var before = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct))
        {
            Assert.Equal(HttpStatusCode.OK, before.StatusCode);
        }

        var good = Token(_fixture.Ship.SigningKey);
        Assert.Equal(HttpStatusCode.OK, await LogoutAsync(good));
        Assert.Equal(HttpStatusCode.BadRequest, await LogoutAsync(good));
        using var after = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
    }

    [Fact]
    public async Task Provider_buttons_only_keeps_the_local_form_behind_local_1()
    {
        var page = _fixture.App.Services.GetRequiredService<SignInPageStore>();
        Assert.Contains("http", await page.SaveAsync(new SignInPageSettings { ResetUrl = "javascript:alert(1)" }, null, false, "admin test", null, Ct), StringComparison.Ordinal);
        Assert.Null(await page.SaveAsync(new SignInPageSettings { Layout = SignInPageSettings.LayoutSsoOnly }, null, false, "admin test", null, Ct));
        using var client = _fixture.Client();

        Assert.DoesNotContain("signin-password", await client.GetStringAsync(new Uri("/signin", UriKind.Relative), Ct), StringComparison.Ordinal);
        Assert.Contains("signin-password", await client.GetStringAsync(new Uri("/signin?local=1", UriKind.Relative), Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_providers_name_and_picture_are_shown_until_the_person_picks_their_own()
    {
        var pixel = Convert.FromBase64String("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=");
        var pictures = new PictureHandler(pixel);
        await using var app = _fixture.App.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            s.AddHttpClient<AvatarHttp>().ConfigurePrimaryHttpMessageHandler(() => pictures)));
        _fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; c["name"] = "Sam Ship"; c["picture"] = "https://pictures.test/sam.png"; };

        async Task SignIn()
        {
            using var client = app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
            using var callback = await SignInAsync(client, "ship", _fixture.Ship, "guid-sam");
            await NavigationTargetAsync(callback);
        }

        await SignIn();
        var sam = await DbAsync(db => db.Admins.SingleAsync(a => a.UserName == "guid-sam", Ct));
        Assert.Equal("Sam Ship", sam.DisplayName);
        Assert.NotNull(sam.Picture);
        Assert.Equal("https://pictures.test/sam.png", Assert.Single(pictures.Requests));

        await DbAsync(db => db.Admins.Where(a => a.Id == sam.Id).ExecuteUpdateAsync(
            s => s.SetProperty(a => a.DisplayName, "Sammy").SetProperty(a => a.DisplayNameChosen, true).SetProperty(a => a.Picture, "upload-00000000000000000000000000000000.png"), Ct));
        await SignIn();
        sam = await DbAsync(db => db.Admins.SingleAsync(a => a.Id == sam.Id, Ct));
        Assert.Equal(("Sammy", "upload-00000000000000000000000000000000.png"), (sam.DisplayName, sam.Picture));
    }

    private sealed class PictureHandler(byte[] picture) : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request.RequestUri!.AbsoluteUri);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(picture) });
        }
    }

    private async Task<T> DbAsync<T>(Func<RiggingDb, Task<T>> read)
    {
        await using var scope = _fixture.App.Services.CreateAsyncScope();
        return await read(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }

    private static string? Path(Uri? location) => location is null ? null
        : location.IsAbsoluteUri ? location.PathAndQuery : location.OriginalString;
}
