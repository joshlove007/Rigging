using System.Net;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

public sealed class SessionTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public async Task Anonymous_page_request_goes_to_sign_in()
    {
        using var client = Client(factory);

        using var response = await client.GetAsync(new Uri("/apps", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/signin?returnUrl=%2Fapps", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Anonymous_api_request_gets_401()
    {
        using var client = Client(factory);

        using var response = await client.GetAsync(new Uri("/api/v1/anything", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Agent_pairing_is_reachable_without_a_session()
    {
        using var client = Client(factory);
        using var body = new StringContent("{}", System.Text.Encoding.UTF8, "application/json");

        using var response = await client.PostAsync(new Uri("/agent/v1/pair", UriKind.Relative), body, Ct);

        // The endpoint itself answers (a bad request), instead of the admin policy's 401 or a redirect to sign-in.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Healthz_and_sign_in_page_are_open()
    {
        using var client = Client(factory);

        using var health = await client.GetAsync(new Uri("/healthz", UriKind.Relative), Ct);
        using var signIn = await client.GetAsync(new Uri("/signin", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
    }

    [Fact]
    public async Task Valid_session_opens_pages_and_slides_its_expiry()
    {
        var (admin, _) = await CreateAdminAsync(factory, "valid");
        var token = await AddSessionAsync(factory, admin.Id, s =>
        {
            s.LastSeenAt = DateTimeOffset.UtcNow.AddHours(-2);
            s.ExpiresAt = DateTimeOffset.UtcNow.AddHours(10);
        });
        using var client = Client(factory, cookies: false);

        using var response = await GetWithSessionAsync(client, "/apps", token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Apps", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        var session = await WithDbAsync(factory, db => db.AdminSessions.SingleAsync(s => s.Id == AdminSessions.HashToken(token), Ct));
        Assert.True(session.ExpiresAt > DateTimeOffset.UtcNow.AddHours(11.9));
    }

    [Fact]
    public async Task Home_is_the_overview()
    {
        var (admin, _) = await CreateAdminAsync(factory, "home");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var response = await GetWithSessionAsync(client, "/", token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(">Overview</", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    public static TheoryData<string> EndedSessions => ["expired", "too old", "revoked", "disabled"];

    [Theory]
    [MemberData(nameof(EndedSessions))]
    public async Task Ended_session_is_signed_out(string how)
    {
        var (admin, _) = await CreateAdminAsync(factory, "ended-" + how.Replace(' ', '-'));
        var token = await AddSessionAsync(factory, admin.Id, s =>
        {
            switch (how)
            {
                case "expired":
                    s.ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1);
                    break;
                case "too old":
                    s.CreatedAt = DateTimeOffset.UtcNow.AddDays(-8);
                    break;
                case "revoked":
                    s.RevokedAt = DateTimeOffset.UtcNow.AddMinutes(-1);
                    break;
            }
        });
        if (how == "disabled")
        {
            await WithDbAsync(factory, db => db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(a => a.SetProperty(x => x.Disabled, true), Ct));
        }

        using var client = Client(factory, cookies: false);
        using var response = await GetWithSessionAsync(client, "/apps", token);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(SignInPaths.SignIn, response.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Live_pages_recheck_the_session_before_a_write()
    {
        var (admin, _) = await CreateAdminAsync(factory, "writer");
        var token = await AddSessionAsync(factory, admin.Id);
        var user = AdminClaims.Principal(admin.Id, admin.UserName, AdminSessions.HashToken(token), AdminSessionHandler.SchemeName);

        Assert.Equal("admin writer", await WithDbAsync(factory, db => LiveSession.ActorAsync(db, user, Ct)));

        await WithDbAsync(factory, db => AdminSessions.RevokeAsync(db, AdminSessions.HashToken(token), Ct));
        Assert.Null(await WithDbAsync(factory, db => LiveSession.ActorAsync(db, user, Ct)));
        Assert.Null(await WithDbAsync(factory, db => LiveSession.ActorAsync(db, new System.Security.Claims.ClaimsPrincipal(), Ct)));

        var other = await AddSessionAsync(factory, admin.Id);
        var otherUser = AdminClaims.Principal(admin.Id, admin.UserName, AdminSessions.HashToken(other), AdminSessionHandler.SchemeName);
        await WithDbAsync(factory, db => db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(a => a.SetProperty(x => x.Disabled, true), Ct));
        Assert.Null(await WithDbAsync(factory, db => LiveSession.ActorAsync(db, otherUser, Ct)));
    }

    [Fact]
    public async Task Sign_out_revokes_the_session()
    {
        var (admin, _) = await CreateAdminAsync(factory, "leaving");
        var token = await AddSessionAsync(factory, admin.Id);
        var other = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var response = await PostAsAdminAsync(factory, client, SignInPaths.SignOut, admin, token);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(SignInPaths.SignIn, response.Headers.Location?.OriginalString);
        using var after = await GetWithSessionAsync(client, "/apps", token);
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
        using var stillIn = await GetWithSessionAsync(client, "/apps", other);
        Assert.Equal(HttpStatusCode.OK, stillIn.StatusCode);
        Assert.True(await WithDbAsync(factory, db => db.Audit.AnyAsync(a => a.Action == "admin.signout" && a.Actor == "admin leaving", Ct)));
    }

    [Fact]
    public async Task Sign_out_everywhere_revokes_every_session_of_the_admin()
    {
        var (admin, _) = await CreateAdminAsync(factory, "everywhere");
        var (bystander, _) = await CreateAdminAsync(factory, "bystander");
        var token = await AddSessionAsync(factory, admin.Id);
        var other = await AddSessionAsync(factory, admin.Id);
        var unrelated = await AddSessionAsync(factory, bystander.Id);
        using var client = Client(factory, cookies: false);

        using var response = await PostAsAdminAsync(factory, client, SignInPaths.SignOutEverywhere, admin, token);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        using var first = await GetWithSessionAsync(client, "/apps", token);
        using var second = await GetWithSessionAsync(client, "/apps", other);
        using var third = await GetWithSessionAsync(client, "/apps", unrelated);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, second.StatusCode);
        Assert.Equal(HttpStatusCode.OK, third.StatusCode);
    }

    [Fact]
    public async Task Sign_out_without_antiforgery_token_is_refused()
    {
        var (admin, _) = await CreateAdminAsync(factory, "forged");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, SignInPaths.SignOut) { Content = new FormUrlEncodedContent([]) };
        request.Headers.Add("Cookie", $"__Host-rigging={token}");

        using var response = await client.SendAsync(request, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var after = await GetWithSessionAsync(client, "/apps", token);
        Assert.Equal(HttpStatusCode.OK, after.StatusCode);
    }
}
