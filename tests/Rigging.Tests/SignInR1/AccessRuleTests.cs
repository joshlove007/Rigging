using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Api;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Hosting;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.SignInR1;

/// <summary>
/// Rigging with the break-glass admin limited to 192.168.0.0/16, and the client address taken from an
/// <c>X-Test-Client</c> header (as if it were the TCP peer).
/// </summary>
public sealed class LanFixture : IAsyncDisposable
{
    public LanFixture() =>
        App = Root.WithWebHostBuilder(builder => builder
            .UseSetting("Rigging:SignIn:LocalNetworks", "192.168.0.0/16")
            .UseSetting("Rigging:SignIn:Providers:entra:Preset", "entra")
            .UseSetting("Rigging:SignIn:Providers:entra:Enabled", "true")
            .UseSetting("Rigging:SignIn:Providers:entra:TenantId", "00000000-0000-0000-0000-000000000001")
            .ConfigureTestServices(services => services.AddSingleton<IStartupFilter, TestPeer>()));

    public RiggingFactory Root { get; } = new();

    public WebApplicationFactory<Program> App { get; }

    public async ValueTask DisposeAsync()
    {
        await App.DisposeAsync();
        await Root.DisposeAsync();
    }

    private sealed class TestPeer : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((http, nextMiddleware) =>
            {
                if (IPAddress.TryParse(http.Request.Headers["X-Test-Client"].ToString(), out var address))
                {
                    http.Connection.RemoteIpAddress = address;
                }

                return nextMiddleware(http);
            });
            next(app);
        };
    }
}

/// <summary>
/// The break-glass admin works only from <c>LocalNetworks</c>, on every request and token (decision 4); an external
/// admin works only inside its authorization deadline (docs/design-signin.md §4).
/// </summary>
public sealed class AccessRuleTests(LanFixture fixture) : IClassFixture<LanFixture>
{
    private const string Lan = "192.168.1.20";
    private const string Outside = "203.0.113.5";

    [Fact]
    public async Task A_break_glass_session_works_only_from_the_local_network()
    {
        var (admin, _) = await CreateAdminAsync(fixture.Root, "glass-session");
        var token = await AddSessionAsync(fixture.Root, admin.Id);
        using var client = Client();

        using var fromLan = await GetAsync(client, "/settings", Lan, session: token);
        using var fromOutside = await GetAsync(client, "/settings", Outside, session: token);

        Assert.Equal(HttpStatusCode.OK, fromLan.StatusCode);
        Assert.Contains("signed in with a local break-glass account", await fromLan.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.Redirect, fromOutside.StatusCode);
        Assert.StartsWith(SignInPaths.SignIn, fromOutside.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_break_glass_password_from_outside_is_not_even_checked()
    {
        await CreateAdminAsync(fixture.Root, "glass-outside");
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();

        var outside = Http(scope, Outside);
        AdminPasswords.DerivationsOnThisThread = 0;
        Assert.Equal(SignInResult.Failed, await flow.CheckPasswordAsync(outside, "glass-outside", Password, "/"));
        Assert.Equal(1, AdminPasswords.DerivationsOnThisThread);
        Assert.Equal(SignInResult.NeedsCode, await flow.CheckPasswordAsync(Http(scope, Lan), "glass-outside", Password, "/"));

        var audit = await WithDbAsync(fixture.Root, db => db.Audit.Where(a => a.Action == "admin.signin.failed").Select(a => a.Details).ToListAsync(Ct));
        Assert.Contains("admin glass-outside, break-glass sign-in from outside the local networks", audit);
    }

    [Fact]
    public async Task A_break_glass_sign_in_started_on_the_lan_cannot_be_finished_from_outside()
    {
        var (_, secret) = await CreateAdminAsync(fixture.Root, "glass-carried");
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var lan = Http(scope, Lan);
        Assert.Equal(SignInResult.NeedsCode, await flow.CheckPasswordAsync(lan, "glass-carried", Password, "/"));
        var cookie = lan.Response.Headers.SetCookie.Select(c => c!).Single(c => c.StartsWith("rigging-pending=", StringComparison.Ordinal));

        var outside = Http(scope, Outside);
        outside.Request.Headers.Cookie = cookie[..cookie.IndexOf(';', StringComparison.Ordinal)];
        Assert.Null(await flow.ReadPendingAsync(outside));
        var carried = await flow.ReadPendingAsync(WithCookie(Http(scope, Lan), cookie));
        Assert.NotNull(carried);
        Assert.Equal(SignInResult.Failed, await flow.VerifyCodeAsync(Http(scope, Outside), carried, CodeNow(secret)));
        Assert.Equal(0, await WithDbAsync(fixture.Root, db => db.AdminSessions.CountAsync(s => s.AdminId == carried.Admin.Id, Ct)));
    }

    [Fact]
    public async Task A_break_glass_cookie_used_from_outside_does_not_keep_its_session_alive()
    {
        var (admin, _) = await CreateAdminAsync(fixture.Root, "glass-idle");
        var earlier = DateTimeOffset.UtcNow.AddMinutes(-10);
        var token = await AddSessionAsync(fixture.Root, admin.Id, s => s.LastSeenAt = earlier);
        using var client = Client();

        using (await GetAsync(client, "/settings", Outside, session: token))
        {
            Assert.Equal(earlier, await LastSeenAsync());
        }

        using (await GetAsync(client, "/settings", Lan, session: token))
        {
            Assert.NotEqual(earlier, await LastSeenAsync());
        }

        Task<DateTimeOffset> LastSeenAsync() => WithDbAsync(fixture.Root, db =>
            db.AdminSessions.Where(s => s.AdminId == admin.Id).Select(s => s.LastSeenAt).SingleAsync(Ct));
    }

    [Fact]
    public async Task An_empty_password_is_refused_before_anything_else()
    {
        await CreateAdminAsync(fixture.Root, "glass-empty");
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();

        AdminPasswords.DerivationsOnThisThread = 0;
        Assert.Equal(SignInResult.Failed, await flow.CheckPasswordAsync(Http(scope, Lan), "glass-empty", "", "/"));
        Assert.Equal(SignInResult.Failed, await flow.CheckPasswordAsync(Http(scope, Lan), "nobody-at-all", null, "/"));

        Assert.Equal(0, AdminPasswords.DerivationsOnThisThread);
    }

    [Fact]
    public async Task A_break_glass_token_works_from_outside_only_with_its_own_address_limit()
    {
        var (admin, _) = await CreateAdminAsync(fixture.Root, "glass-token");
        var plain = await NewTokenAsync(admin.Id, null);
        var limited = await NewTokenAsync(admin.Id, "203.0.113.0/24");
        using var client = Client();

        using var lan = await GetAsync(client, "/api/v1/hosts", Lan, bearer: plain);
        using var outside = await GetAsync(client, "/api/v1/hosts", Outside, bearer: plain);
        using var ownLimit = await GetAsync(client, "/api/v1/hosts", Outside, bearer: limited);

        Assert.Equal(HttpStatusCode.OK, lan.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, outside.StatusCode);
        Assert.Equal(HttpStatusCode.OK, ownLimit.StatusCode);
    }

    [Theory]
    [InlineData("past", false)]
    [InlineData("none", false)]
    [InlineData("future", true)]
    [InlineData("future, pending", false)]
    public async Task An_external_admin_works_only_inside_its_deadline(string state, bool allowed)
    {
        var name = "ext-" + state.Replace(", ", "-", StringComparison.Ordinal);
        var (admin, _) = await CreateAdminAsync(fixture.Root, name);
        await WithDbAsync(fixture.Root, async db =>
        {
            var row = await db.Admins.SingleAsync(a => a.Id == admin.Id, Ct);
            row.PasswordHash = null;
            row.AuthorizedUntil = state.StartsWith("past", StringComparison.Ordinal) ? DateTimeOffset.UtcNow.AddMinutes(-1)
                : state.StartsWith("future", StringComparison.Ordinal) ? DateTimeOffset.UtcNow.AddHours(1) : null;
            row.Status = state.EndsWith("pending", StringComparison.Ordinal) ? AdminStatuses.Pending : AdminStatuses.Active;
            db.AdminLinks.Add(new AdminLink { AdminId = admin.Id, Provider = "entra", Issuer = "iss", Subject = name, Grant = LinkGrants.Cli });
            return await db.SaveChangesAsync(Ct);
        });
        var session = await AddSessionAsync(fixture.Root, admin.Id);
        var token = await NewTokenAsync(admin.Id, null);
        using var client = Client();

        // From outside the local network: that limit is only for the break-glass admin.
        using var page = await GetAsync(client, "/settings", Outside, session: session);
        using var api = await GetAsync(client, "/api/v1/hosts", Outside, bearer: token);

        Assert.Equal(allowed ? HttpStatusCode.OK : HttpStatusCode.Redirect, page.StatusCode);
        Assert.Equal(allowed ? HttpStatusCode.OK : HttpStatusCode.Unauthorized, api.StatusCode);
        if (allowed)
        {
            Assert.DoesNotContain("signed in with a local break-glass account", await page.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_paused_token_polling_away_does_not_block_its_address()
    {
        var (glass, _) = await CreateAdminAsync(fixture.Root, "glass-neighbour");
        var good = await NewTokenAsync(glass.Id, null);
        var (paused, _) = await CreateAdminAsync(fixture.Root, "ext-paused-poller");
        await WithDbAsync(fixture.Root, async db =>
        {
            await db.Admins.Where(a => a.Id == paused.Id).ExecuteUpdateAsync(s => s.SetProperty(a => a.PasswordHash, (string?)null), Ct);
            db.AdminLinks.Add(new AdminLink { AdminId = paused.Id, Provider = "entra", Issuer = "iss", Subject = "poller", Grant = LinkGrants.Cli });
            return await db.SaveChangesAsync(Ct);
        });
        var pausedToken = await NewTokenAsync(paused.Id, null);
        using var client = Client();
        const string host = "192.168.7.7";

        for (var i = 0; i < 12; i++)
        {
            using var refused = await GetAsync(client, "/api/v1/hosts", host, bearer: pausedToken);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        using var neighbour = await GetAsync(client, "/api/v1/hosts", host, bearer: good);
        Assert.Equal(HttpStatusCode.OK, neighbour.StatusCode);
        var actor = "token " + pausedToken[..8];
        Assert.Equal(1, await WithDbAsync(fixture.Root, db => db.Audit.CountAsync(a => a.Action == "apitoken.refused" && a.Actor == actor, Ct)));
    }

    private HttpClient Client() => fixture.App.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost"),
        AllowAutoRedirect = false,
        HandleCookies = false,
    });

    private static async Task<HttpResponseMessage> GetAsync(HttpClient client, string path, string from, string? session = null, string? bearer = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("X-Test-Client", from);
        if (session is not null)
        {
            request.Headers.Add("Cookie", $"__Host-rigging={session}");
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }

        return await client.SendAsync(request, Ct);
    }

    private async Task<string> NewTokenAsync(int adminId, string? networks) =>
        await WithDbAsync(fixture.Root, async db =>
            (await ApiTokens.CreateAsync(db, adminId, "test", null, "token " + Guid.NewGuid().ToString("N")[..6], 1, networks, TimeProvider.System, Ct)).Token);

    private static DefaultHttpContext WithCookie(DefaultHttpContext http, string setCookie)
    {
        http.Request.Headers.Cookie = setCookie[..setCookie.IndexOf(';', StringComparison.Ordinal)];
        return http;
    }

    private static DefaultHttpContext Http(AsyncServiceScope scope, string from)
    {
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        http.Connection.RemoteIpAddress = IPAddress.Parse(from);
        TrustedProxies.Resolve(http, []);
        return http;
    }
}
