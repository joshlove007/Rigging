using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.Channel;
using Rigging.Web.Api;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

public sealed partial class ApiTokenTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task A_new_token_is_returned_once_and_only_its_hash_and_prefix_are_stored()
    {
        var (_, token) = await AdminWithTokenAsync(fixture.App, "tokens-store");

        Assert.Matches(TokenShape(), token);
        await WithDbAsync(fixture.App, async db =>
        {
            var row = await db.ApiTokens.AsNoTracking().SingleAsync(t => t.Prefix == token.Substring(0, 8), Ct);
            Assert.Equal(ApiTokens.Hash(token), row.Hash);
            Assert.Equal("read", row.Scopes);
            Assert.InRange(row.ExpiresAt - row.CreatedAt, TimeSpan.FromDays(7) - TimeSpan.FromSeconds(1), TimeSpan.FromDays(7));
            var stored = string.Join('\n', row.Name, row.Prefix, row.Hash, row.Scopes);
            Assert.DoesNotContain(token, stored, StringComparison.Ordinal);
            Assert.DoesNotContain(token[8..], stored, StringComparison.Ordinal);

            var created = await db.Audit.AsNoTracking().Where(a => a.Action == "apitoken.create").Select(a => a.Details).ToListAsync(Ct);
            Assert.Contains(created, d => d!.Contains(token[..8], StringComparison.Ordinal));
        });
    }

    [Fact]
    public async Task A_valid_token_reads_the_api_and_its_last_use_is_recorded()
    {
        var (_, token) = await AdminWithTokenAsync(fixture.App, "tokens-use");
        using var client = Client(fixture.App, token);

        using var response = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        await WithDbAsync(fixture.App, async db =>
        {
            var row = await db.ApiTokens.AsNoTracking().SingleAsync(t => t.Prefix == token.Substring(0, 8), Ct);
            Assert.NotNull(row.LastUsedAt);
            Assert.StartsWith("198.51.", row.LastUsedAddress, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Expired_revoked_and_disabled_admin_tokens_are_refused()
    {
        var admin = await AddAdminAsync(fixture.App, "tokens-refused");
        var expired = await CreateTokenAsync(fixture.App, admin);
        var revoked = await CreateTokenAsync(fixture.App, admin);
        var disabledAdmin = await AddAdminAsync(fixture.App, "tokens-disabled");
        var ofDisabled = await CreateTokenAsync(fixture.App, disabledAdmin);
        await WithDbAsync(fixture.App, async db =>
        {
            var row = await db.ApiTokens.SingleAsync(t => t.Prefix == expired.Substring(0, 8), Ct);
            row.ExpiresAt = DateTimeOffset.UtcNow.AddSeconds(-1);
            var id = await db.ApiTokens.Where(t => t.Prefix == revoked.Substring(0, 8)).Select(t => t.Id).SingleAsync(Ct);
            (await db.Admins.SingleAsync(a => a.Id == disabledAdmin.Id, Ct)).Disabled = true;
            await db.SaveChangesAsync(Ct);
            Assert.True(await ApiTokens.RevokeAsync(db, id, "admin tokens-refused", null, TimeProvider.System, Ct));
            Assert.False(await ApiTokens.RevokeAsync(db, id, "admin tokens-refused", null, TimeProvider.System, Ct));
        });

        foreach (var (token, reason) in new[] { (expired, "expired"), (revoked, "revoked"), (ofDisabled, "admin-disabled") })
        {
            using var client = Client(fixture.App, token);
            using var response = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
            var body = await AssertProblemAsync(response, HttpStatusCode.Unauthorized, "auth.token-refused");
            Assert.Contains("The API token was refused", body, StringComparison.Ordinal);
            Assert.Equal("Bearer", response.Headers.WwwAuthenticate.Single().Scheme);

            var actor = "token " + token[..8];
            await WithDbAsync(fixture.App, async db => Assert.True(await db.Audit.AnyAsync(
                a => a.Action == "apitoken.refused" && a.Actor == actor && a.Details == reason, Ct)));
        }
    }

    [Theory]
    [InlineData("not-a-token")]
    [InlineData("rg_tooshort")]
    [InlineData("ghp_0123456789abcdefghijklmnopqrstuvwxyzABCD")]
    public async Task Something_that_isnt_a_rigging_token_is_told_so_without_being_echoed(string bearer)
    {
        using var client = Client(fixture.App, bearer);

        foreach (var path in new[] { "/api/v1/hosts", "/mcp" })
        {
            using var request = path == "/mcp"
                ? new HttpRequestMessage(HttpMethod.Post, path) { Content = McpTests.ToolsList() }
                : new HttpRequestMessage(HttpMethod.Get, path);
            using var response = await client.SendAsync(request, Ct);

            var body = await AssertProblemAsync(response, HttpStatusCode.Unauthorized, "auth.token-refused");
            Assert.Contains("isn't a Rigging API token", body, StringComparison.Ordinal);
            Assert.DoesNotContain(bearer, body, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task A_token_without_the_read_scope_is_forbidden_on_the_api_and_mcp()
    {
        var admin = await AddAdminAsync(fixture.App, "tokens-scope");
        var token = await CreateTokenAsync(fixture.App, admin);
        await WithDbAsync(fixture.App, async db =>
        {
            (await db.ApiTokens.SingleAsync(t => t.Prefix == token.Substring(0, 8), Ct)).Scopes = "plan";
            await db.SaveChangesAsync(Ct);
        });
        using var client = Client(fixture.App, token);

        using var api = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
        await AssertProblemAsync(api, HttpStatusCode.Forbidden, "auth.scope");

        using var mcp = await client.PostAsync(new Uri("/mcp", UriKind.Relative), McpTests.ToolsList(), Ct);
        await AssertProblemAsync(mcp, HttpStatusCode.Forbidden, "auth.scope");
    }

    [Theory]
    [InlineData(0)]
    [InlineData(91)]
    public async Task Lifetimes_outside_1_to_90_days_are_refused(int days)
    {
        var admin = await AddAdminAsync(fixture.App, $"tokens-days-{days}");
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => CreateTokenAsync(fixture.App, admin, days));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("agent\u202Eevil")]
    [InlineData("line\nbreak")]
    public async Task Names_must_be_plain_text(string name)
    {
        var admin = await AddAdminAsync(fixture.App, $"tokens-name-{name.GetHashCode(StringComparison.Ordinal)}");
        await Assert.ThrowsAsync<ArgumentException>(() => CreateTokenAsync(fixture.App, admin, name: name));
        Assert.Null(ApiTokens.CleanName(new string('a', 81)));
        Assert.Equal("Claude Code on josh-laptop", ApiTokens.CleanName("  Claude Code on josh-laptop "));
    }

    [Fact]
    public async Task The_token_never_reaches_a_log_line_or_the_audit_trail()
    {
        var (admin, token) = await AdminWithTokenAsync(fixture.App, "tokens-canary");
        var wrongTail = token[..8] + new string(token[8..].Reverse().ToArray());
        using (var good = Client(fixture.App, token))
        using (var wrong = Client(fixture.App, wrongTail))
        {
            using var ok = await good.GetAsync(new Uri("/api/v1/audit?since=1h", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
            using var refused = await wrong.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
            using var mcp = await good.PostAsync(new Uri("/mcp", UriKind.Relative), McpTests.ToolsList(), Ct);
        }

        await WithDbAsync(fixture.App, async db =>
        {
            var id = await db.ApiTokens.Where(t => t.Prefix == token.Substring(0, 8)).Select(t => t.Id).SingleAsync(Ct);
            await ApiTokens.RevokeAsync(db, id, "admin tokens-canary", null, TimeProvider.System, Ct);
            var audit = string.Join('\n', await db.Audit.AsNoTracking().Select(a => a.Actor + " " + a.Details).ToListAsync(Ct));
            Assert.Contains(token[..8], audit, StringComparison.Ordinal);
            Assert.DoesNotContain(token[8..], audit, StringComparison.Ordinal);
            Assert.DoesNotContain(wrongTail[8..], audit, StringComparison.Ordinal);
            Assert.DoesNotContain(ApiTokens.Hash(token), audit, StringComparison.Ordinal);
        });

        var logs = fixture.Logs.All;
        Assert.Contains("API token refused", logs, StringComparison.Ordinal);
        Assert.DoesNotContain(token[8..], logs, StringComparison.Ordinal);
        Assert.DoesNotContain(wrongTail[8..], logs, StringComparison.Ordinal);
        Assert.DoesNotContain(ApiTokens.Hash(token), logs, StringComparison.Ordinal);
        _ = admin;
    }

    [Fact]
    public async Task Refused_tokens_are_throttled_per_client()
    {
        var (_, token) = await AdminWithTokenAsync(fixture.App, "tokens-throttle");
        using var attacker = Client(fixture.App, "rg_" + new string('A', 43));
        for (var i = 0; i < ApiTokenThrottle.Limit; i++)
        {
            using var refused = await attacker.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        // Now even a good token from that address is refused, while other addresses carry on.
        attacker.DefaultRequestHeaders.Authorization = new("Bearer", token);
        using var blocked = await attacker.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
        await AssertProblemAsync(blocked, HttpStatusCode.TooManyRequests, "auth.throttled");
        for (var i = 0; i < 3; i++)
        {
            using var again = await attacker.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.TooManyRequests, again.StatusCode);
        }

        using var other = Client(fixture.App, token);
        using var fine = await other.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, fine.StatusCode);

        // The block is audited once for the address, however often it's hit, and never with a token in it.
        var address = attacker.DefaultRequestHeaders.GetValues("X-Test-Client").Single();
        await WithDbAsync(fixture.App, async db =>
        {
            var entry = Assert.Single(await db.Audit.AsNoTracking()
                .Where(a => a.Action == "apitoken.throttled" && a.Address == address).ToListAsync(Ct));
            Assert.StartsWith(address + ": every token refused until ", entry.Details, StringComparison.Ordinal);
            Assert.DoesNotContain(token[8..], entry.Details!, StringComparison.Ordinal);
            Assert.DoesNotContain(new string('A', 20), entry.Details!, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task Behind_a_trusted_proxy_tokens_are_throttled_and_recorded_per_real_client()
    {
        await using var proxied = fixture.App.WithWebHostBuilder(b => b.UseSetting("Rigging:TrustedProxies", "198.51.0.0/16"));
        var (_, token) = await AdminWithTokenAsync(proxied, "tokens-proxy");
        using var proxy = Client(proxied);

        for (var i = 0; i < ApiTokenThrottle.Limit; i++)
        {
            using var refused = await GetViaProxyAsync(proxy, "rg_" + new string('D', 43), "203.0.113.5");
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        using var blocked = await GetViaProxyAsync(proxy, token, "203.0.113.5");
        using var other = await GetViaProxyAsync(proxy, token, "203.0.113.6");

        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        var prefix = token[..8];
        await WithDbAsync(proxied, async db =>
            Assert.Equal("203.0.113.6", (await db.ApiTokens.AsNoTracking().SingleAsync(t => t.Prefix == prefix, Ct)).LastUsedAddress));
    }

    private static async Task<HttpResponseMessage> GetViaProxyAsync(HttpClient proxy, string token, string client)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/hosts");
        request.Headers.Authorization = new("Bearer", token);
        request.Headers.Add("X-Forwarded-For", client);
        return await proxy.SendAsync(request, Ct);
    }

    [Fact]
    public async Task An_ended_session_can_neither_create_nor_revoke_a_token()
    {
        var admin = await AddAdminAsync(fixture.App, "tokens-live");
        var session = await SessionAsync(fixture.App, admin);
        // What an open Settings page holds: the sign-in it started with, long after it may have ended.
        var user = AdminClaims.Principal(admin.Id, admin.UserName, AdminSessions.HashToken(session), AdminSessionHandler.SchemeName);
        string? kept = null;
        await WithDbAsync(fixture.App, async db =>
        {
            var created = await ApiTokens.CreateForSessionAsync(db, user, null, "while signed in", 7, null, TimeProvider.System, Ct);
            Assert.NotNull(created);
            kept = created.Value.Token[..8];

            await AdminSessions.RevokeAllAsync(db, admin.Id, Ct);
        });

        await WithDbAsync(fixture.App, async db =>
        {
            Assert.Null(await ApiTokens.CreateForSessionAsync(db, user, null, "after sign out", ApiTokens.MaxDays, null, TimeProvider.System, Ct));
            var id = await db.ApiTokens.Where(t => t.Prefix == kept).Select(t => t.Id).SingleAsync(Ct);
            Assert.Null(await ApiTokens.RevokeForSessionAsync(db, user, null, id, TimeProvider.System, Ct));

            var rows = await db.ApiTokens.AsNoTracking().Where(t => t.CreatedByAdminId == admin.Id).ToListAsync(Ct);
            var row = Assert.Single(rows);
            Assert.Null(row.RevokedAt);
            var actor = "admin " + admin.UserName;
            Assert.Equal(1, await db.Audit.CountAsync(a => a.Actor == actor && (a.Action == "apitoken.create" || a.Action == "apitoken.revoke"), Ct));
        });
    }

    [Fact]
    public void The_throttle_forgets_after_its_window_and_stays_bounded()
    {
        var time = new ManualTime();
        var throttle = new ApiTokenThrottle(time, capacity: 2);
        for (var i = 0; i < ApiTokenThrottle.Limit; i++)
        {
            throttle.Fail("a");
        }

        Assert.True(throttle.IsBlocked("a"));
        Assert.Equal((true, true), throttle.Check("a"));
        Assert.Equal((true, false), throttle.Check("a"));
        Assert.Equal((false, false), throttle.Check("never-failed"));
        throttle.Fail("b");
        throttle.Fail("c");
        Assert.False(throttle.IsBlocked("c"));

        time.Advance(ApiTokenThrottle.Window);
        Assert.False(throttle.IsBlocked("a"));

        // A new window that ends in a block is reported again.
        for (var i = 0; i < ApiTokenThrottle.Limit; i++)
        {
            throttle.Fail("a");
        }

        Assert.Equal((true, true), throttle.Check("a"));
    }

    [GeneratedRegex("^rg_[A-Za-z0-9_-]{43}$")]
    private static partial Regex TokenShape();
}
