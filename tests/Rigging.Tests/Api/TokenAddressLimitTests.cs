using System.Net;
using System.Text;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Api;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>A token's optional address limit (issue #25), on the API and MCP alike.</summary>
public sealed class TokenAddressLimitTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Theory]
    [InlineData("192.168.1.5/24", "192.168.1.0/24")]
    [InlineData("10.0.0.7", "10.0.0.7/32")]
    [InlineData("2001:db8:1:2:aaaa::5/64", "2001:db8:1:2::/64")]
    [InlineData("::ffff:192.168.1.0/120", "192.168.1.0/24")]
    [InlineData(" 10.0.0.0/8 , 172.16.0.0/12;192.168.0.0/16\n", "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16")]
    [InlineData("10.0.0.0/8, 10.0.0.0/8", "10.0.0.0/8")]
    public void What_people_type_is_stored_as_canonical_ranges(string typed, string stored) =>
        Assert.Equal(stored, TokenNetworks.Format(TokenNetworks.Parse(typed)));

    [Theory]
    [InlineData("300.1.1.1")]
    [InlineData("10.0.0.0/33")]
    [InlineData("10.0.0.0/-1")]
    [InlineData("fe80::1%eth0")]
    [InlineData("nas.example.com")]
    [InlineData("::ffff:1.2.3.4/90")]
    [InlineData("172.16/12")]
    [InlineData("10/8")]
    [InlineData("010.0.0.1")]
    [InlineData("10.0.0.01/32")]
    [InlineData("0x0A000001")]
    [InlineData("10")]
    [InlineData("1.2.3")]
    [InlineData("4294967295")]
    [InlineData("::ffff:010.0.0.1")]
    [InlineData("::ffff:10.1/104")]
    public void Anything_else_is_refused(string typed) =>
        Assert.Throws<ArgumentException>(() => TokenNetworks.Parse(typed));

    [Fact]
    public void Empty_means_no_limit_and_seventeen_entries_are_too_many()
    {
        Assert.Null(TokenNetworks.Parse("  "));
        Assert.True(TokenNetworks.Allows(null, IPAddress.Parse("203.0.113.1")));
        Assert.Throws<ArgumentException>(() => TokenNetworks.Parse(string.Join(',', Enumerable.Range(1, 17).Select(i => $"10.0.0.{i}"))));
    }

    [Fact]
    public async Task A_token_works_from_an_allowed_address_on_the_api_and_mcp_and_shows_its_limit()
    {
        var admin = await AddAdminAsync(fixture.App, "limit-allowed");
        var token = await CreateTokenAsync(fixture.App, admin, onlyFrom: "198.51.7.0/24, 2001:db8::/32");
        using var client = From(fixture.App, token, "198.51.7.20");

        using var api = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
        using var mcpRequest = McpToolsList();
        using var mcp = await client.SendAsync(mcpRequest, Ct);

        Assert.Equal(HttpStatusCode.OK, api.StatusCode);
        Assert.Equal(HttpStatusCode.OK, mcp.StatusCode);
        var prefix = token[..8];
        await WithDbAsync(fixture.App, async db =>
        {
            var listed = (await ApiTokens.ListAsync(db, Ct)).Single(t => t.Prefix == prefix);
            Assert.Equal(["198.51.7.0/24", "2001:db8::/32"], listed.AllowedNetworks);
            Assert.True(await db.Audit.AnyAsync(a => a.Action == "apitoken.create" && a.Details!.Contains(", from 198.51.7.0/24 2001:db8::/32"), Ct));
        });
    }

    [Fact]
    public async Task From_elsewhere_it_is_refused_audited_and_counted_toward_the_throttle()
    {
        var admin = await AddAdminAsync(fixture.App, "limit-refused");
        var token = await CreateTokenAsync(fixture.App, admin, onlyFrom: "203.0.113.0/24");
        const string address = "198.51.9.9";
        using var client = From(fixture.App, token, address);

        using var api = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
        using var mcpRequest = McpToolsList();
        using var mcp = await client.SendAsync(mcpRequest, Ct);

        await AssertProblemAsync(api, HttpStatusCode.Unauthorized, "auth.token-refused");
        await AssertProblemAsync(mcp, HttpStatusCode.Unauthorized, "auth.token-refused");
        var actor = "token " + token[..8];
        await WithDbAsync(fixture.App, async db => Assert.Equal(2, await db.Audit.CountAsync(
            a => a.Action == "apitoken.refused" && a.Actor == actor && a.Details == "address-not-allowed" && a.Address == address, Ct)));

        for (var i = 2; i < ApiTokenThrottle.Limit; i++)
        {
            using var refused = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        using var blocked = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);
        await AssertProblemAsync(blocked, HttpStatusCode.TooManyRequests, "auth.throttled");
    }

    [Theory]
    [InlineData("2001:db8:1:2:abcd::9", HttpStatusCode.OK)]
    [InlineData("2001:db8:1:2:ffff:ffff:ffff:ffff", HttpStatusCode.OK)]
    [InlineData("2001:db8:1:3::9", HttpStatusCode.Unauthorized)]
    [InlineData("198.51.10.1", HttpStatusCode.Unauthorized)]
    public async Task An_ipv6_64_covers_its_whole_prefix_and_nothing_else(string address, HttpStatusCode expected)
    {
        var admin = await AddAdminAsync(fixture.App, "limit-v6-" + address.Replace(':', '-'));
        var token = await CreateTokenAsync(fixture.App, admin, onlyFrom: "2001:db8:1:2::/64");
        using var client = From(fixture.App, token, address);

        using var response = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task An_ipv4_mapped_client_address_matches_its_ipv4_range()
    {
        var admin = await AddAdminAsync(fixture.App, "limit-mapped");
        var token = await CreateTokenAsync(fixture.App, admin, onlyFrom: "198.51.11.0/24");
        using var client = From(fixture.App, token, "::ffff:198.51.11.4");

        using var response = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Behind_a_trusted_proxy_the_limit_applies_to_the_real_client()
    {
        await using var proxied = fixture.App.WithWebHostBuilder(b => b.UseSetting("Rigging:TrustedProxies", "198.51.0.0/16"));
        var admin = await AddAdminAsync(proxied, "limit-proxy");
        var token = await CreateTokenAsync(proxied, admin, onlyFrom: "203.0.113.0/24");
        using var proxy = From(proxied, token, "198.51.12.1");

        using var inside = await ViaProxyAsync(proxy, "203.0.113.9");
        using var outside = await ViaProxyAsync(proxy, "192.0.2.1");
        using var fromTheProxyItself = await proxy.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, inside.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, outside.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, fromTheProxyItself.StatusCode);
        var prefix = token[..8];
        await WithDbAsync(proxied, async db =>
            Assert.Equal("203.0.113.9", (await db.ApiTokens.AsNoTracking().SingleAsync(t => t.Prefix == prefix, Ct)).LastUsedAddress));
    }

    private static HttpClient From(Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> app, string token, string address)
    {
        var client = Client(app, token);
        client.DefaultRequestHeaders.Remove("X-Test-Client");
        client.DefaultRequestHeaders.Add("X-Test-Client", address);
        return client;
    }

    private static async Task<HttpResponseMessage> ViaProxyAsync(HttpClient proxy, string realClient)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/v1/hosts");
        request.Headers.Add("X-Forwarded-For", realClient);
        return await proxy.SendAsync(request, Ct);
    }

    private static HttpRequestMessage McpToolsList()
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "/mcp")
        {
            Content = new StringContent("""{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}""", Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.ParseAdd("application/json");
        request.Headers.Accept.ParseAdd("text/event-stream");
        return request;
    }
}
