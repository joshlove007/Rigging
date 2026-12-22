using System.Net;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Api;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// Refusals written by the authentication handler and the MCP Origin check are problem+json whatever the client
/// accepts; an MCP client asks for <c>text/event-stream</c>, and that must not turn a 401 into a 500.
/// </summary>
public sealed class ProblemAcceptTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    public static TheoryData<string> Accepts => ["text/event-stream", "text/plain"];

    [Theory]
    [MemberData(nameof(Accepts))]
    public async Task Missing_or_refused_token_is_a_401_problem(string accept)
    {
        using var anonymous = Client(fixture.App);
        using var refused = Client(fixture.App, "rg_" + new string('B', 43));

        foreach (var (client, code) in new[] { (anonymous, "auth.required"), (refused, "auth.token-refused") })
        {
            foreach (var path in new[] { "/api/v1/hosts", "/mcp" })
            {
                using var response = await SendAsync(client, path, accept);
                await AssertProblemAsync(response, HttpStatusCode.Unauthorized, code);
                Assert.Equal("Bearer", response.Headers.WwwAuthenticate.Single().Scheme);
            }
        }
    }

    [Theory]
    [MemberData(nameof(Accepts))]
    public async Task Missing_scope_is_a_403_problem(string accept)
    {
        var admin = await AddAdminAsync(fixture.App, "accept-scope-" + accept.Replace('/', '-'));
        var token = await CreateTokenAsync(fixture.App, admin);
        var prefix = token[..8];
        await WithDbAsync(fixture.App, async db =>
        {
            (await db.ApiTokens.SingleAsync(t => t.Prefix == prefix, Ct)).Scopes = "plan";
            await db.SaveChangesAsync(Ct);
        });
        using var client = Client(fixture.App, token);

        foreach (var path in new[] { "/api/v1/hosts", "/mcp" })
        {
            using var response = await SendAsync(client, path, accept);
            await AssertProblemAsync(response, HttpStatusCode.Forbidden, "auth.scope");
        }
    }

    [Theory]
    [MemberData(nameof(Accepts))]
    public async Task Throttled_client_gets_a_429_problem(string accept)
    {
        using var client = Client(fixture.App, "rg_" + new string('C', 43));
        for (var i = 0; i < ApiTokenThrottle.Limit; i++)
        {
            using var refused = await SendAsync(client, "/api/v1/hosts", accept);
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        using var response = await SendAsync(client, "/mcp", accept);

        await AssertProblemAsync(response, HttpStatusCode.TooManyRequests, "auth.throttled");
        Assert.Equal("Bearer", response.Headers.WwwAuthenticate.Single().Scheme);
    }

    [Theory]
    [MemberData(nameof(Accepts))]
    public async Task Foreign_origin_on_mcp_is_a_403_problem(string accept)
    {
        var (_, token) = await AdminWithTokenAsync(fixture.App, "accept-origin-" + accept.Replace('/', '-'));
        using var client = Client(fixture.App, token);

        using var request = Request("/mcp", accept);
        request.Headers.Add("Origin", "http://attacker.example");
        using var response = await client.SendAsync(request, Ct);

        await AssertProblemAsync(response, HttpStatusCode.Forbidden, "mcp.origin");
    }

    private static async Task<HttpResponseMessage> SendAsync(HttpClient client, string path, string accept)
    {
        using var request = Request(path, accept);
        return await client.SendAsync(request, Ct);
    }

    private static HttpRequestMessage Request(string path, string accept)
    {
        var request = path == "/mcp"
            ? new HttpRequestMessage(HttpMethod.Post, path) { Content = McpTests.ToolsList() }
            : new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Accept.ParseAdd(accept);
        return request;
    }
}
