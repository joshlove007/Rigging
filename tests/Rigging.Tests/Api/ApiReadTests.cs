using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.Status;
using Rigging.Web.Api;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

public sealed class ApiReadTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task Without_a_token_or_session_the_api_answers_401_with_a_problem()
    {
        using var client = Client(fixture.App);

        using var response = await client.GetAsync(new Uri("/api/v1/hosts", UriKind.Relative), Ct);

        await AssertProblemAsync(response, HttpStatusCode.Unauthorized, "auth.required");
        Assert.Equal("Bearer", response.Headers.WwwAuthenticate.Single().Scheme);
    }

    [Fact]
    public async Task Errors_are_problem_details_that_never_echo_the_input()
    {
        var (_, token) = await AdminWithTokenAsync(fixture.App, "reads-problem");
        using var client = Client(fixture.App, token);
        const string canary = "zz-echo-canary-41";

        using var host = await client.GetAsync(new Uri($"/api/v1/hosts/{canary}", UriKind.Relative), Ct);
        using var cursor = await client.GetAsync(new Uri($"/api/v1/apps?cursor={canary}", UriKind.Relative), Ct);
        using var limit = await client.GetAsync(new Uri($"/api/v1/hosts?limit=9999{canary}", UriKind.Relative), Ct);
        using var since = await client.GetAsync(new Uri($"/api/v1/audit?since={canary}", UriKind.Relative), Ct);
        using var unknown = await client.GetAsync(new Uri($"/api/v1/{canary}", UriKind.Relative), Ct);

        var bodies = new[]
        {
            await AssertProblemAsync(host, HttpStatusCode.NotFound, "host.not-found"),
            await AssertProblemAsync(cursor, HttpStatusCode.BadRequest, "api.bad-cursor"),
            await AssertProblemAsync(limit, HttpStatusCode.BadRequest, "api.bad-limit"),
            await AssertProblemAsync(since, HttpStatusCode.BadRequest, "audit.bad-since"),
            await AssertProblemAsync(unknown, HttpStatusCode.NotFound, "api.not-found"),
        };
        Assert.All(bodies, body => Assert.DoesNotContain(canary, body, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Hosts_page_with_an_opaque_cursor_and_include_facts_and_inventory()
    {
        var snapshot = Inv.Snapshot(Inv.Container("sonarr", "lscr.io/linuxserver/sonarr:4"));
        for (var i = 0; i < 5; i++)
        {
            await AddHostAsync(fixture.App, $"page-host-{i}", $"page-{i}", i == 0 ? snapshot : null);
        }

        var (_, token) = await AdminWithTokenAsync(fixture.App, "reads-pages");
        using var client = Client(fixture.App, token);
        var seen = new List<string>();
        string? next = null;
        var pages = 0;
        do
        {
            var path = "/api/v1/hosts?limit=2" + (next is null ? "" : "&cursor=" + next);
            using var response = await client.GetAsync(new Uri(path, UriKind.Relative), Ct);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var page = await JsonAsync(response);
            var items = page.GetProperty("items").EnumerateArray().ToList();
            Assert.InRange(items.Count, 1, 2);
            seen.AddRange(items.Select(i => i.GetProperty("id").GetString()!));
            next = page.TryGetProperty("next", out var n) ? n.GetString() : null;
            pages++;
        }
        while (next is not null && pages < 20);

        Assert.Equal(seen.Distinct().Count(), seen.Count);
        Assert.True(Enumerable.Range(0, 5).All(i => seen.Contains($"page-host-{i}")));

        using var one = await client.GetAsync(new Uri("/api/v1/hosts/page-host-0", UriKind.Relative), Ct);
        var host = await JsonAsync(one);
        Assert.Equal("page-0", host.GetProperty("name").GetString());
        Assert.False(host.GetProperty("connected").GetBoolean());
        Assert.Equal("linux", host.GetProperty("facts").GetProperty("operatingSystem").GetString());

        using var inventory = await client.GetAsync(new Uri("/api/v1/hosts/page-host-0/inventory", UriKind.Relative), Ct);
        var stored = await JsonAsync(inventory);
        Assert.Equal("page-0", stored.GetProperty("hostName").GetString());
        Assert.Equal("sonarr", stored.GetProperty("snapshot").GetProperty("containers")[0].GetProperty("name").GetString());
        Assert.Equal("running", stored.GetProperty("snapshot").GetProperty("containers")[0].GetProperty("state").GetString());

        using var none = await client.GetAsync(new Uri("/api/v1/hosts/page-host-1/inventory", UriKind.Relative), Ct);
        await AssertProblemAsync(none, HttpStatusCode.NotFound, "inventory.not-found");
    }

    [Fact]
    public async Task Apps_come_from_stored_inventories_with_homeport_unknown()
    {
        await AddHostAsync(fixture.App, "apps-host", "apps", Inv.Snapshot(
            Inv.Container("immich-server", "ghcr.io/immich-app/immich-server:v1", project: "immich", service: "server"),
            Inv.Container("whoami", "traefik/whoami:latest")));
        var (_, token) = await AdminWithTokenAsync(fixture.App, "reads-apps");
        using var client = Client(fixture.App, token);

        using var list = await client.GetAsync(new Uri("/api/v1/apps?limit=500", UriKind.Relative), Ct);
        var items = (await JsonAsync(list)).GetProperty("items").EnumerateArray()
            .Where(a => a.GetProperty("hostId").GetString() == "apps-host").ToList();
        Assert.Equal(["compose:immich", "container:whoami"], items.Select(a => a.GetProperty("appId").GetString()));
        Assert.All(items, a => Assert.Equal(["hostId", "hostName", "appId"], a.EnumerateObject().Take(3).Select(p => p.Name)));
        Assert.All(items, a => Assert.Equal("apps", a.GetProperty("hostName").GetString()));
        Assert.Equal("unknown", items[0].GetProperty("address").GetProperty("state").GetString());

        using var one = await client.GetAsync(new Uri("/api/v1/apps/apps-host/container:whoami", UriKind.Relative), Ct);
        var whoami = await JsonAsync(one);
        Assert.Equal("whoami", whoami.GetProperty("name").GetString());
        Assert.Equal("apps", whoami.GetProperty("hostName").GetString());

        using var missing = await client.GetAsync(new Uri("/api/v1/apps/apps-host/container:nope", UriKind.Relative), Ct);
        await AssertProblemAsync(missing, HttpStatusCode.NotFound, "app.not-found");
    }

    [Fact]
    public void The_api_reads_the_same_status_service_as_the_apps_page() =>
        Assert.Same(
            fixture.App.Services.GetRequiredService<Rigging.Web.Status.StatusService>(),
            fixture.App.Services.GetRequiredService<Rigging.Web.Status.IAppStatusSource>());

    [Fact]
    public async Task Audit_reads_since_a_duration_newest_first()
    {
        var (_, token) = await AdminWithTokenAsync(fixture.App, "reads-audit");
        using var client = Client(fixture.App, token);

        using var response = await client.GetAsync(new Uri("/api/v1/audit?since=1h&limit=500", UriKind.Relative), Ct);

        var items = (await JsonAsync(response)).GetProperty("items").EnumerateArray().ToList();
        Assert.Contains(items, a => a.GetProperty("action").GetString() == "apitoken.create");
        var ids = items.Select(a => a.GetProperty("id").GetInt64()).ToList();
        Assert.Equal(ids.OrderDescending(), ids);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddDays(1), ApiReads.Since("2d", DateTimeOffset.UnixEpoch.AddDays(3)));
        Assert.Null(ApiReads.Since("5w", DateTimeOffset.UnixEpoch));
    }

    [Fact]
    public async Task An_unknown_api_path_is_a_problem_for_a_session_too_never_a_page()
    {
        var admin = await AddAdminAsync(fixture.App, "reads-unknown-session");
        var session = await SessionAsync(fixture.App, admin);
        using var client = Client(fixture.App);

        using var response = await GetWithSessionAsync(client, "/api/v1/no-such-thing", session);
        await AssertProblemAsync(response, HttpStatusCode.NotFound, "api.not-found");

        // The not-found page is for people's pages only; programs keep a plain answer, never HTML.
        foreach (var path in new[] { "/openapi/no-such-document.json", "/mcp/no-such-thing", "/.well-known/no-such-thing" })
        {
            using var other = await GetWithSessionAsync(client, path, session);
            Assert.NotEqual(HttpStatusCode.OK, other.StatusCode);
            Assert.NotEqual("text/html", other.Content.Headers.ContentType?.MediaType);
        }
    }

    [Fact]
    public async Task An_admin_session_reads_the_api_too()
    {
        var admin = await AddAdminAsync(fixture.App, "reads-session");
        var session = await SessionAsync(fixture.App, admin);
        using var client = Client(fixture.App);

        using var response = await GetWithSessionAsync(client, "/api/v1/hosts", session);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task The_api_is_get_only_so_a_session_without_antiforgery_changes_nothing()
    {
        var methods = fixture.App.Services.GetRequiredService<EndpointDataSource>().Endpoints
            .OfType<RouteEndpoint>()
            .Where(e => e.RoutePattern.RawText?.StartsWith("/api/v1", StringComparison.Ordinal) == true)
            .Select(e => e.Metadata.GetMetadata<Microsoft.AspNetCore.Routing.HttpMethodMetadata>()?.HttpMethods)
            .ToList();
        Assert.NotEmpty(methods);
        Assert.All(methods, m => Assert.Equal(["GET"], m!));

        var admin = await AddAdminAsync(fixture.App, "reads-post");
        var session = await SessionAsync(fixture.App, admin);
        using var client = Client(fixture.App);
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete, HttpMethod.Patch })
        {
            using var request = new HttpRequestMessage(method, "/api/v1/hosts") { Content = new StringContent("{}") };
            request.Headers.Add("Cookie", $"__Host-rigging={session}");
            using var response = await client.SendAsync(request, Ct);
            await AssertProblemAsync(response, HttpStatusCode.MethodNotAllowed, "api.read-only");
        }
    }

    [Fact]
    public async Task OpenApi_document_is_served_to_readers_only()
    {
        using var anonymous = Client(fixture.App);
        using var refused = await anonymous.GetAsync(new Uri("/openapi/v1.json", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);

        var (_, token) = await AdminWithTokenAsync(fixture.App, "reads-openapi");
        using var client = Client(fixture.App, token);
        using var response = await client.GetAsync(new Uri("/openapi/v1.json", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var document = await JsonAsync(response);
        var paths = document.GetProperty("paths").EnumerateObject().Select(p => p.Name).ToList();
        Assert.Contains("/api/v1/hosts", paths);
        Assert.Contains("/api/v1/apps/{hostId}/{appId}", paths);
        Assert.All(paths, p => Assert.StartsWith("/api/v1/", p, StringComparison.Ordinal));
        Assert.Equal("http", document.GetProperty("components").GetProperty("securitySchemes").GetProperty("bearer").GetProperty("type").GetString());
        Assert.Contains("\"running\"", JsonSerializer.Serialize(document), StringComparison.Ordinal);
    }
}
