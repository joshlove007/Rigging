using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Rigging.Tests.Status;
using Rigging.Web.Dock;
using Rigging.Web.Search;
using Rigging.Web.Settings;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>Dock <c>search</c> (protocol §8.1, §12.4): POST /dock/search for dock.js, and the search behind it.</summary>
public sealed class DockSearchTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    private static Task<HttpResponseMessage> PostAsync(HttpClient client, string? session, object body, string? fetchSite = "same-origin")
    {
        var request = new HttpRequestMessage(HttpMethod.Post, DockSearch.Path) { Content = JsonContent.Create(body) };
        if (session is not null)
        {
            request.Headers.Add("Cookie", $"__Host-rigging={session}");
        }

        if (fetchSite is not null)
        {
            request.Headers.Add("Sec-Fetch-Site", fetchSite);
        }

        return client.SendAsync(request, Ct);
    }

    private static async Task<List<(string Kind, string Label, string? Detail, string Path)>> ItemsAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
        return
        [
            .. json.RootElement.GetProperty("items").EnumerateArray().Select(i => (
                i.GetProperty("kind").GetString()!,
                i.GetProperty("label").GetString()!,
                i.TryGetProperty("detail", out var d) && d.ValueKind == JsonValueKind.String ? d.GetString() : null,
                i.GetProperty("path").GetString()!)),
        ];
    }

    [Fact]
    public async Task An_admin_finds_pages_apps_containers_and_hosts_and_the_query_is_never_logged()
    {
        await AddHostAsync(fixture.App, "search-host", "search.example.com", Inv.Snapshot(
            Inv.Container("zebrafin-server", project: "zebrafin", service: "server"),
            Inv.Container("zebrafin-db", project: "zebrafin", service: "db"),
            Inv.Container("zebrawho")));
        var session = await SessionAsync(fixture.App, await AddAdminAsync(fixture.App, "dock-search"));
        using var client = Client(fixture.App);

        var items = await ItemsAsync(await PostAsync(client, session, new { query = "zebra" }));

        Assert.Contains(("app", "zebrafin", "App on search.example.com", "/apps/search-host/compose%3Azebrafin"), items);
        Assert.Contains(("app", "zebrawho", "Container on search.example.com", "/apps/search-host/container%3Azebrawho"), items);
        Assert.Contains(("container", "zebrafin-db", "In zebrafin on search.example.com", "/apps/search-host/compose%3Azebrafin?tab=containers"), items);
        // Names first: apps before the containers inside them when both start with the query.
        Assert.True(items.FindIndex(i => i.Kind == "app") < items.FindIndex(i => i.Kind == "container"));
        Assert.DoesNotContain("zebra", fixture.Logs.All, StringComparison.OrdinalIgnoreCase);

        var hosts = await ItemsAsync(await PostAsync(client, session, new { query = "search.exa" }));
        Assert.Equal(("host", "search.example.com", "Host", "/hosts/search-host"), hosts[0]);

        var pages = await ItemsAsync(await PostAsync(client, session, new { query = "audit" }));
        Assert.Contains(pages, p => p is { Kind: "page", Label: "Audit log", Path: "/settings/audit" });
    }

    [Fact]
    public async Task Pages_only_leaves_out_what_the_hosts_reported()
    {
        await AddHostAsync(fixture.App, "search-pages", "quokka.example.com", Inv.Snapshot(Inv.Container("quokka", project: "quokka")));
        var admin = await AddAdminAsync(fixture.App, "dock-search-pages");
        var session = await SessionAsync(fixture.App, admin);
        using var client = Client(fixture.App);
        Assert.NotEmpty(await ItemsAsync(await PostAsync(client, session, new { query = "quokka" })));

        await WithDbAsync(fixture.App, db => DockSettings.SetSearchCoverageAsync(db, SearchCoverage.PagesOnly, "admin test", null, Ct));
        try
        {
            Assert.Empty(await ItemsAsync(await PostAsync(client, session, new { query = "quokka" })));
            Assert.NotEmpty(await ItemsAsync(await PostAsync(client, session, new { query = "hosts" })));
        }
        finally
        {
            await WithDbAsync(fixture.App, db => DockSettings.SetSearchCoverageAsync(db, SearchCoverage.Everything, "admin test", null, Ct));
        }
    }

    [Fact]
    public async Task It_needs_a_session_and_the_same_origin()
    {
        var session = await SessionAsync(fixture.App, await AddAdminAsync(fixture.App, "dock-search-guard"));
        using var client = Client(fixture.App);

        using var signedOut = await PostAsync(client, null, new { query = "hosts" });
        Assert.NotEqual(HttpStatusCode.OK, signedOut.StatusCode);

        using var crossSite = await PostAsync(client, session, new { query = "hosts" }, "cross-site");
        Assert.Equal(HttpStatusCode.Forbidden, crossSite.StatusCode);
        using var sameSite = await PostAsync(client, session, new { query = "hosts" }, "same-site");
        Assert.Equal(HttpStatusCode.Forbidden, sameSite.StatusCode);

        // A browser that sends no Sec-Fetch-Site (older ones) still gets an answer.
        Assert.NotEmpty(await ItemsAsync(await PostAsync(client, session, new { query = "hosts" }, null)));

        using var tooLong = await PostAsync(client, session, new { query = new string('a', 101) });
        Assert.Equal(HttpStatusCode.BadRequest, tooLong.StatusCode);

        Assert.Empty(await ItemsAsync(await PostAsync(client, session, new { query = "h" })));

        using var get = await GetWithSessionAsync(client, DockSearch.Path, session);
        Assert.NotEqual(HttpStatusCode.OK, get.StatusCode);
    }

    [Fact]
    public async Task The_manifest_offers_search_and_shortcuts_with_its_limits()
    {
        using var client = Client(fixture.App);
        using var response = await client.GetAsync(new Uri(DockEndpoints.ManifestPath, UriKind.Relative), Ct);
        using var manifest = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
        var root = manifest.RootElement;

        Assert.Contains("search", root.GetProperty("capabilities").EnumerateArray().Select(c => c.GetString()));
        Assert.Contains("shortcuts", root.GetProperty("capabilities").EnumerateArray().Select(c => c.GetString()));
        var search = root.GetProperty("search");
        Assert.Equal(15, search.GetProperty("maxResults").GetInt32());
        Assert.Equal(800, search.GetProperty("timeoutMs").GetInt32());
        Assert.Equal(2, search.GetProperty("minQueryLength").GetInt32());
    }

    [Theory]
    [InlineData("Immich", "imm", 1)]
    [InlineData("Home Assistant", "ass", 2)]
    [InlineData("nextcloud-db", "db", 2)]
    [InlineData("Jellyfin", "lly", 3)]
    [InlineData("Jellyfin", "jlf", 5)]
    [InlineData("Jellyfin", "xyz", -1)]
    [InlineData("Café", "cafe", 1)]
    public void Ranks_as_homeports_palette(string label, string query, int rank) =>
        Assert.Equal(rank, RiggingSearch.Score(new SearchResult("app", label, null, "/"), RiggingSearch.Fold(query)));

    [Fact]
    public void The_detail_counts_after_the_name() =>
        Assert.Equal(4, RiggingSearch.Score(new SearchResult("page", "Portals", "Settings › Connections", "/settings/portals"), "connect"));

    [Fact]
    public void Every_page_is_a_local_path() =>
        Assert.All(RiggingSearch.Pages(), p => Assert.True(p.Path.StartsWith('/') && !p.Path.StartsWith("//", StringComparison.Ordinal), p.Path));
}
