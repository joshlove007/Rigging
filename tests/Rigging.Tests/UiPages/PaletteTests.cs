using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Rigging.Tests.Api;
using Rigging.Tests.Status;
using Rigging.Web.Dock;
using Rigging.Web.Search;
using Rigging.Web.Settings;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

/// <summary>Rigging's own Ctrl+K quick switcher (cohesion item 5): the markup, the header's pill and its search.</summary>
public sealed class PaletteTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task Admin_pages_carry_the_switcher_with_the_menus_and_the_header_pill()
    {
        var session = await SessionAsync(fixture.App, await AddAdminAsync(fixture.App, "palette-page"));
        using var client = Client(fixture.App);

        using var page = await GetWithSessionAsync(client, "/hosts", session);
        var html = await page.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("id=\"rg-palette\"", html, StringComparison.Ordinal);
        Assert.Contains("js/palette", html, StringComparison.Ordinal);
        Assert.Contains("data-rg-palette-open", html, StringComparison.Ordinal);
        // The main menu shows on an empty query; Settings pages wait for one.
        Assert.Contains("href=\"/hosts\" data-rg-name=\"Hosts\"", html, StringComparison.Ordinal);
        Assert.Matches("href=\"/settings/audit\" data-rg-name=\"Audit log\" data-rg-detail=\"[^\"]+\" data-rg-deeper", html);
        Assert.Equal(1, html.Split("id=\"rg-palette\"").Length - 1);
    }

    [Fact]
    public async Task The_sign_in_page_has_no_switcher()
    {
        using var client = Client(fixture.App);
        using var page = await client.GetAsync(new Uri("/signin", UriKind.Relative), Ct);
        Assert.DoesNotContain("rg-palette", await page.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Its_search_covers_everything_whatever_HomePort_may_see()
    {
        await AddHostAsync(fixture.App, "palette-host", "palette.example.com", Inv.Snapshot(Inv.Container("wombat", project: "wombat")));
        var session = await SessionAsync(fixture.App, await AddAdminAsync(fixture.App, "palette-search"));
        using var client = Client(fixture.App);
        await WithDbAsync(fixture.App, db => DockSettings.SetSearchCoverageAsync(db, SearchCoverage.PagesOnly, "admin test", null, Ct));
        try
        {
            async Task<HttpResponseMessage> PostAsync(string path, string site)
            {
                var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = JsonContent.Create(new { query = "wombat" }) };
                request.Headers.Add("Cookie", $"__Host-rigging={session}");
                request.Headers.Add("Sec-Fetch-Site", site);
                return await client.SendAsync(request, Ct);
            }

            using var palette = await PostAsync(DockSearch.PalettePath, "same-origin");
            Assert.Equal(HttpStatusCode.OK, palette.StatusCode);
            using var json = JsonDocument.Parse(await palette.Content.ReadAsStringAsync(Ct));
            Assert.Contains(json.RootElement.GetProperty("items").EnumerateArray(),
                i => i.GetProperty("kind").GetString() == "app" && i.GetProperty("label").GetString() == "wombat");

            // HomePort's search stays within what Settings > Portals allows.
            using var dock = await PostAsync(DockSearch.Path, "same-origin");
            using var dockJson = JsonDocument.Parse(await dock.Content.ReadAsStringAsync(Ct));
            Assert.Empty(dockJson.RootElement.GetProperty("items").EnumerateArray());

            using var crossSite = await PostAsync(DockSearch.PalettePath, "cross-site");
            Assert.Equal(HttpStatusCode.Forbidden, crossSite.StatusCode);
        }
        finally
        {
            await WithDbAsync(fixture.App, db => DockSettings.SetSearchCoverageAsync(db, SearchCoverage.Everything, "admin test", null, Ct));
        }
    }

    /// <summary>
    /// MudBlazor dialogs sit above the switcher and own focus and Escape, so Ctrl+K and the pill leave the switcher shut
    /// while one is open (review on #115). There's no browser test runner here, so this checks the guard is in place.
    /// </summary>
    [Fact]
    public void The_switcher_stays_shut_while_a_dialog_is_open()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        Assert.NotNull(root);
        var script = File.ReadAllText(Path.Combine(root.FullName, "src", "Rigging.Web", "wwwroot", "js", "palette.js"));
        Assert.Contains("const dialogOpen = () => document.querySelector('.mud-dialog-container') !== null;", script, StringComparison.Ordinal);
        Assert.Matches(@"const open = \(\) => \{\s*if \(dialogOpen\(\)\) \{\s*return;", script);
        Assert.Matches(@"if \(isShortcut\(event\)\) \{\s*if \(!isOpen\(\) && dialogOpen\(\)\) \{\s*return;", script);
    }
}
