using System.Net;
using System.Text.Json;
using Json.Schema;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Dock;
using Rigging.Web.Hosting;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

public sealed class DockManifestTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    [Fact]
    public async Task Manifest_is_anonymous_valid_against_the_dock_schema_and_served_as_the_spec_says()
    {
        using var client = Client(fixture.App);

        using var response = await client.GetAsync(new Uri("/.well-known/dock-app.json", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("application/json", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("utf-8", response.Content.Headers.ContentType?.CharSet);
        Assert.Equal("nosniff", response.Headers.GetValues("X-Content-Type-Options").Single());
        Assert.Equal("max-age=300", response.Headers.CacheControl?.ToString());
        Assert.Equal("*", response.Headers.GetValues("Access-Control-Allow-Origin").Single());

        var text = await response.Content.ReadAsStringAsync(Ct);
        // HomePort docs/dock/dock-app.schema.json at 87b292f, vendored.
        var schema = JsonSchema.FromText(await File.ReadAllTextAsync(Path.Combine(AppContext.BaseDirectory, "Api", "dock-app.schema.json"), Ct));
        using var manifest = JsonDocument.Parse(text);
        var result = schema.Evaluate(manifest.RootElement, new EvaluationOptions { OutputFormat = OutputFormat.List, RequireFormatValidation = true });
        Assert.True(result.IsValid, string.Join("; ", (result.Details ?? []).Where(d => d.Errors is not null).SelectMany(d => d.Errors!.Select(e => $"{d.InstanceLocation}: {e.Value}"))));

        var root = manifest.RootElement;
        Assert.Equal("app.rigging", root.GetProperty("id").GetString());
        Assert.Equal(DockScript.Capabilities, root.GetProperty("capabilities").EnumerateArray().Select(c => c.GetString()));
        Assert.Equal("/dock/start", root.GetProperty("embed").GetProperty("url").GetString());
        Assert.True(root.GetProperty("embed").GetProperty("sameSiteRequired").GetBoolean());
        Assert.Equal(["overview", "apps", "containers", "hosts", "dns", "proxy", "network", "settings"], root.GetProperty("sections").EnumerateArray().Select(s => s.GetProperty("id").GetString()));
        Assert.All(root.GetProperty("sections").EnumerateArray(), s => Assert.Equal("admin", s.GetProperty("requires").GetString()));
        // HomePort's gate serves Rigging, so it only docks it when the manifest says so (protocol §13.7).
        Assert.Equal("allowed", root.GetProperty("embed").GetProperty("hostGate").GetString());
        Assert.Contains(root.GetProperty("links").EnumerateArray(),
            l => l.GetProperty("rel").GetString() == "status" && l.GetProperty("path").GetString() == "/apps");

        // Hosts turn tab, LF and CR in manifest text into spaces (revision 1.0.1); Rigging's text has none to begin with.
        Assert.All(Strings(root), s => Assert.DoesNotContain(s, c => char.IsControl(c)));
    }

    private static IEnumerable<string> Strings(JsonElement element) => element.ValueKind switch
    {
        JsonValueKind.String => [element.GetString()!],
        JsonValueKind.Object => element.EnumerateObject().SelectMany(p => Strings(p.Value)),
        JsonValueKind.Array => element.EnumerateArray().SelectMany(Strings),
        _ => [],
    };

    /// <summary>
    /// A host's framing check (protocol §10.4, revision 1.0.1): a GET of the embed URL, following redirects on the app's
    /// origin (at most 3), with or without <c>Sec-Fetch-Dest: iframe</c>, judged on the final answer. The tab's own load
    /// carries the admin's session; the check carries none. Both must end framable by the paired host.
    /// </summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    public async Task The_embed_url_ends_framable_by_the_host_with_or_without_sec_fetch_and_a_session(bool secFetch, bool signedIn)
    {
        const string host = "https://homeport.example.com";
        await using var framable = fixture.App.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, host));
        string? session = null;
        if (signedIn)
        {
            session = await SessionAsync(framable, await AddAdminAsync(framable, $"dock-start-{secFetch}"));
        }

        using var client = Client(framable);
        var path = DockEndpoints.Manifest.Embed.Url;
        HttpResponseMessage? response = null;
        for (var hop = 0; hop <= 3; hop++)
        {
            response?.Dispose();
            using var request = new HttpRequestMessage(HttpMethod.Get, path);
            if (secFetch)
            {
                request.Headers.Add("Sec-Fetch-Dest", "iframe");
                request.Headers.Add("Sec-Fetch-Mode", "navigate");
                request.Headers.Add("Sec-Fetch-Site", "same-site");
            }

            if (session is not null)
            {
                request.Headers.Add("Cookie", $"__Host-rigging={session}");
            }

            response = await client.SendAsync(request, Ct);
            if ((int)response.StatusCode is < 300 or >= 400)
            {
                break;
            }

            var location = response.Headers.Location!;
            Assert.False(location.IsAbsoluteUri && location.Host != "localhost", "redirects stay on the app's origin");
            path = location.OriginalString;
        }

        using var final = response!;
        Assert.Equal(HttpStatusCode.OK, final.StatusCode);
        Assert.EndsWith($"frame-ancestors {host}", final.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.False(final.Headers.Contains("X-Frame-Options"));
        var html = await final.Content.ReadAsStringAsync(Ct);
        if (signedIn)
        {
            Assert.Equal("/", path);
        }
        else
        {
            Assert.Contains(Rigging.Web.Auth.FramedSignIn.LinkText, html, StringComparison.Ordinal);
            Assert.Contains("target=\"_blank\" rel=\"noopener\"", html, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Icon_is_anonymous_svg_that_same_site_hosts_may_load()
    {
        using var client = Client(fixture.App);

        using var response = await client.GetAsync(new Uri(DockEndpoints.IconPath, UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("image/svg+xml", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal("same-site", response.Headers.GetValues("Cross-Origin-Resource-Policy").Single());
        Assert.Contains("<svg", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Each_section_icon_is_a_public_svg_a_same_site_host_may_load()
    {
        using var client = Client(fixture.App);

        foreach (var section in DockEndpoints.Manifest.Sections)
        {
            using var response = await client.GetAsync(new Uri(section.Icon!, UriKind.Relative), Ct);

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("image/svg+xml", response.Content.Headers.ContentType?.MediaType);
            Assert.Equal("same-site", response.Headers.GetValues("Cross-Origin-Resource-Policy").Single());
            var svg = System.Xml.Linq.XDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
            Assert.Contains(svg.Root!.Descendants(), e => e.Name.LocalName == "path");
        }
    }

    [Fact]
    public async Task Pages_load_dock_js_from_rigging_only_when_a_host_may_frame_them()
    {
        var admin = await AddAdminAsync(fixture.App, "dock-pages");
        var session = await SessionAsync(fixture.App, admin);
        using var plainClient = Client(fixture.App);
        using var plain = await GetWithSessionAsync(plainClient, "/apps", session);
        Assert.DoesNotContain("rigging-dock-hosts", await plain.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);

        await using var framed = fixture.App.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, "https://homeport.example.com"));
        using var client = Client(framed);
        using var page = await GetWithSessionAsync(client, "/apps", session);
        var html = await page.Content.ReadAsStringAsync(Ct);

        Assert.Contains("<meta name=\"rigging-dock-hosts\" content=\"https://homeport.example.com\" />", html, StringComparison.Ordinal);
        Assert.Contains($"<link rel=\"stylesheet\" href=\"{DockScript.ThemeCssUrl}\" />", html, StringComparison.Ordinal);
        var script = System.Text.RegularExpressions.Regex.Match(html, "<script type=\"module\" src=\"(js/dock[^\"]*\\.js)\"").Groups[1].Value;
        Assert.NotEmpty(script);
        using var js = await client.GetAsync(new Uri("/" + script, UriKind.Relative), Ct);
        var code = await js.Content.ReadAsStringAsync(Ct);
        Assert.Equal(HttpStatusCode.OK, js.StatusCode);
        Assert.Contains("dock:hello", code, StringComparison.Ordinal);
        // Revision 1.0.1: tab, LF and CR become a space before the other control characters are removed.
        Assert.Contains(".replace(/[\\t\\n\\r]/g, ' ')\n    .replace(/[\\u0000-\\u001f", code, StringComparison.Ordinal);
        foreach (var sink in new[] { "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function", "'*'" })
        {
            Assert.DoesNotContain(sink, code, StringComparison.Ordinal);
        }

        // MainLayout imports this module to switch MudBlazor's whole palette to the host's mode.
        using var themeModule = await client.GetAsync(new Uri("/js/dock-theme.js", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, themeModule.StatusCode);
        Assert.Contains("invokeMethodAsync('OnDockTheme'", await themeModule.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.NotNull(typeof(Rigging.Web.Components.Layout.MainLayout).GetMethod("OnDockTheme"));

        // The live sections dock.js sends are the manifest's sections.
        var liveSections = System.Text.RegularExpressions.Regex.Matches(code, @"\{ id: '([a-z]+)', label: '[^']+', path: '(/[a-z]*)', icon: '([^']+)' \}")
            .Select(m => (m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value));
        Assert.Equal(DockEndpoints.Manifest.Sections.Select(s => (s.Id, s.Path, s.Icon!)), liveSections);

        // Docked, the host's top bar is the only one; the side menu goes only when it's moved into that bar.
        using var css = await client.GetAsync(new Uri(DockScript.ThemeCssPath, UriKind.Relative), Ct);
        var rules = await css.Content.ReadAsStringAsync(Ct);
        Assert.Contains("html[data-dock-theme=\"dark\"]", rules, StringComparison.Ordinal);
        Assert.Contains("html[data-docked] .rg-header { display: none", rules, StringComparison.Ordinal);
        Assert.Contains("html[data-dock-sections] .rg-drawer:not(.rg-drawer-settings) { display: none", rules, StringComparison.Ordinal);
        Assert.DoesNotContain("html[data-docked] .rg-drawer { display", rules, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_page_tells_dock_js_to_move_the_menu_into_the_host_unless_the_side_menu_is_kept()
    {
        await using var framed = fixture.App.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, "https://homeport.example.com"));
        var session = await SessionAsync(framed, await AddAdminAsync(framed, "dock-nav"));
        using var client = Client(framed);

        async Task<string> PageAsync()
        {
            using var page = await GetWithSessionAsync(client, "/apps", session);
            return await page.Content.ReadAsStringAsync(Ct);
        }

        async Task SetAsync(bool inHost)
        {
            await using var scope = framed.Services.CreateAsyncScope();
            await Rigging.Web.Settings.DockSettings.SetNavigationInHostAsync(
                scope.ServiceProvider.GetRequiredService<Rigging.Web.Data.RiggingDb>(), inHost, "admin test", null, Ct);
        }

        // By default the menu goes into the host's bar (cohesion item 4).
        Assert.Contains("<meta name=\"rigging-dock-nav\" content=\"host\"", await PageAsync(), StringComparison.Ordinal);
        await SetAsync(false);
        Assert.DoesNotContain("rigging-dock-nav", await PageAsync(), StringComparison.Ordinal);
        await SetAsync(true);
        Assert.Contains("<meta name=\"rigging-dock-nav\" content=\"host\"", await PageAsync(), StringComparison.Ordinal);

        async Task StoreRawAsync(string? value)
        {
            await using var scope = framed.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<Rigging.Web.Data.RiggingDb>();
            var row = await db.Settings.AsTracking().SingleOrDefaultAsync(s => s.Key == Rigging.Web.Settings.DockSettings.Key, Ct);
            if (row is null)
            {
                row = new Rigging.Web.Data.Setting { Key = Rigging.Web.Settings.DockSettings.Key };
                db.Settings.Add(row);
            }

            row.Value = value;
            await db.SaveChangesAsync(Ct);
        }

        // Rows the old switch left: on stored "true", which still means HomePort's bar.
        await StoreRawAsync("true");
        Assert.Contains("<meta name=\"rigging-dock-nav\" content=\"host\"", await PageAsync(), StringComparison.Ordinal);
        // Turned on and then off again, the old switch left the row with a null value: that admin chose the side menu.
        await StoreRawAsync(null);
        Assert.DoesNotContain("rigging-dock-nav", await PageAsync(), StringComparison.Ordinal);
    }
}
