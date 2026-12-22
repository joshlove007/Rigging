using System.Net;
using System.Text.Json;
using Json.Schema;
using Microsoft.AspNetCore.Hosting;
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
        Assert.Equal("/apps", root.GetProperty("embed").GetProperty("url").GetString());
        Assert.False(root.GetProperty("embed").GetProperty("sameSiteRequired").GetBoolean());
        Assert.Equal(["apps", "hosts", "settings", "audit"], root.GetProperty("sections").EnumerateArray().Select(s => s.GetProperty("id").GetString()));
        Assert.All(root.GetProperty("sections").EnumerateArray().Where(s => s.GetProperty("id").GetString() is "settings" or "audit"),
            s => Assert.Equal("admin", s.GetProperty("requires").GetString()));
        Assert.Contains(root.GetProperty("links").EnumerateArray(),
            l => l.GetProperty("rel").GetString() == "status" && l.GetProperty("path").GetString() == "/apps");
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
        var liveSections = System.Text.RegularExpressions.Regex.Matches(code, @"\{ id: '([a-z]+)', label: '[^']+', path: '(/[a-z]+)' \}")
            .Select(m => (m.Groups[1].Value, m.Groups[2].Value));
        Assert.Equal(DockEndpoints.Manifest.Sections.Select(s => (s.Id, s.Path)), liveSections);

        // Docked, the navigation goes but the header with the theme and account (sign-out) menus stays.
        using var css = await client.GetAsync(new Uri(DockScript.ThemeCssPath, UriKind.Relative), Ct);
        var rules = await css.Content.ReadAsStringAsync(Ct);
        Assert.Contains("html[data-dock-theme=\"dark\"]", rules, StringComparison.Ordinal);
        var hidden = rules.Split('\n').Single(r => r.Contains("display: none", StringComparison.Ordinal));
        Assert.Contains(".rg-drawer", hidden, StringComparison.Ordinal);
        Assert.Contains(".rg-brand", hidden, StringComparison.Ordinal);
        Assert.DoesNotContain(".rg-header,", hidden, StringComparison.Ordinal);
        Assert.DoesNotContain(".rg-header {", hidden, StringComparison.Ordinal);
        Assert.DoesNotContain("padding-top", rules, StringComparison.Ordinal);
    }
}
