using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Rigging.Web.Components.Tokens;
using Rigging.Web.Hosting;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// Token management, sign-in settings, users, alerts and the account page work docked (Josh's call, 2026-12-31): they
/// send the docking list as frame-ancestors like any other page, so only a site on that list can frame them. Sign-in
/// and Address and framing stay top-level only.
/// </summary>
public sealed class TokenPageTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    private const string Host = "https://homeport.example.com";
    private const string Controls = "Create token";

    [Theory]
    [InlineData("document")]
    [InlineData("iframe")]
    public async Task The_token_page_shows_its_controls_docked_or_not(string? destination)
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-page-" + (destination ?? "unknown"));
        using var client = Client(framable);

        using var response = await GetAsync(client, ApiTokensPage.Path, session, destination);
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.EndsWith($"frame-ancestors {Host}", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Frame-Options"));
        Assert.Contains(Controls, html, StringComparison.Ordinal);
        Assert.DoesNotContain("in a new tab", html, StringComparison.Ordinal);
    }

    /// <summary>Not knowing whether it's framed, the page shows only the link until it can ask the browser.</summary>
    [Fact]
    public async Task Without_a_known_frame_the_token_page_waits_to_show_its_controls()
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-page-unknown");
        using var client = Client(framable);

        using var response = await GetAsync(client, ApiTokensPage.Path, session, destination: null);
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Contains(ApiTokensPage.NewTabText, html, StringComparison.Ordinal);
        Assert.DoesNotContain(Controls, html, StringComparison.Ordinal);
    }

    /// <summary>Docked in a site without full-app framing, only the link shows, and the page can't be framed there.</summary>
    [Fact]
    public async Task A_site_without_full_app_framing_gets_the_link_not_the_controls()
    {
        await using var limited = fixture.App.WithWebHostBuilder(b => b
            .UseSetting(SecurityHeaders.FrameAncestorsSetting, Host)
            .UseSetting(HostingSettings.LimitedAncestorsSetting, Host));
        var session = await SignedInAsync(limited, "tokens-page-limited");
        using var client = Client(limited);

        using var page = await GetAsync(client, ApiTokensPage.Path, session, "iframe");
        var html = await page.Content.ReadAsStringAsync(Ct);
        Assert.EndsWith("frame-ancestors 'none'", page.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.DoesNotContain(Controls, html, StringComparison.Ordinal);

        // The rest of Rigging still works inside it.
        using var apps = await GetAsync(client, "/apps", session, "iframe");
        Assert.EndsWith($"frame-ancestors {Host}", apps.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/settings/tokens")]
    [InlineData("/settings/sign-in")]
    [InlineData("/settings/sign-in/local")]
    [InlineData("/settings/users")]
    [InlineData("/settings/alerts")]
    [InlineData("/account")]
    public async Task Docked_pages_send_the_docking_list_never_a_wildcard(string path)
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "docked" + path.Replace('/', '-'));
        using var client = Client(framable);

        using var response = await GetAsync(client, path, session, "iframe");
        var html = await response.Content.ReadAsStringAsync(Ct);
        var csp = response.Headers.GetValues("Content-Security-Policy").Single();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.EndsWith($"frame-ancestors {Host}", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("*", csp[csp.IndexOf("frame-ancestors", StringComparison.Ordinal)..], StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Frame-Options"));
        Assert.DoesNotContain("For your safety", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_docking_list_the_pages_are_still_never_framed()
    {
        var session = await SignedInAsync(fixture.App, "docked-none");
        using var client = Client(fixture.App);

        using var response = await GetAsync(client, ApiTokensPage.Path, session, "document");

        Assert.EndsWith("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
    }

    [Theory]
    [InlineData("/signin")]
    [InlineData("/settings/address")]
    public async Task Sign_in_and_framing_stay_top_level_only(string path)
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "top" + path.Replace('/', '-'));
        using var client = Client(framable);

        using var response = await GetAsync(client, path, session, "document");

        Assert.EndsWith("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
    }

    [Theory]
    [InlineData("iframe")]
    [InlineData("document")]
    public async Task Settings_links_to_token_management_in_the_same_frame(string destination)
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-settings-" + destination);
        using var client = Client(framable);

        using var response = await GetAsync(client, "/settings", session, destination);
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Manage API tokens", html, StringComparison.Ordinal);
        Assert.DoesNotContain($"href=\"{ApiTokensPage.Path}\" target=\"_blank\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain(Controls, html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_dock_host_cannot_navigate_the_frame_to_token_management()
    {
        using var client = Client(fixture.App);

        var code = await client.GetStringAsync(new Uri("/js/dock.js", UriKind.Relative), Ct);

        Assert.Contains("const NO_NAVIGATE = ['/signin', '/signout', '/settings/tokens', '/settings/sign-in', '/settings/users', '/account'];", code, StringComparison.Ordinal);
    }

    private WebApplicationFactory<Program> Framable() =>
        fixture.App.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, Host));

    private static async Task<string> SignedInAsync(WebApplicationFactory<Program> app, string name) =>
        await SessionAsync(app, await AddAdminAsync(app, name));

    private static async Task<HttpResponseMessage> GetAsync(HttpClient client, string path, string session, string? destination)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", $"__Host-rigging={session}");
        if (destination is not null)
        {
            request.Headers.Add("Sec-Fetch-Dest", destination);
        }

        return await client.SendAsync(request, Ct);
    }
}
