using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Rigging.Web.Components.Tokens;
using Rigging.Web.Hosting;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// Token management never shows its controls inside a frame, where a host could cover the page and steer clicks: its
/// own page is never framable, a framed request gets a notice, and Settings only links to it.
/// </summary>
public sealed class TokenPageTests(ApiFixture fixture) : IClassFixture<ApiFixture>
{
    private const string Host = "https://homeport.example.com";
    private const string Controls = "Create token";

    [Fact]
    public async Task The_token_page_is_top_level_only_and_shows_its_controls_there()
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-page-top");
        using var client = Client(framable);

        using var response = await GetAsync(client, ApiTokensPage.Path, session, "document");
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.EndsWith("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains(Controls, html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_framed_request_for_the_token_page_gets_a_notice_without_controls()
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-page-framed");
        using var client = Client(framable);

        using var response = await GetAsync(client, ApiTokensPage.Path, session, "iframe");
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.EndsWith($"frame-ancestors {Host}", response.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Frame-Options"));
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Contains($"href=\"{ApiTokensPage.Path}\" target=\"_blank\" rel=\"noopener\">{ApiTokensPage.NewTabText}</a>", html, StringComparison.Ordinal);
        Assert.DoesNotContain(Controls, html, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("iframe")]
    [InlineData(null)]
    public async Task Docked_or_unsure_settings_only_links_to_token_management_in_a_new_tab(string? destination)
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-settings-" + (destination ?? "unknown"));
        using var client = Client(framable);

        using var response = await GetAsync(client, "/settings", session, destination);
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"href=\"{ApiTokensPage.Path}\" target=\"_blank\" rel=\"noopener\">{ApiTokensPage.NewTabText}</a>", html, StringComparison.Ordinal);
        Assert.DoesNotContain(Controls, html, StringComparison.Ordinal);
        Assert.DoesNotContain("Revoke", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Top_level_settings_links_to_the_token_page_without_its_controls()
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-settings-top");
        using var client = Client(framable);

        using var response = await GetAsync(client, "/settings", session, "document");
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Contains($"href=\"{ApiTokensPage.Path}\"", html, StringComparison.Ordinal);
        Assert.Contains("Manage API tokens", html, StringComparison.Ordinal);
        Assert.DoesNotContain(Controls, html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_known_top_level_the_token_page_shows_only_the_link()
    {
        await using var framable = Framable();
        var session = await SignedInAsync(framable, "tokens-page-unknown");
        using var client = Client(framable);

        using var response = await GetAsync(client, ApiTokensPage.Path, session, destination: null);
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains(ApiTokensPage.NewTabText, html, StringComparison.Ordinal);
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
