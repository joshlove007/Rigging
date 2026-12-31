using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Contracts;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.Status.Inv;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.UiPages;

public sealed class PagesTests
{
    [Theory]
    [InlineData("/apps")]
    [InlineData("/hosts")]
    [InlineData("/rig?host=h1&app=compose%3Asonarr")]
    public async Task Pages_send_anyone_not_signed_in_to_sign_in(string path)
    {
        await using var factory = new RiggingFactory();
        using var client = Client(factory, cookies: false);

        using var response = await client.GetAsync(new Uri(path, UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(SignInPaths.SignIn, response.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    /// <summary>The glossary's verb is rig (cohesion item 8); links to the old /wire page still land on it.</summary>
    [Fact]
    public async Task The_old_wire_address_goes_to_rig()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "pages-wire");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var response = await GetWithSessionAsync(client, "/wire?host=h1&app=compose%3Asonarr", token);

        Assert.Equal(HttpStatusCode.MovedPermanently, response.StatusCode);
        Assert.Equal("/rig?host=h1&app=compose%3Asonarr", response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task Without_hosts_both_pages_point_at_adding_one()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "pages");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var apps = await GetWithSessionAsync(client, "/apps", token);
        using var hosts = await GetWithSessionAsync(client, "/hosts", token);
        var appsBody = await apps.Content.ReadAsStringAsync(Ct);
        var hostsBody = await hosts.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, apps.StatusCode);
        Assert.Contains("No hosts yet.", appsBody, StringComparison.Ordinal);
        Assert.Contains("href=\"/hosts\"", appsBody, StringComparison.Ordinal);
        Assert.Contains("img-src 'self' data: https://cdn.jsdelivr.net;", apps.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, hosts.StatusCode);
        Assert.Contains("Add host", hostsBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DNS_settings_offer_a_free_DuckDNS_name_to_people_without_a_domain()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "pages");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var page = await GetWithSessionAsync(client, "/settings/dns", token);
        var body = await page.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("No domain? Get a free web address", body, StringComparison.Ordinal);
        Assert.Contains("myhome.duckdns.org", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Settings_tells_the_two_kinds_of_token_apart_and_the_menu_links_to_api_tokens()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "pages");
        var token = await AddSessionAsync(factory, admin.Id);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            await Rigging.Web.Settings.HomePortSettings.SetUrlAsync(db, "https://homeport.example.com", "admin pages", null, Ct);
        }

        using var client = Client(factory, cookies: false);

        using var settings = await GetWithSessionAsync(client, "/settings", token);
        var body = await settings.Content.ReadAsStringAsync(Ct);
        using var portals = await GetWithSessionAsync(client, "/settings/portals", token);
        var portalsBody = await portals.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, settings.StatusCode);
        Assert.Contains("HomePort service token", portalsBody, StringComparison.Ordinal);
        Assert.Contains("Rigging API tokens", body, StringComparison.Ordinal);
        Assert.DoesNotContain(">API token<", body + portalsBody, StringComparison.Ordinal);
        Assert.Contains("href=\"/settings/tokens\"", body, StringComparison.Ordinal);
        Assert.Contains(">API tokens<", body, StringComparison.Ordinal);
        // The settings sidebar is built from the pages' own attributes.
        foreach (var tab in new[] { "/settings/dns", "/settings/containers", "/settings/portals", "/settings/proxies", "/settings/sign-in", "/settings/audit", "/settings/system" })
        {
            Assert.Contains($"href=\"{tab}\"", body, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Pages_list_hosts_and_apps_and_show_container_text_only_as_text()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "pages");
        var token = await AddSessionAsync(factory, admin.Id);
        const string hostile = "<script>alert(1)</script>";
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            db.Hosts.Add(new AgentHost
            {
                Id = "h1",
                Name = "nas",
                AgentSigningKey = "key",
                Fingerprint = "otter maple comet lunar pilot ember",
                PairedAt = DateTimeOffset.UtcNow,
                AgentVersion = "0.1.0",
            });
            db.Inventories.Add(new InventoryRecord
            {
                HostId = "h1",
                TakenAt = DateTimeOffset.UtcNow,
                SnapshotJson = JsonSerializer.Serialize(
                    Snapshot(Container("sonarr", "linuxserver/sonarr:latest", ports: [Port("0.0.0.0", 8989, 8989)]), Container(hostile, "example/app:1")), RiggingJson.Options),
            });
            await db.SaveChangesAsync(Ct);
        }

        using var client = Client(factory, cookies: false);
        using var apps = await GetWithSessionAsync(client, "/apps", token);
        using var hosts = await GetWithSessionAsync(client, "/hosts", token);
        var appsBody = await apps.Content.ReadAsStringAsync(Ct);
        var hostsBody = await hosts.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, apps.StatusCode);
        Assert.Contains("sonarr", appsBody, StringComparison.Ordinal);
        Assert.Contains("https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/sonarr.svg", appsBody, StringComparison.Ordinal);
        // Every app has its letter; an icon only covers it once loaded, which the head script watches for.
        Assert.Equal(2, Regex.Count(appsBody, "class=\"rg-app-letter\""));
        Assert.Matches("<script src=\"[^\"]*js/icons[^\"]*\\.js\"></script>", appsBody);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", appsBody, StringComparison.Ordinal);
        Assert.DoesNotContain(hostile, appsBody, StringComparison.Ordinal);
        Assert.Equal(HttpStatusCode.OK, hosts.StatusCode);
        Assert.Contains("nas", hostsBody, StringComparison.Ordinal);

        // The host was last heard from with its clock well ahead: that's why it's offline, so both pages say so.
        factory.Services.GetRequiredService<Rigging.Web.Agents.AgentConnections>()
            .NoteClock("h1", DateTimeOffset.UtcNow.AddMinutes(4).ToUnixTimeMilliseconds(), accepted: true);
        using var host = await GetWithSessionAsync(client, "/hosts/h1", token);
        var hostBody = await host.Content.ReadAsStringAsync(Ct);
        Assert.Contains("otter maple comet lunar pilot ember", hostBody, StringComparison.Ordinal);
        Assert.Contains("id=\"host-health\"", hostBody, StringComparison.Ordinal);
        Assert.Contains("ahead of Rigging&#x27;s", hostBody, StringComparison.Ordinal);
        Assert.Contains("0.1.0", hostBody, StringComparison.Ordinal);

        // The overview links what's wrong to the page that deals with it, and the app page holds everything about it.
        using var overview = await GetWithSessionAsync(client, "/", token);
        var overviewBody = await overview.Content.ReadAsStringAsync(Ct);
        Assert.Contains("nas is offline", overviewBody, StringComparison.Ordinal);
        Assert.Contains("nas: clock", overviewBody, StringComparison.Ordinal);
        Assert.Contains("href=\"/hosts/h1\"", overviewBody, StringComparison.Ordinal);
        using var app = await GetWithSessionAsync(client, "/apps/h1/container%3Asonarr", token);
        var appBody = await app.Content.ReadAsStringAsync(Ct);
        Assert.Contains("linuxserver/sonarr:latest", appBody, StringComparison.Ordinal);
        Assert.Contains("How people reach it", appBody, StringComparison.Ordinal);

        // The Apps page's Rig button opens the form, filled in from what's known about the app. Without a HomePort
        // token there's no gate or tab to offer, so it says how to get them.
        Assert.Contains("href=\"/rig?host=h1&amp;app=", appsBody, StringComparison.Ordinal);
        var link = WebUtility.HtmlDecode(Regex.Match(appsBody, "href=\"(/rig\\?[^\"]*sonarr[^\"]*)\"").Groups[1].Value);
        using var wire = await GetWithSessionAsync(client, link, token);
        var wireBody = await wire.Content.ReadAsStringAsync(Ct);
        Assert.Equal(HttpStatusCode.OK, wire.StatusCode);
        Assert.Contains("<h2 id=\"who\" class=\"rg-panel-title\">Access</h2>", wireBody, StringComparison.Ordinal);
        Assert.Contains("Rig Sonarr", wireBody, StringComparison.Ordinal);
        Assert.Contains("Connect HomePort", wireBody, StringComparison.Ordinal);
        // Nothing is connected, so the page says so up front and Rig can't be pressed (UX-006).
        Assert.Contains("nothing for Rig to make yet", wireBody, StringComparison.Ordinal);
        Assert.Matches("<button[^>]*\\sdisabled[^>]*>(?:(?!</button>).)*Rig Sonarr", wireBody.ReplaceLineEndings(" "));
    }
}
