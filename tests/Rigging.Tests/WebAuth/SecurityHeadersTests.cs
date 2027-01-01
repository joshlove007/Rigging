using System.Net;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Configuration;
using Rigging.Web.Auth;
using Rigging.Web.Hosting;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

public sealed class SecurityHeadersTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public async Task Sign_in_page_sends_the_security_headers_and_is_never_framed()
    {
        using var client = Client(factory);

        using var response = await client.GetAsync(new Uri(SignInPaths.SignIn, UriKind.Relative), Ct);

        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("script-src 'self';", csp, StringComparison.Ordinal);
        Assert.Contains("style-src 'self' 'unsafe-inline';", csp, StringComparison.Ordinal);
        Assert.EndsWith("frame-ancestors 'none'", csp, StringComparison.Ordinal);
        Assert.DoesNotContain("unsafe-eval", csp, StringComparison.Ordinal);
        Assert.Equal("DENY", Header(response, "X-Frame-Options"));
        Assert.Equal("nosniff", Header(response, "X-Content-Type-Options"));
        Assert.Equal("same-origin", Header(response, "Referrer-Policy"));
        Assert.Equal("same-origin", Header(response, "Cross-Origin-Opener-Policy"));
        Assert.Equal("?1", Header(response, "Origin-Agent-Cluster"));
        Assert.Contains("camera=()", Header(response, "Permissions-Policy"), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Configured_frame_ancestors_apply_to_pages_but_not_to_sign_in()
    {
        using var framed = factory.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, "https://HomePort.example.com:8443/ https://other.example"));
        var (admin, _) = await CreateAdminAsync(factory, "framer");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = framed.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false, HandleCookies = false });

        using var page = await GetWithSessionAsync(client, "/apps", token);
        using var signIn = await client.GetAsync(new Uri("/signin/code", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        // One policy only: Blazor's own frame-ancestors 'self' would otherwise narrow it.
        var csp = Assert.Single(page.Headers.GetValues("Content-Security-Policy"));
        Assert.EndsWith("frame-ancestors https://homeport.example.com:8443 https://other.example", csp, StringComparison.Ordinal);
        Assert.False(page.Headers.Contains("X-Frame-Options"));
        Assert.EndsWith("frame-ancestors 'none'", Header(signIn, "Content-Security-Policy"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("https://homeport.example.com; script-src *")]
    [InlineData("https://homeport.example.com/path")]
    [InlineData("'self'")]
    [InlineData("javascript:alert(1)")]
    public void Frame_ancestors_accept_only_origins(string value)
    {
        var config = new ConfigurationBuilder().AddInMemoryCollection([new(SecurityHeaders.FrameAncestorsSetting, value)]).Build();

        Assert.Throws<InvalidOperationException>(() => SecurityHeaders.FrameAncestors(config));
    }

    [Fact]
    public void Public_url_keeps_its_port_and_path()
    {
        var url = new PublicUrl(Config(PublicUrl.Setting, "https://rigging.example.com:8443"));
        var slash = new PublicUrl(Config(PublicUrl.Setting, "https://rigging.example.com:8443/"));

        Assert.Equal("https://rigging.example.com:8443/agent/v1", url.For("/agent/v1").AbsoluteUri);
        Assert.Equal("https://rigging.example.com:8443/agent/v1", slash.For("agent/v1").AbsoluteUri);
        Assert.Equal("https://rigging.example.com:8443/signin?returnUrl=%2Fapps", url.For("signin?returnUrl=%2Fapps").AbsoluteUri);
        Assert.Equal("https://rigging.example.com:8443/evil.example/x", url.For("//evil.example/x").AbsoluteUri);
        Assert.Equal("https://rigging.example.com:8443/other", url.For("../other").AbsoluteUri);
        Assert.Throws<InvalidOperationException>(() => new PublicUrl(Config(PublicUrl.Setting, null)).For("/x"));
        Assert.Throws<InvalidOperationException>(() => new PublicUrl(Config(PublicUrl.Setting, "rigging.example.com")));
    }

    [Theory]
    [InlineData("https://example.com:8443/rigging")]
    [InlineData("https://example.com/rigging/")]
    public void Public_url_with_a_path_stops_the_start(string value)
    {
        var error = Assert.Throws<InvalidOperationException>(() => new PublicUrl(Config(PublicUrl.Setting, value)));

        Assert.Contains("root of its own host name", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Framed_sign_in_shows_a_link_to_sign_in_in_a_new_tab()
    {
        using var framed = factory.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, "https://homeport.example.com"));
        using var client = framed.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        using var request = new HttpRequestMessage(HttpMethod.Get, "/signin?returnUrl=%2Fapps");
        request.Headers.Add("Sec-Fetch-Dest", "iframe");

        using var response = await client.SendAsync(request, Ct);
        var page = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(FramedSignIn.LinkText, page, StringComparison.Ordinal);
        Assert.Contains("href=\"/signin?returnUrl=%2Fapps\" target=\"_blank\"", page, StringComparison.Ordinal);
        Assert.DoesNotContain("type=\"password\"", page, StringComparison.Ordinal);
        // UX-046: the page carries on by itself once signed in, from the address it was asked to come back to.
        Assert.Contains("id=\"rg-carry-on\" href=\"/apps\"", page, StringComparison.Ordinal);
        Assert.Contains("<script type=\"module\" src=\"/js/signed-out.js\"></script>", page, StringComparison.Ordinal);
        using var script = await client.GetAsync(new Uri("/js/signed-out.js", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, script.StatusCode);
        Assert.EndsWith("frame-ancestors https://homeport.example.com", Header(response, "Content-Security-Policy"), StringComparison.Ordinal);
        Assert.False(response.Headers.Contains("X-Frame-Options"));
        using var css = await client.GetAsync(new Uri("/app.css", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, css.StatusCode);

        // At the top level the same address is the real sign-in page, never framed.
        using var topLevel = await client.GetAsync(new Uri("/signin?returnUrl=%2Fapps", UriKind.Relative), Ct);
        Assert.Contains("type=\"password\"", await topLevel.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.EndsWith("frame-ancestors 'none'", Header(topLevel, "Content-Security-Policy"), StringComparison.Ordinal);
    }

    // UX-046: what the signed-out page carries on into has to be a page the browser will frame.
    [Theory]
    [InlineData("/apps?q=a", false, "/apps?q=a")]
    [InlineData("/settings/address", false, "/")]
    [InlineData("/Settings/Address/", false, "/")]
    [InlineData("/connect/dock?origin=https%3A%2F%2Fhomeport.example.com", false, "/")]
    [InlineData("/settings/users", false, "/settings/users")]
    [InlineData("/settings/users", true, "/")]
    [InlineData("/account", true, "/")]
    [InlineData("/SETTINGS/Sign-In/entra?x=1", true, "/")]
    [InlineData("/apps", true, "/apps")]
    public async Task The_framed_notice_never_carries_on_into_a_page_that_refuses_the_frame(string returnUrl, bool limitedSite, string back)
    {
        using var framed = factory.WithWebHostBuilder(b =>
        {
            b.UseSetting(SecurityHeaders.FrameAncestorsSetting, "https://homeport.example.com https://wiki.example.com");
            if (limitedSite)
            {
                b.UseSetting(HostingSettings.LimitedAncestorsSetting, "https://wiki.example.com");
            }
        });
        using var client = framed.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        var signIn = $"/signin?returnUrl={Uri.EscapeDataString(returnUrl)}";
        using var request = new HttpRequestMessage(HttpMethod.Get, signIn);
        request.Headers.Add("Sec-Fetch-Dest", "iframe");

        using var response = await client.SendAsync(request, Ct);
        var page = await response.Content.ReadAsStringAsync(Ct);

        Assert.Contains($"id=\"rg-carry-on\" href=\"{HtmlEncoder.Default.Encode(back)}\"", page, StringComparison.Ordinal);
        // Signing in opens at the top level, where the address asked for is fine.
        Assert.Contains($"href=\"{HtmlEncoder.Default.Encode(signIn)}\" target=\"_blank\"", page, StringComparison.Ordinal);
    }

    [Fact]
    public void Forwarded_headers_trust_only_the_configured_proxies()
    {
        var array = new ConfigurationBuilder().AddInMemoryCollection(
        [
            new(TrustedProxies.Setting + ":0", "172.16.0.0/12"),
            new(TrustedProxies.Setting + ":1", "10.0.0.5"),
        ]).Build();

        var some = TrustedProxies.Networks(Config(TrustedProxies.Setting, "172.16.0.0/12, 10.0.0.5"));
        var fromArray = TrustedProxies.Networks(array);

        Assert.Empty(TrustedProxies.Networks(Config(TrustedProxies.Setting, null)));
        Assert.Empty(TrustedProxies.Networks(Config(TrustedProxies.Setting, " , ")));
        foreach (var networks in new[] { some, fromArray })
        {
            Assert.Equal([System.Net.IPNetwork.Parse("172.16.0.0/12"), System.Net.IPNetwork.Parse("10.0.0.5/32")], networks);
        }

        Assert.Throws<InvalidOperationException>(() => TrustedProxies.Networks(Config(TrustedProxies.Setting, "not-an-address")));
    }

    [Fact]
    public void Aspnet_forwarded_headers_switch_stops_the_start()
    {
        using var switched = factory.WithWebHostBuilder(b => b.UseSetting(TrustedProxies.BuiltInSwitch, "true"));

        var error = Assert.Throws<InvalidOperationException>(() => switched.CreateClient());

        Assert.Contains("use Rigging:TrustedProxies instead", error.Message, StringComparison.Ordinal);
        TrustedProxies.RefuseBuiltInSwitch(Config(TrustedProxies.BuiltInSwitch, "false"));
        TrustedProxies.RefuseBuiltInSwitch(Config(TrustedProxies.BuiltInSwitch, null));
        Assert.Throws<InvalidOperationException>(() => TrustedProxies.RefuseBuiltInSwitch(Config(TrustedProxies.BuiltInSwitch, "True")));
    }

    private static string Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) ? string.Join(", ", values) : string.Empty;

    private static IConfiguration Config(string key, string? value) =>
        new ConfigurationBuilder().AddInMemoryCollection([new(key, value)]).Build();
}
