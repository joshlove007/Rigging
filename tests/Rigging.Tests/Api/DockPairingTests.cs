using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Dock;
using Rigging.Web.Hosting;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.Api;

/// <summary>
/// The Dock pairing page (protocol §10, cohesion item 2, closes Rigging #7): a host opens it top-level, a Rigging admin who
/// has just confirmed it's them approves what it may do, and Rigging sends the browser back with the answer.
/// </summary>
public sealed partial class DockPairingTests
{
    private const string Host = "https://home.example.com";
    private const string Return = Host + "/dock/return";

    private static string PageUrl(string capabilities = "theme navigate search", string? extra = null) =>
        $"{DockPairingNames.PagePath}?dock=1&host_origin={Uri.EscapeDataString(Host)}&host_name=Home&return_uri={Uri.EscapeDataString(Return)}" +
        $"&state=abc123&capabilities={Uri.EscapeDataString(capabilities)}{extra}";

    [Theory]
    [InlineData("2", Host, Return, "s", "It isn't a Dock pairing request.")]
    [InlineData("1", "https://*.example.com", Return, "s", "address isn't one")]
    [InlineData("1", "http://home.example.com", "http://home.example.com/r", "s", "address isn't one")]
    [InlineData("1", "https://home.example.com/tabs", Return, "s", "address isn't one")]
    [InlineData("1", Host, "https://other.example.com/r", "s", "go back to")]
    [InlineData("1", Host, Return + "?x=1", "s", "go back to")]
    [InlineData("1", Host, "https://user@home.example.com/r", "s", "go back to")]
    [InlineData("1", Host, Return, "", "state")]
    [InlineData("1", Host, Return, "has space", "state")]
    public void A_bad_request_is_refused_before_anyone_sees_it(string marker, string origin, string back, string state, string problem)
    {
        Assert.Null(DockPairingRequest.Read(marker, origin, "Home", back, state, "theme", null, out var why));
        Assert.Contains(problem, why, StringComparison.Ordinal);
    }

    [Fact]
    public void Only_what_Rigging_offers_is_asked_and_names_are_plain_text()
    {
        var request = DockPairingRequest.Read("1", "https://Home.Example.com", "  Home\u202E\tportal ", "https://home.example.com/r", "s", "status theme badge search", "1", out _);
        Assert.NotNull(request);
        Assert.Equal(Host, request.Origin);
        Assert.Equal("Home portal", request.Name);
        Assert.Equal(["theme", "search"], request.Capabilities);
        Assert.True(request.Gated);
        Assert.Null(DockPairingRequest.Read("1", Host, new string('x', 41), Return, "s", "", null, out _));
        Assert.Equal("https://home.example.com/r?state=s&result=allowed&capabilities=theme&gated=1&fullApp=0", request.ReturnWith("allowed", ["theme"]));
        Assert.Equal("https://home.example.com/r?state=s&result=denied", request.ReturnWith("denied"));
    }

    [Theory]
    [InlineData("https://home.example.com", "https://rigging.example.com/", true)]
    [InlineData("https://example.com", "https://rigging.example.com/", true)]
    [InlineData("https://home.example.net", "https://rigging.example.com/", false)]
    [InlineData("http://home.example.com", "https://rigging.example.com/", false)]
    [InlineData("https://192.0.2.1", "https://192.0.2.2/", false)]
    [InlineData("https://a.co.uk", "https://b.co.uk/", false)]
    [InlineData("https://home.example.co.uk", "https://rigging.example.co.uk/", true)]
    [InlineData("https://home.duckdns.org", "https://rigging.duckdns.org/", false)]
    [InlineData("https://home.myhome.duckdns.org", "https://rigging.myhome.duckdns.org/", true)]
    [InlineData("https://co.uk", "https://example.co.uk/", false)]
    public void Same_site_is_a_cautious_guess(string host, string rigging, bool same) =>
        Assert.Equal(same, DockPairingEndpoints.LooksSameSite(new Uri(host), new Uri(rigging)));

    [Fact]
    public async Task The_page_is_top_level_only_and_its_form_may_go_back_only_to_the_portal()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting(SecurityHeaders.FrameAncestorsSetting, "https://other.example.com"));
        var (token, _) = await FreshAdminAsync(app);
        using var client = Client(app);

        using var page = await GetAsync(client, PageUrl(), token);
        var csp = page.Headers.GetValues("Content-Security-Policy").Single();
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.EndsWith("frame-ancestors 'none'", csp, StringComparison.Ordinal);
        Assert.Contains($"form-action 'self' {Host};", csp, StringComparison.Ordinal);
        Assert.Equal("DENY", page.Headers.GetValues("X-Frame-Options").Single());
        Assert.True(page.Headers.CacheControl?.NoStore);

        // Without a session, signing in comes first.
        using var anonymous = await client.GetAsync(new Uri(PageUrl(), UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, anonymous.StatusCode);
        Assert.StartsWith("/signin", anonymous.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_a_fresh_confirmation_the_page_asks_for_one_first()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var (token, secret) = await AdminWithCodeAsync(app);
        using var client = Client(app);

        using var page = await GetAsync(client, PageUrl(), token);
        var html = await page.Content.ReadAsStringAsync(Ct);
        Assert.Contains("Two-factor code", html, StringComparison.Ordinal);
        Assert.DoesNotContain(">Allow<", html, StringComparison.Ordinal);

        // The code is posted with anti-forgery protection, then the page shows the approval.
        var (cookie, form) = Antiforgery(page, html);
        using var confirm = await PostAsync(client, DockPairingNames.ConfirmPath, token, cookie,
            [new(form.Name, form.Value), new("code", Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow))), new("return", PageUrl()), new("host_origin", Host)]);
        Assert.Equal(HttpStatusCode.Redirect, confirm.StatusCode);
        Assert.Equal(PageUrl(), confirm.Headers.Location?.OriginalString);
        using var again = await GetAsync(client, PageUrl(), token);
        Assert.Contains(">Allow<", await again.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Allowing_pairs_the_host_with_what_was_ticked_and_goes_back_with_the_answer()
    {
        var alerts = new CapturedAlerts();
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<ISecurityAlerts>(alerts)));
        var (token, _) = await FreshAdminAsync(app);
        using var client = Client(app);

        using var answer = await AnswerAsync(client, token, PageUrl(), "allow", approve: ["theme", "search", "status"], fullApp: true);

        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.Equal($"{Return}?state=abc123&result=allowed&capabilities=theme%20search&fullApp=1", answer.Headers.Location?.OriginalString);
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        Assert.Equal(Host, hosting.FrameAncestors);
        Assert.True(hosting.IsFullApp(Host));
        var approval = hosting.ApprovalFor(Host);
        Assert.NotNull(approval);
        Assert.Equal(["theme", "search"], approval.Capabilities);
        Assert.Equal("Home", approval.Name);
        Assert.Equal($"{Host}=theme,search", DockScript.ApprovedCapabilities(hosting));
        Assert.Equal("dock.paired", Assert.Single(alerts.Raised).Kind);
        Assert.Contains(await AuditActionsAsync(app), a => a == "dock.paired");

        // Approved again in place (§10.9): what's approved now replaces it, fewer things and no full app included.
        // The confirm that paired it is used up, so this takes another.
        using var asks = await GetAsync(client, PageUrl(), token);
        Assert.DoesNotContain(">Allow<", await asks.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        await ConfirmAgainAsync(app, token);
        using var again = await AnswerAsync(client, token, PageUrl(), "allow", approve: ["navigate"], fullApp: false);
        Assert.Equal($"{Return}?state=abc123&result=allowed&capabilities=navigate&fullApp=0", again.Headers.Location?.OriginalString);
        Assert.Equal(["navigate"], hosting.ApprovalFor(Host)!.Capabilities);
        Assert.False(hosting.IsFullApp(Host));

        // The page starts from that approval.
        await ConfirmAgainAsync(app, token);
        using var page = await GetAsync(client, PageUrl(), token);
        var html = await page.Content.ReadAsStringAsync(Ct);
        Assert.Contains("already paired", html, StringComparison.Ordinal);
        Assert.Matches("id=\"rg-cap-navigate\"[^>]*checked", html);
        Assert.DoesNotMatch("id=\"rg-cap-theme\"[^>]*checked", html);
        Assert.DoesNotMatch("id=\"rg-full-app\"[^>]*checked", html);

        // Removing the site unpairs it.
        Assert.Equal(HostingOutcome.Saved, (await hosting.RemoveFrameAncestorAsync(Host, new("admin", null), AdminSessions.HashToken(token), Ct)).Outcome);
        Assert.Null(hosting.ApprovalFor(Host));
        Assert.Contains(await AuditActionsAsync(app), a => a == "dock.unpaired");
    }

    [Fact]
    public async Task Cancelling_saves_nothing_and_says_denied()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var (token, _) = await FreshAdminAsync(app);
        using var client = Client(app);

        using var answer = await AnswerAsync(client, token, PageUrl(), "deny", approve: ["theme"], fullApp: true);

        Assert.Equal(HttpStatusCode.SeeOther, answer.StatusCode);
        Assert.Equal($"{Return}?state=abc123&result=denied", answer.Headers.Location?.OriginalString);
        Assert.Equal("'none'", app.Services.GetRequiredService<HostingSettings>().FrameAncestors);
    }

    [Fact]
    public async Task An_answer_without_a_fresh_confirmation_or_anti_forgery_token_pairs_nothing()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var (token, _) = await AdminWithCodeAsync(app);
        using var client = Client(app);

        // The page only asks for a code, but a hand-made answer with a valid token still needs the confirmation.
        using var page = await GetAsync(client, PageUrl(), token);
        var (cookie, form) = Antiforgery(page, await page.Content.ReadAsStringAsync(Ct));
        using var stale = await PostAsync(client, DockPairingNames.AnswerPath, token, cookie,
            [new(form.Name, form.Value), new("dock", "1"), new("host_origin", Host), new("host_name", "Home"), new("return_uri", Return), new("state", "abc123"),
             new("capabilities", "theme navigate search"), new("approve", "theme"), new("decision", "allow")]);
        Assert.Equal(HttpStatusCode.Redirect, stale.StatusCode);
        Assert.Equal(PageUrl(), stale.Headers.Location?.OriginalString);

        using var forged = await PostAsync(client, DockPairingNames.AnswerPath, token, cookie: null,
            [new("dock", "1"), new("host_origin", Host), new("return_uri", Return), new("state", "abc123"), new("decision", "allow")]);
        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal("'none'", app.Services.GetRequiredService<HostingSettings>().FrameAncestors);
    }

    [Fact]
    public async Task A_gated_request_from_another_site_is_refused_on_the_page_and_going_back_takes_a_click()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting(PublicUrl.Setting, "https://rigging.example.net"));
        var (token, _) = await FreshAdminAsync(app);
        using var client = Client(app);

        // Never sent back by itself: the page says why, and going back takes a click.
        using var page = await GetAsync(client, PageUrl(extra: "&gated=1"), token);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Null(page.Headers.Location);
        var html = await page.Content.ReadAsStringAsync(Ct);
        Assert.Contains("only allows that for a portal", html, StringComparison.Ordinal);
        Assert.Contains($"href=\"{Return}?state=abc123&amp;result=denied\"", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<form", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_portal_starts_with_everything_working_inside_it_ticked()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting(PublicUrl.Setting, "https://rigging.example.com"));
        var (token, _) = await FreshAdminAsync(app);
        using var client = Client(app);

        using var page = await GetAsync(client, PageUrl(), token);
        Assert.Matches("id=\"rg-full-app\"[^>]*checked", await page.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task A_gated_request_on_the_same_site_shows_the_trust_and_returns_gated()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting(PublicUrl.Setting, "https://rigging.example.com"));
        var (token, _) = await FreshAdminAsync(app);
        using var client = Client(app);

        using var page = await GetAsync(client, PageUrl(extra: "&gated=1"), token);
        Assert.Contains("serves Rigging through its own gate", await page.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        using var answer = await AnswerAsync(client, token, PageUrl(extra: "&gated=1"), "allow", approve: ["theme"], fullApp: true);
        Assert.Equal($"{Return}?state=abc123&result=allowed&capabilities=theme&gated=1&fullApp=1", answer.Headers.Location?.OriginalString);
        Assert.True(app.Services.GetRequiredService<HostingSettings>().ApprovalFor(Host)!.Gated);
    }

    [Fact]
    public async Task The_manifest_names_the_pairing_page_and_dock_js_keeps_to_what_was_approved()
    {
        await using var factory = new RiggingFactory();
        using var client = factory.CreateClient();
        var manifest = await client.GetStringAsync(new Uri(DockEndpoints.ManifestPath, UriKind.Relative), Ct);
        Assert.Contains("\"pairing\":{\"url\":\"/connect/dock\"}", manifest, StringComparison.Ordinal);

        var code = await client.GetStringAsync(new Uri("/js/dock.js", UriKind.Relative), Ct);
        Assert.Contains("capabilities: capabilitiesFor(origin)", code, StringComparison.Ordinal);
        Assert.Contains("capabilitiesFor(origin).includes(t)", code, StringComparison.Ordinal);
    }

    // Helpers.

    private static async Task<(string Token, byte[] Secret)> AdminWithCodeAsync(WebApplicationFactory<Program> app)
    {
        var admin = await AddAdminAsync(app, $"pair-{Guid.NewGuid():N}"[..16]);
        var secret = Totp.NewSecret();
        await WithDbAsync(app, async db =>
        {
            var row = await db.Admins.AsTracking().SingleAsync(a => a.Id == admin.Id, Ct);
            row.TotpSecretProtected = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(SignInFlow.TotpPurpose).Protect(Totp.ToBase32(secret));
            await db.SaveChangesAsync(Ct);
        });
        return (await SessionAsync(app, admin), secret);
    }

    private static async Task<(string Token, byte[] Secret)> FreshAdminAsync(WebApplicationFactory<Program> app)
    {
        var (token, secret) = await AdminWithCodeAsync(app);
        Assert.True(await app.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(
            AdminSessions.HashToken(token), Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)), ConfirmScope.ForFraming(Host), null, Ct));
        return (token, secret);
    }

    // With a recovery code: an authenticator code works once.
    private static async Task ConfirmAgainAsync(WebApplicationFactory<Program> app, string token)
    {
        var session = AdminSessions.HashToken(token);
        var codes = Totp.NewRecoveryCodes();
        var hashes = Totp.HashRecoveryCodes(codes);
        await WithDbAsync(app, async db =>
        {
            var admin = await db.AdminSessions.Where(s => s.Id == session).Select(s => s.AdminId).SingleAsync(Ct);
            await db.Admins.Where(a => a.Id == admin).ExecuteUpdateAsync(s => s.SetProperty(a => a.RecoveryCodes, hashes), Ct);
        });
        Assert.True(await app.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(session, codes[0], ConfirmScope.ForFraming(Host), null, Ct));
    }

    private static async Task<HttpResponseMessage> GetAsync(HttpClient client, string path, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Cookie", $"__Host-rigging={token}");
        request.Headers.Add("Sec-Fetch-Dest", "document");
        return await client.SendAsync(request, Ct);
    }

    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient client, string path, string token, string? cookie, IEnumerable<KeyValuePair<string, string>> fields)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(fields) };
        request.Headers.Add("Cookie", $"__Host-rigging={token}" + (cookie is null ? string.Empty : $"; {cookie}"));
        request.Headers.Add("Sec-Fetch-Dest", "document");
        return await client.SendAsync(request, Ct);
    }

    // The answer as the page's form would post it: its hidden fields, the ticked boxes and the button.
    private static async Task<HttpResponseMessage> AnswerAsync(
        HttpClient client, string token, string pageUrl, string decision, IReadOnlyList<string> approve, bool fullApp)
    {
        using var page = await GetAsync(client, pageUrl, token);
        var html = await page.Content.ReadAsStringAsync(Ct);
        var (cookie, form) = Antiforgery(page, html);
        var answerForm = html[html.IndexOf("action=\"/connect/dock/answer\"", StringComparison.Ordinal)..];
        List<KeyValuePair<string, string>> fields = [new(form.Name, form.Value)];
        foreach (Match hidden in HiddenField().Matches(answerForm))
        {
            if (hidden.Groups[1].Value != form.Name)
            {
                fields.Add(new(hidden.Groups[1].Value, System.Net.WebUtility.HtmlDecode(hidden.Groups[2].Value)));
            }
        }

        fields.AddRange(approve.Select(token => new KeyValuePair<string, string>("approve", token)));
        if (fullApp)
        {
            fields.Add(new("full_app", "on"));
        }

        fields.Add(new("decision", decision));
        return await PostAsync(client, DockPairingNames.AnswerPath, token, cookie, fields);
    }

    private static (string Cookie, (string Name, string Value) Form) Antiforgery(HttpResponseMessage page, string html)
    {
        var cookie = page.Headers.GetValues("Set-Cookie").First(c => c.Contains("Antiforgery", StringComparison.OrdinalIgnoreCase)).Split(';')[0];
        var field = AntiforgeryField().Match(html);
        Assert.True(field.Success, "The page has no anti-forgery field.");
        return (cookie, (field.Groups[1].Value, System.Net.WebUtility.HtmlDecode(field.Groups[2].Value)));
    }

    private static async Task<List<string>> AuditActionsAsync(WebApplicationFactory<Program> app)
    {
        List<string> rows = [];
        await WithDbAsync(app, async db => rows = await db.Audit.AsNoTracking().Select(a => a.Action).ToListAsync(Ct));
        return rows;
    }

    [GeneratedRegex("<input type=\"hidden\" name=\"([^\"]+)\" value=\"([^\"]*)\"")]
    private static partial Regex HiddenField();

    [GeneratedRegex("<input type=\"hidden\" name=\"(__RequestVerificationToken)\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryField();

    private sealed class CapturedAlerts : ISecurityAlerts
    {
        public List<SecurityAlert> Raised { get; } = [];

        public Task RaiseAsync(SecurityAlert alert, CancellationToken ct)
        {
            lock (Raised)
            {
                Raised.Add(alert);
            }

            return Task.CompletedTask;
        }
    }
}
