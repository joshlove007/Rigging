using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Rigging.Web.Agents;
using Rigging.Web.Alerts;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Hosting;
using Rigging.Web.Search;
using Rigging.Web.Settings;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

/// <summary>
/// Settings in the UI with Compose as the floor (cohesion item 1): Rigging's public address, the sites that may frame
/// it and the proxies it believes, saved on Settings › Address and framing.
/// </summary>
public sealed partial class HostingSettingsTests
{
    private static readonly Actor Admin = new("admin alex", "192.0.2.10");

    [Theory]
    [InlineData("*")]
    [InlineData("https://*.example.com")]
    [InlineData("'self'")]
    [InlineData("self")]
    [InlineData("data:")]
    [InlineData("https:")]
    [InlineData("https://homeport.example.com/tabs")]
    [InlineData("https://homeport.example.com?x=1")]
    [InlineData("https://user@homeport.example.com")]
    [InlineData("http://homeport.example.com")]
    [InlineData("https://homeport.example.com 'unsafe-inline'")]
    [InlineData("")]
    public void Frame_ancestors_refuse_wildcards_keywords_paths_and_plain_http(string value) =>
        Assert.NotNull(HostingSettings.CheckFrameAncestor(value, out _));

    [Theory]
    [InlineData("https://HomePort.Example.com:443", "https://homeport.example.com")]
    [InlineData(" https://homeport.example.com:8443/ ", "https://homeport.example.com:8443")]
    [InlineData("http://localhost:5000", "http://localhost:5000")]
    public void Frame_ancestors_are_stored_the_way_the_CSP_compares_them(string value, string stored)
    {
        Assert.Null(HostingSettings.CheckFrameAncestor(value, out var origin));
        Assert.Equal(stored, origin);
        Assert.Equal(SecurityHeaders.NormalizeOrigin(origin), origin);
    }

    [Theory]
    [InlineData("0.0.0.0/0", false)]
    [InlineData("::/0", false)]
    [InlineData("10.0.0.0/7", false)]
    [InlineData("2001:db8::/31", false)]
    [InlineData("not-an-address", false)]
    [InlineData("::ffff:10.0.0.0/104", false)]
    [InlineData("10.0.0.0/8", true)]
    [InlineData("172.16.0.0/12", true)]
    [InlineData("192.168.0.0/16", true)]
    [InlineData("127.0.0.0/8", true)]
    [InlineData("fd00::/48", true)]
    [InlineData("172.18.0.2", true)]
    [InlineData("198.51.100.0/24", true)]
    [InlineData("2001:db8::/64", true)]
    // Wide public ranges: anyone in them could look local and use the local account.
    [InlineData("203.0.0.0/8", false)]
    [InlineData("172.0.0.0/8", false)]
    [InlineData("198.51.0.0/16", false)]
    [InlineData("100.64.0.0/10", false)]
    [InlineData("2001:db8::/32", false)]
    [InlineData("2001:db8::/48", false)]
    public void Trusted_proxies_refuse_wide_ranges_and_wide_public_ones(string value, bool allowed) =>
        Assert.Equal(allowed, HostingSettings.CheckProxy(value, out _) is null);

    [Fact]
    public async Task The_frame_ancestors_in_effect_are_Compose_plus_the_UI_and_apply_on_the_next_request()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting("Rigging:FrameAncestors", "https://compose.example.com"));
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var session = await FreshSessionAsync(app);
        using var client = app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

        Assert.EndsWith("frame-ancestors https://compose.example.com", await CspAsync(client));
        var added = await AddSiteAsync(app, hosting, "https://HomePort.example.com", session);
        Assert.Equal(HostingOutcome.Saved, added.Outcome);

        Assert.Equal(
            [new("https://compose.example.com", true), new("https://homeport.example.com", false)],
            hosting.FrameAncestorEntries);
        // No restart: the next response already carries it, and dock.js and the wiring read the same list.
        Assert.EndsWith("frame-ancestors https://compose.example.com https://homeport.example.com", await CspAsync(client));
        Assert.Equal("https://compose.example.com https://homeport.example.com", Rigging.Web.Dock.DockScript.HostOrigins(hosting));
        // Saved again in another form, it's the same site.
        Assert.Equal(HostingOutcome.Unchanged, (await hosting.AddFrameAncestorAsync("https://homeport.example.com:443/", Admin, session, Ct)).Outcome);

        // Compose's entry can't be removed here; the UI's can, on the group's confirm.
        var compose = await hosting.RemoveFrameAncestorAsync("https://compose.example.com", Admin, session, Ct);
        Assert.Equal(HostingOutcome.Refused, compose.Outcome);
        Assert.Contains("Compose", compose.Message, StringComparison.Ordinal);
        Assert.Equal(HostingOutcome.Saved, (await hosting.RemoveFrameAncestorAsync("https://homeport.example.com", Admin, session, Ct)).Outcome);
        Assert.EndsWith("frame-ancestors https://compose.example.com", await CspAsync(client));

        var audit = await AuditAsync(app);
        Assert.Contains(("settings.hosting.frame-ancestor.added", "admin alex"), audit);
        Assert.Contains(("settings.hosting.frame-ancestor.removed", "admin alex"), audit);
    }

    [Fact]
    public async Task Saved_values_survive_a_restart_and_framing_turns_on_from_none()
    {
        await using var factory = new RiggingFactory();
        var first = factory.WithWebHostBuilder(_ => { });
        var session = await FreshSessionAsync(first);
        using (var client = first.CreateClient())
        {
            Assert.EndsWith("frame-ancestors 'none'", await CspAsync(client));
        }

        var hosting = first.Services.GetRequiredService<HostingSettings>();
        Assert.Equal(HostingOutcome.Saved, (await AddSiteAsync(first, hosting, "https://homeport.example.com", session)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.AddTrustedProxyAsync("172.18.0.0/16", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("https://rigging.example.com", Admin, session, Ct)).Outcome);
        await first.DisposeAsync();

        await using var second = factory.WithWebHostBuilder(_ => { });
        var again = second.Services.GetRequiredService<HostingSettings>();
        Assert.Equal("https://homeport.example.com", again.FrameAncestors);
        Assert.Equal("172.18.0.0/16", Assert.Single(again.TrustedProxyEntries).Value);
        Assert.Equal("https://rigging.example.com/", second.Services.GetRequiredService<PublicUrl>().Base?.AbsoluteUri);
        using var framed = second.CreateClient();
        Assert.EndsWith("frame-ancestors https://homeport.example.com", await CspAsync(framed));
    }

    [Fact]
    public async Task Every_change_that_widens_trust_needs_a_fresh_confirmation_and_raises_an_alert()
    {
        var alerts = new CapturedAlerts();
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<ISecurityAlerts>(alerts)));
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var (session, code) = await SessionWithCodeAsync(app);

        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddFrameAncestorAsync("https://homeport.example.com", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddTrustedProxyAsync("172.18.0.2", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.SetPublicAddressAsync("https://rigging.example.com", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddFrameAncestorAsync("https://homeport.example.com", Admin, null, Ct)).Outcome);
        Assert.Equal("'none'", hosting.FrameAncestors);
        Assert.Empty(hosting.Proxies);
        Assert.Null(hosting.PublicAddress);
        Assert.Empty(alerts.Raised);
        Assert.DoesNotContain(await AuditAsync(app), a => a.Action.StartsWith("settings.hosting.", StringComparison.Ordinal));

        // A refused value is refused before anything is asked.
        Assert.Equal(HostingOutcome.Refused, (await hosting.AddTrustedProxyAsync("0.0.0.0/0", Admin, session, Ct)).Outcome);

        Assert.True(await app.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(session, code, ConfirmGroup.Address, Admin.Address, Ct));
        // The group's confirm covers the proxy and the address, not who may frame Rigging.
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddFrameAncestorAsync("https://homeport.example.com", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await AddSiteAsync(app, hosting, "https://homeport.example.com", session)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.AddTrustedProxyAsync("172.18.0.2", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("https://rigging.example.com", Admin, session, Ct)).Outcome);
        // Another session's confirmation doesn't count.
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddTrustedProxyAsync("172.18.0.3", Admin, "another-session", Ct)).Outcome);

        Assert.Equal(["settings.hosting.frame-ancestor.added", "settings.hosting.trusted-proxy.added", "public-url-changed"], alerts.Raised.Select(a => a.Kind));
        Assert.All(alerts.Raised, a => Assert.Equal("admin alex", a.Actor));
        Assert.Equal(["172.18.0.2/32"], hosting.TrustedProxyEntries.Select(e => e.Value));

        // Each entry says what it changed: the first that none were trusted before, and one inside a range that it adds nothing.
        foreach (var proxy in new[] { "172.18.0.3", "172.18.0.0/24", "172.18.0.9" })
        {
            Assert.Equal(HostingOutcome.Saved, (await hosting.AddTrustedProxyAsync(proxy, Admin, session, Ct)).Outcome);
        }

        await using var scope = app.Services.CreateAsyncScope();
        var details = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit
            .Where(a => a.Action == "settings.hosting.trusted-proxy.added").OrderBy(a => a.Id).Select(a => a.Details!).ToListAsync(Ct);
        Assert.EndsWith(HostingSettings.NoProxiesBefore, details[0], StringComparison.Ordinal);
        Assert.EndsWith("are believed", details[1], StringComparison.Ordinal);
        Assert.EndsWith("are believed", details[2], StringComparison.Ordinal);
        Assert.EndsWith(HostingSettings.ProxyAlreadyTrusted, details[3], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Letting_a_site_frame_Rigging_always_asks_whatever_is_set(bool settingOff)
    {
        const string site = "https://homeport.example.com";
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var stepUp = app.Services.GetRequiredService<StepUp>();
        var session = await FreshSessionAsync(app);
        await ConfirmNewAsync(app, session, ConfirmScope.Setting);
        var asksLess = settingOff
            ? ConfirmPolicy.Default.WithSetting(on: false, ConfirmPolicy.Default.Hours)
            : ConfirmPolicy.Default.With(ConfirmGroup.Address, ConfirmChoice.DontAsk);
        Assert.Equal(ConfirmSaved.Saved, await stepUp.SetPolicyAsync(asksLess, Admin, session, Ct));
        // The group no longer asks, so a trusted proxy goes straight through.
        Assert.Equal(HostingOutcome.Saved, (await hosting.AddTrustedProxyAsync("172.18.0.2", Admin, session, Ct)).Outcome);

        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddFrameAncestorAsync(site, Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.NeedsStepUp,
            (await hosting.PairAsync(site, "Home", ["theme"], gated: false, fullApp: true, Admin, session, Ct)).Result.Outcome);
        // A confirm for another site, or for the setting, doesn't count.
        await ConfirmFramingAsync(app, session, "https://other.example.com");
        await ConfirmNewAsync(app, session, ConfirmScope.Setting);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.AddFrameAncestorAsync(site, Admin, session, Ct)).Outcome);
        Assert.Equal("'none'", hosting.FrameAncestors);

        Assert.Equal(HostingOutcome.Saved, (await AddSiteAsync(app, hosting, site, session)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(site, false, Admin, session, Ct)).Outcome);
        // The confirm that added the site was used up.
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.SetFullAppAsync(site, true, Admin, session, Ct)).Outcome);
        await ConfirmFramingAsync(app, session, site);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(site, true, Admin, session, Ct)).Outcome);

        // Letting the portal's search find more gives it more, so it asks too. Narrowing it follows the group.
        Task<bool> SearchAsync(SearchCoverage coverage) => SearchChoiceAsync(app, stepUp, session, coverage);
        Assert.True(await SearchAsync(SearchCoverage.PagesOnly));
        await ConfirmFramingAsync(app, session, site);
        Assert.False(await SearchAsync(SearchCoverage.Everything));
        await ConfirmNewAsync(app, session, ConfirmScope.HostSearch);
        Assert.True(await SearchAsync(SearchCoverage.Everything));
        Assert.True(await SearchAsync(SearchCoverage.PagesOnly));
        Assert.False(await SearchAsync(SearchCoverage.Everything));

        // Taking away follows the group, which doesn't ask here.
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(site, false, Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.RemoveFrameAncestorAsync(site, Admin, session, Ct)).Outcome);
    }

    [Fact]
    public async Task Taking_something_away_from_a_framing_site_asks_as_the_group_is_set()
    {
        const string site = "https://homeport.example.com";
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var (session, code) = await SessionWithCodeAsync(app);
        Assert.Equal(HostingOutcome.Saved, (await AddSiteAsync(app, hosting, site, session)).Outcome);
        // Past the window: nothing has confirmed for the group since.
        await WithDbAsync(app, db => db.AdminSessions.Where(s => s.Id == session)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.ConfirmedAt, (DateTimeOffset?)null), Ct));

        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.SetFullAppAsync(site, false, Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.RemoveFrameAncestorAsync(site, Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.RemoveFrameAncestorAsync(site, Admin, null, Ct)).Outcome);
        Assert.True(hosting.IsFullApp(site));
        var stepUp = app.Services.GetRequiredService<StepUp>();
        Assert.False(await SearchChoiceAsync(app, stepUp, session, SearchCoverage.PagesOnly));
        // Choosing what's already chosen changes nothing, so it doesn't ask.
        Assert.True(await SearchChoiceAsync(app, stepUp, session, SearchCoverage.Everything));

        Assert.True(await stepUp.ConfirmCodeAsync(session, code, ConfirmGroup.Address, Admin.Address, Ct));
        Assert.True(await SearchChoiceAsync(app, stepUp, session, SearchCoverage.PagesOnly));
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(site, false, Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.RemoveFrameAncestorAsync(site, Admin, session, Ct)).Outcome);
        Assert.Equal("'none'", hosting.FrameAncestors);
    }

    private static async Task<bool> SearchChoiceAsync(
        WebApplicationFactory<Program> app, StepUp stepUp, string session, SearchCoverage coverage)
    {
        var saved = false;
        await WithDbAsync(app, async db =>
            saved = await DockSettings.ChooseSearchCoverageAsync(db, stepUp, session, coverage, Admin.Name, Admin.Address, Ct));
        return saved;
    }

    [Fact]
    public async Task A_saved_proxy_is_believed_on_the_next_request()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var session = await FreshSessionAsync(app);
        Assert.Empty(hosting.Proxies);

        Assert.Equal(HostingOutcome.Saved, (await hosting.AddTrustedProxyAsync("10.0.0.0/8", Admin, session, Ct)).Outcome);
        var network = Assert.Single(hosting.Proxies);
        Assert.True(network.Contains(IPAddress.Parse("10.1.2.3")));
        Assert.Equal(HostingOutcome.Saved, (await hosting.RemoveTrustedProxyAsync("10.0.0.0/8", Admin, Ct)).Outcome);
        Assert.Empty(hosting.Proxies);
    }

    [Fact]
    public async Task Proxies_are_refused_when_Compose_says_no_proxy_is_used()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting("Rigging:SignIn:ClientAddressFrom", "connection"));
        var result = await app.Services.GetRequiredService<HostingSettings>().AddTrustedProxyAsync("172.18.0.2", Admin, await FreshSessionAsync(app), Ct);
        Assert.Equal(HostingOutcome.Refused, result.Outcome);
        Assert.Contains("ClientAddressFrom", result.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_public_address_overrides_Compose_says_what_depends_on_it_and_can_be_undone()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b
            .UseSetting("Rigging:PublicUrl", "https://old.example.com")
            .UseSetting("Rigging:SignIn:Providers:entra:Enabled", "true")
            .UseSetting("Rigging:SignIn:Providers:entra:Preset", "entra")
            .UseSetting("Rigging:SignIn:Providers:entra:TenantId", "00000000-0000-0000-0000-000000000001")
            .UseSetting("Rigging:SignIn:Providers:entra:ClientId", "entra-client")
            .UseSetting("Rigging:SignIn:Providers:entra:ClientAuth", "secret")
            .UseSetting("Rigging:SignIn:Providers:entra:ClientSecretFile", "/run/secrets/unused"));
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var publicUrl = app.Services.GetRequiredService<PublicUrl>();
        var session = await FreshSessionAsync(app);

        Assert.Equal(HostingOutcome.Refused, (await hosting.SetPublicAddressAsync("https://new.example.com/rigging", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Refused, (await hosting.SetPublicAddressAsync("https://me@new.example.com", Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Refused, (await hosting.SetPublicAddressAsync("ftp://new.example.com", Admin, session, Ct)).Outcome);

        var effects = await hosting.PublicAddressEffectsAsync(new Uri("https://new.example.com"), Ct);
        Assert.Contains(effects, e => e.Contains("https://new.example.com/signin/oidc/entra/callback", StringComparison.Ordinal));
        Assert.Contains(effects, e => e.StartsWith("Pairing commands for new hosts use https://new.example.com/", StringComparison.Ordinal));

        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("https://new.example.com", Admin, session, Ct)).Outcome);
        Assert.Equal("https://new.example.com/", publicUrl.Base?.AbsoluteUri);
        Assert.Equal("https://new.example.com/agent/v1", publicUrl.For("/agent/v1").AbsoluteUri);
        Assert.Equal("https://old.example.com/", hosting.PreviousPublicAddress?.AbsoluteUri);
        Assert.Equal("https://new.example.com/", Rigging.Web.Agents.PairingCodes.AgentUrl(new(), publicUrl)?.AbsoluteUri);

        // Empty goes back to Compose's, and the one before stays one click away.
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("", Admin, session, Ct)).Outcome);
        Assert.Equal("https://old.example.com/", publicUrl.Base?.AbsoluteUri);
        Assert.False(hosting.PublicAddressSaved);
        Assert.Equal("https://new.example.com/", hosting.PreviousPublicAddress?.AbsoluteUri);
        Assert.Contains(await AuditAsync(app), a => a.Action == "settings.hosting.public-url");
    }

    private const string ProviderId = "x";

    private static IWebHostBuilder WithProvider(IWebHostBuilder b) => b
        .UseSetting($"Rigging:SignIn:Providers:{ProviderId}:Enabled", "true")
        .UseSetting($"Rigging:SignIn:Providers:{ProviderId}:Issuer", "https://idp.example.com")
        .UseSetting($"Rigging:SignIn:Providers:{ProviderId}:ClientId", "x")
        .UseSetting($"Rigging:SignIn:Providers:{ProviderId}:ClientSecretFile", "/run/secrets/x");

    /// <summary>Review on #120: clearing the address under a provider would break sign-in and, at the next start, Rigging.</summary>
    [Fact]
    public async Task The_address_a_provider_needs_cant_be_cleared()
    {
        await using var factory = new RiggingFactory();
        var first = factory.WithWebHostBuilder(_ => { });
        Assert.Equal(HostingOutcome.Saved,
            (await first.Services.GetRequiredService<HostingSettings>().SetPublicAddressAsync("https://rigging.example.com", Admin, await FreshSessionAsync(first), Ct)).Outcome);
        await first.DisposeAsync();

        // The saved address counts at startup, so the provider is on.
        await using var app = factory.WithWebHostBuilder(b => WithProvider(b));
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        Assert.True(app.Services.GetRequiredService<SignInSettings>().Providers[ProviderId].Enabled);

        var cleared = await hosting.SetPublicAddressAsync("", Admin, await FreshSessionAsync(app), Ct);
        Assert.Equal(HostingOutcome.Refused, cleared.Outcome);
        Assert.Contains("can't be cleared", cleared.Message, StringComparison.Ordinal);
        Assert.Equal("https://rigging.example.com/", hosting.PublicAddress?.AbsoluteUri);
    }

    [Fact]
    public async Task A_provider_without_any_address_starts_Rigging_with_providers_off()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => WithProvider(b));
        using var client = app.CreateClient();

        using var health = await client.GetAsync(new Uri("/healthz", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, health.StatusCode);
        Assert.False(app.Services.GetRequiredService<SignInSettings>().Providers[ProviderId].Enabled);
    }

    /// <summary>Review on #120: an add reads the stored list inside the gate, so a stale copy never drops an entry.</summary>
    [Fact]
    public async Task An_add_keeps_entries_saved_since_the_cache_was_read()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var session = await FreshSessionAsync(app);
        Assert.Equal(HostingOutcome.Saved, (await AddSiteAsync(app, hosting, "https://one.example.com", session)).Outcome);

        // Saved behind the cache's back, as another process would.
        await WithDbAsync(app, async db =>
        {
            var row = await db.Settings.AsTracking().SingleAsync(s => s.Key == HostingSettings.FrameAncestorsKey, Ct);
            row.Value += " https://two.example.com";
            await db.SaveChangesAsync(Ct);
        });

        Assert.Equal(HostingOutcome.Saved, (await AddSiteAsync(app, hosting, "https://three.example.com", session)).Outcome);
        Assert.Equal("https://one.example.com https://two.example.com https://three.example.com", hosting.FrameAncestors);
    }

    [Fact]
    public async Task Undo_offers_no_stale_address_after_a_change_from_not_set()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var session = await FreshSessionAsync(app);

        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("https://a.example.com", Admin, session, Ct)).Outcome);
        Assert.Null(hosting.PreviousPublicAddress);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("https://b.example.com", Admin, session, Ct)).Outcome);
        Assert.Equal("https://a.example.com/", hosting.PreviousPublicAddress?.AbsoluteUri);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("", Admin, session, Ct)).Outcome);
        Assert.Equal("https://b.example.com/", hosting.PreviousPublicAddress?.AbsoluteUri);

        // From "not set" there's nothing to go back to: b.example.com isn't offered any more.
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetPublicAddressAsync("https://c.example.com", Admin, session, Ct)).Outcome);
        Assert.Null(hosting.PreviousPublicAddress);
    }

    [Fact]
    public async Task The_page_never_shows_in_a_frame()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.UseSetting("Rigging:FrameAncestors", "https://homeport.example.com"));
        var session = await SessionAsync(app, await AddAdminAsync(app, "address-page"));
        using var client = Client(app);

        using var page = await GetWithSessionAsync(client, "/settings/address", session);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Contains("Address and framing", await page.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.EndsWith("frame-ancestors 'none'", page.Headers.GetValues("Content-Security-Policy").Single(), StringComparison.Ordinal);
    }

    private static async Task<string> CspAsync(HttpClient client)
    {
        using var response = await client.GetAsync(new Uri("/healthz", UriKind.Relative), Ct);
        return response.Headers.GetValues("Content-Security-Policy").Single();
    }

    [Fact]
    public async Task The_address_for_agents_needs_a_confirmation_wins_over_Compose_and_survives_a_restart()
    {
        var alerts = new CapturedAlerts();
        await using var factory = new RiggingFactory();
        var first = factory.WithWebHostBuilder(b => b
            .UseSetting("Rigging:PublicUrl", "https://rigging.example.com")
            .UseSetting("Rigging:Agents:PublicUrl", "http://compose.example.com:8080")
            .ConfigureTestServices(s => s.AddSingleton<ISecurityAlerts>(alerts)));
        var hosting = first.Services.GetRequiredService<HostingSettings>();
        var publicUrl = first.Services.GetRequiredService<PublicUrl>();
        var options = first.Services.GetRequiredService<IOptions<AgentOptions>>().Value;
        var (session, code) = await SessionWithCodeAsync(first);

        // What a new host couldn't use, or the command couldn't carry, is refused before anything is asked.
        foreach (var bad in new[] { "http://localhost:8080", "http://127.0.0.1", "ftp://nas.example.com", "nas", "http://nas.example.com/path" })
        {
            Assert.Equal(HostingOutcome.Refused, (await hosting.SetAgentAddressAsync(bad, Admin, session, Ct)).Outcome);
        }

        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.SetAgentAddressAsync("http://192.168.1.10:8080", Admin, session, Ct)).Outcome);
        Assert.Equal("http://compose.example.com:8080/", PairingCodes.AgentUrl(options, publicUrl)?.AbsoluteUri);

        Assert.True(await first.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(session, code, ConfirmGroup.Address, Admin.Address, Ct));
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetAgentAddressAsync("http://192.168.1.10:8080", Admin, session, Ct)).Outcome);
        Assert.Equal("http://192.168.1.10:8080/", PairingCodes.AgentUrl(options, publicUrl)?.AbsoluteUri);
        Assert.Equal("agent-url-changed", Assert.Single(alerts.Raised).Kind);
        Assert.Contains(("settings.hosting.agent-url", "admin alex"), await AuditAsync(first));
        await first.DisposeAsync();

        await using var second = factory.WithWebHostBuilder(b => b.UseSetting("Rigging:PublicUrl", "https://rigging.example.com"));
        var again = second.Services.GetRequiredService<HostingSettings>();
        Assert.Equal("http://192.168.1.10:8080/", again.SavedAgentAddress?.AbsoluteUri);

        // Emptied, it goes back to the public address, with a confirmation again.
        var fresh = await FreshSessionAsync(second);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await again.SetAgentAddressAsync("", Admin, "another-session", Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await again.SetAgentAddressAsync("", Admin, fresh, Ct)).Outcome);
        Assert.Equal("https://rigging.example.com/", PairingCodes.AgentUrl(
            second.Services.GetRequiredService<IOptions<AgentOptions>>().Value, second.Services.GetRequiredService<PublicUrl>())?.AbsoluteUri);
    }

    [Fact]
    public async Task What_address_and_framing_changes_write_to_the_audit_log_is_what_alerts()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var session = await FreshSessionAsync(app);

        HostingResult[] results =
        [
            await hosting.SetPublicAddressAsync("https://rigging.example.com", Admin, session, Ct),
            await hosting.SetAgentAddressAsync("http://192.168.1.10:8080", Admin, session, Ct),
            await hosting.SetAgentAddressAsync("", Admin, session, Ct),
            await AddSiteAsync(app, hosting, "https://homeport.example.com", session),
            await hosting.RemoveFrameAncestorAsync("https://homeport.example.com", Admin, session, Ct),
            await hosting.AddTrustedProxyAsync("172.18.0.2", Admin, session, Ct),
            await hosting.RemoveTrustedProxyAsync("172.18.0.2", Admin, Ct),
        ];
        Assert.All(results, r => Assert.Equal(HostingOutcome.Saved, r.Outcome));

        List<AuditEntry> entries = [];
        await WithDbAsync(app, async db => entries = await db.Audit.AsNoTracking()
            .Where(a => a.Action.StartsWith("settings.hosting.") && a.Action != "settings.hosting.public-url.previous")
            .OrderBy(a => a.Id).ToListAsync(Ct));
        Assert.Equal(results.Length, entries.Count);
        Assert.All(entries, e => Assert.Equal("access-change", Alert.Key(AlertWatcher.Classify(e)!.Event)));
        Assert.Equal(
            ["the address new hosts are told to reach Rigging at changed from https://rigging.example.com/ to http://192.168.1.10:8080/",
             "the address new hosts are told to reach Rigging at changed from http://192.168.1.10:8080/ to https://rigging.example.com/ (the server's setting)"],
            entries.Where(e => e.Action == "settings.hosting.agent-url").Select(e => e.Details));
    }

    private static async Task<List<(string Action, string Actor)>> AuditAsync(WebApplicationFactory<Program> app)
    {
        List<(string, string)> rows = [];
        await WithDbAsync(app, async db =>
            rows = [.. (await db.Audit.AsNoTracking().ToListAsync(Ct)).Select(a => (a.Action, a.Actor))]);
        return rows;
    }

    /// <summary>Confirms it's the admin for letting <paramref name="site"/> frame Rigging, which always asks.</summary>
    private static async Task ConfirmFramingAsync(WebApplicationFactory<Program> app, string session, string site)
    {
        Assert.Null(HostingSettings.CheckFrameAncestor(site, out var origin));
        await ConfirmNewAsync(app, session, ConfirmScope.ForFraming(origin));
    }

    // With a recovery code each time: an authenticator code works once.
    private static async Task ConfirmNewAsync(WebApplicationFactory<Program> app, string session, ConfirmScope scope)
    {
        var codes = Totp.NewRecoveryCodes();
        var hashes = Totp.HashRecoveryCodes(codes);
        await WithDbAsync(app, async db =>
        {
            var admin = await db.AdminSessions.Where(s => s.Id == session).Select(s => s.AdminId).SingleAsync(Ct);
            await db.Admins.Where(a => a.Id == admin).ExecuteUpdateAsync(s => s.SetProperty(a => a.RecoveryCodes, hashes), Ct);
        });
        Assert.True(await app.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(session, codes[0], scope, Admin.Address, Ct));
    }

    private static async Task<HostingResult> AddSiteAsync(WebApplicationFactory<Program> app, HostingSettings hosting, string site, string session)
    {
        await ConfirmFramingAsync(app, session, site);
        return await hosting.AddFrameAncestorAsync(site, Admin, session, Ct);
    }

    /// <summary>A session that has just confirmed it's the admin.</summary>
    private static async Task<string> FreshSessionAsync(WebApplicationFactory<Program> app)
    {
        var (session, code) = await SessionWithCodeAsync(app);
        Assert.True(await app.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(session, code, ConfirmGroup.Address, Admin.Address, Ct));
        return session;
    }

    private static async Task<(string Session, string Code)> SessionWithCodeAsync(WebApplicationFactory<Program> app)
    {
        var secret = Totp.NewSecret();
        var session = AdminSessions.HashToken(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)));
        await WithDbAsync(app, async db =>
        {
            var protector = app.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(SignInFlow.TotpPurpose);
            var admin = new Admin
            {
                UserName = $"alex-{Guid.NewGuid():N}"[..20], PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow, CredentialStamp = "stamp",
                TotpSecretProtected = protector.Protect(Totp.ToBase32(secret)),
            };
            db.Admins.Add(admin);
            await db.SaveChangesAsync(Ct);
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession
            {
                Id = session, AdminId = admin.Id, CreatedAt = now, LastSeenAt = now, ExpiresAt = now + AdminSessions.IdleTimeout,
            });
            await db.SaveChangesAsync(Ct);
        });
        return (session, Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)));
    }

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
