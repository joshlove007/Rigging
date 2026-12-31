using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Hosting;
using Rigging.Web.Data;
using static Rigging.Tests.Api.ApiSupport;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

/// <summary>
/// Full-app framing per site (Dock §12.2): with it on, the account, token, sign-in settings, users and alerts pages work
/// inside that site; off, only the other pages do. On by default; Compose's sites are set in Compose.
/// </summary>
public sealed partial class HostingSettingsTests
{
    private const string Home = "https://homeport.example.com";
    private const string Other = "https://other.example.com";

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("https://homeport.example.com")]
    [InlineData("  https://homeport.example.com    https://other.example.com  ")]
    public async Task What_an_older_Rigging_saved_reads_as_is_with_everything_working_inside(string? stored)
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(_ => { });
        await WithDbAsync(app, async db =>
        {
            db.Settings.Add(new Setting { Key = HostingSettings.FrameAncestorsKey, Value = stored, UpdatedAt = DateTimeOffset.UtcNow });
            await db.SaveChangesAsync(Ct);
        });
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        await hosting.LoadAsync(Ct);
        // Read twice: nothing is rewritten on the way.
        await hosting.LoadAsync(Ct);

        var expected = (stored ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(expected, hosting.FrameAncestorEntries.Select(e => e.Value));
        Assert.All(hosting.FrameAncestorEntries, e => Assert.True(e.FullApp));
        Assert.Equal(hosting.FrameAncestors, hosting.FullAppAncestors);
        await WithDbAsync(app, async db =>
        {
            Assert.Equal(stored, (await db.Settings.AsNoTracking().SingleAsync(s => s.Key == HostingSettings.FrameAncestorsKey, Ct)).Value);
            Assert.False(await db.Settings.AnyAsync(s => s.Key == HostingSettings.LimitedAncestorsKey, Ct));
        });
    }

    [Fact]
    public async Task Turning_it_off_narrows_the_pages_it_covers_without_a_confirmation_and_on_needs_one()
    {
        var alerts = new CapturedAlerts();
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<ISecurityAlerts>(alerts)));
        var hosting = app.Services.GetRequiredService<HostingSettings>();
        var fresh = await FreshSessionAsync(app);
        Assert.Equal(HostingOutcome.Saved, (await hosting.AddFrameAncestorAsync(Home, Admin, fresh, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.AddFrameAncestorAsync(Other, Admin, fresh, Ct)).Outcome);
        Assert.True(hosting.IsFullApp(Home));
        alerts.Raised.Clear();

        // Off: no confirmation, no alert, audited, and the list of sites itself is untouched.
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(Home, false, Admin, null, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Unchanged, (await hosting.SetFullAppAsync(Home, false, Admin, null, Ct)).Outcome);
        Assert.False(hosting.IsFullApp(Home));
        Assert.Equal($"{Home} {Other}", hosting.FrameAncestors);
        Assert.Equal(Other, hosting.FullAppAncestors);
        Assert.Empty(alerts.Raised);

        using var client = app.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });
        Assert.EndsWith($"frame-ancestors {Other}", await CspAsync(client, "/settings/tokens"));
        Assert.EndsWith($"frame-ancestors {Other}", await CspAsync(client, "/account"));
        Assert.EndsWith($"frame-ancestors {Other}", await CspAsync(client, "/settings/alerts"));
        Assert.EndsWith($"frame-ancestors {Home} {Other}", await CspAsync(client, "/apps"));
        Assert.Equal(Other, Rigging.Web.Dock.DockScript.FullAppOrigins(hosting));

        // On again: widening, so a session that hasn't just confirmed is asked, and then it's alerted.
        var (stale, code) = await SessionWithCodeAsync(app);
        Assert.Equal(HostingOutcome.NeedsStepUp, (await hosting.SetFullAppAsync(Home, true, Admin, stale, Ct)).Outcome);
        Assert.False(hosting.IsFullApp(Home));
        Assert.True(await app.Services.GetRequiredService<StepUp>().ConfirmCodeAsync(stale, code, Admin.Address, Ct));
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(Home, true, Admin, stale, Ct)).Outcome);
        Assert.True(hosting.IsFullApp(Home));
        Assert.Equal("settings.hosting.full-app.on", Assert.Single(alerts.Raised).Kind);

        var audit = await AuditAsync(app);
        Assert.Contains(("settings.hosting.full-app.off", "admin alex"), audit);
        Assert.Contains(("settings.hosting.full-app.on", "admin alex"), audit);
    }

    [Fact]
    public async Task The_choice_survives_a_restart_and_goes_with_a_removed_site()
    {
        await using var factory = new RiggingFactory();
        var first = factory.WithWebHostBuilder(_ => { });
        var hosting = first.Services.GetRequiredService<HostingSettings>();
        var session = await FreshSessionAsync(first);
        Assert.Equal(HostingOutcome.Saved, (await hosting.AddFrameAncestorAsync(Home, Admin, session, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await hosting.SetFullAppAsync(Home, false, Admin, null, Ct)).Outcome);
        await first.DisposeAsync();

        await using var second = factory.WithWebHostBuilder(_ => { });
        var again = second.Services.GetRequiredService<HostingSettings>();
        Assert.False(again.IsFullApp(Home));
        Assert.Equal("'none'", again.FullAppAncestors);

        // Removed and added again, the site starts from the default.
        Assert.Equal(HostingOutcome.Saved, (await again.RemoveFrameAncestorAsync(Home, Admin, Ct)).Outcome);
        Assert.Equal(HostingOutcome.Saved, (await again.AddFrameAncestorAsync(Home, Admin, await FreshSessionAsync(second), Ct)).Outcome);
        Assert.True(again.IsFullApp(Home));
    }

    [Fact]
    public async Task Compose_sites_are_set_in_Compose_and_read_only_here()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b
            .UseSetting(SecurityHeaders.FrameAncestorsSetting, $"{Home} {Other}")
            .UseSetting(HostingSettings.LimitedAncestorsSetting, "https://Other.example.com:443"));
        var hosting = app.Services.GetRequiredService<HostingSettings>();

        Assert.True(hosting.IsFullApp(Home));
        Assert.False(hosting.IsFullApp(Other));
        Assert.Equal(Home, hosting.FullAppAncestors);
        var refused = await hosting.SetFullAppAsync(Other, true, Admin, await FreshSessionAsync(app), Ct);
        Assert.Equal(HostingOutcome.Refused, refused.Outcome);
        Assert.Contains(HostingSettings.LimitedAncestorsSetting, refused.Message, StringComparison.Ordinal);
        Assert.Equal(HostingOutcome.Refused, (await hosting.SetFullAppAsync("https://unknown.example.com", false, Admin, null, Ct)).Outcome);
    }

    [Fact]
    public async Task A_limited_Compose_site_must_be_one_of_Composes_sites()
    {
        await using var factory = new RiggingFactory();
        await using var app = factory.WithWebHostBuilder(b => b
            .UseSetting(SecurityHeaders.FrameAncestorsSetting, Home)
            .UseSetting(HostingSettings.LimitedAncestorsSetting, Other));

        var error = Assert.ThrowsAny<Exception>(() => app.CreateClient());
        Assert.Contains(HostingSettings.LimitedAncestorsSetting, error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Dock_js_reports_fullApp_to_each_host_on_its_own()
    {
        await using var factory = new RiggingFactory();
        using var client = factory.CreateClient();
        var code = await client.GetStringAsync(new Uri("/js/dock.js", UriKind.Relative), Ct);
        Assert.Contains("postMessage({ ...hello, fullApp: fullAppHosts.includes(origin) }, origin)", code, StringComparison.Ordinal);
        Assert.Contains("meta[name=\"rigging-dock-full-app\"]", code, StringComparison.Ordinal);
    }

    private static async Task<string> CspAsync(HttpClient client, string path)
    {
        using var response = await client.GetAsync(new Uri(path, UriKind.Relative), Ct);
        return response.Headers.GetValues("Content-Security-Policy").Single();
    }
}
