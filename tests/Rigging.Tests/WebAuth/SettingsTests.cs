using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Data;
using Rigging.Web.Settings;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

public sealed class SettingsTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    private const string Canary = "hp-canary-6f1c0d4e9a7b4c21";

    [Fact]
    public async Task HomePort_token_never_appears_on_the_settings_page()
    {
        var (admin, _) = await CreateAdminAsync(factory, "settings");
        var token = await AddSessionAsync(factory, admin.Id);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            var protection = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>();
            await HomePortSettings.SetUrlAsync(db, "https://homeport.example.com:8443", "admin settings", null, Ct);
            await HomePortSettings.SetTokenAsync(db, protection, Canary, "admin settings", null, Ct);
        }

        using var client = Client(factory, cookies: false);
        using var response = await GetWithSessionAsync(client, "/settings/portals", token);
        var body = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("https://homeport.example.com:8443/", body, StringComparison.Ordinal);
        Assert.Contains(">Set<", body.Replace(" ", string.Empty, StringComparison.Ordinal).Replace("\n", string.Empty, StringComparison.Ordinal), StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, body, StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(Encoding.UTF8.GetBytes(Canary)), body, StringComparison.Ordinal);
        Assert.DoesNotContain(Canary, string.Join('\n', response.Headers.Concat(response.Content.Headers).SelectMany(h => h.Value)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task HomePort_token_is_stored_encrypted_and_read_back_for_the_status_code()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var protection = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>();

        await HomePortSettings.SetUrlAsync(db, "https://homeport.example.com", "admin test", null, Ct);
        await HomePortSettings.SetTokenAsync(db, protection, Canary, "admin test", null, Ct);
        var connection = await HomePortSettings.GetAsync(db, protection, Ct);

        Assert.Equal(new Uri("https://homeport.example.com/"), connection.Url);
        Assert.Equal(Canary, connection.Token);
        Assert.DoesNotContain(Canary, connection.ToString(), StringComparison.Ordinal);
        var stored = await db.Settings.AsNoTracking().SingleAsync(s => s.Key == HomePortSettings.TokenKey, Ct);
        Assert.Null(stored.Value);
        Assert.DoesNotContain(Canary, stored.ProtectedValue!, StringComparison.Ordinal);
        Assert.DoesNotContain(await db.Audit.Select(a => a.Details).ToListAsync(Ct), d => d != null && d.Contains(Canary, StringComparison.Ordinal));

        await HomePortSettings.SetTokenAsync(db, protection, null, "admin test", null, Ct);
        Assert.False(await HomePortSettings.HasTokenAsync(db, Ct));
        Assert.Null((await HomePortSettings.GetAsync(db, protection, Ct)).Token);
    }

    [Theory]
    [InlineData("homeport.example.com")]
    [InlineData("ftp://homeport.example.com")]
    [InlineData("https://user:pass@homeport.example.com")]
    [InlineData("https://homeport.example.com/?token=x")]
    public void HomePort_url_must_be_a_plain_http_address(string url) => Assert.False(HomePortSettings.TryParseUrl(url, out _));

    [Fact]
    public void The_system_page_says_where_each_setting_came_from()
    {
        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Rigging:PublicUrl"] = "https://old.example.com" })
            .AddCommandLine(["--Rigging:PublicUrl=https://rigging.example.com", "--Rigging:TrustedProxies:0=172.18.0.0/16", "--Rigging:TrustedProxies:1=10.0.0.2", "--Rigging:TrustedProxies=10.9.0.1"])
            .Build();

        var settings = Rigging.Web.Components.Parts.EffectiveSettings.Read(configuration).ToDictionary(s => s.Variable);

        Assert.Equal(("https://rigging.example.com", "Command line"), (settings["Rigging__PublicUrl"].Value, settings["Rigging__PublicUrl"].Source));
        Assert.Equal("172.18.0.0/16, 10.0.0.2, 10.9.0.1", settings["Rigging__TrustedProxies"].Value);
        Assert.Equal("Default", settings["Rigging__FrameAncestors"].Source);
    }

    [Fact]
    public void The_system_page_shows_what_was_saved_in_Rigging_as_in_effect_and_where_to_change_it()
    {
        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddCommandLine(["--Rigging:PublicUrl=https://old.example.com"])
            .Build();

        var settings = Rigging.Web.Components.Parts.EffectiveSettings.Read(configuration,
            saved: new Dictionary<string, Rigging.Web.Components.Parts.SavedSetting> { ["Rigging:PublicUrl"] = new("https://rigging.example.com/") })
            .ToDictionary(s => s.Variable);

        Assert.Equal(("https://rigging.example.com/", "Saved in Rigging"), (settings["Rigging__PublicUrl"].Value, settings["Rigging__PublicUrl"].Source));
        Assert.Equal("/settings/address", settings["Rigging__PublicUrl"].Page?.Href);
        Assert.Equal("/hosts", settings["Rigging__Agents__InventoryInterval"].Page?.Href);
        Assert.Null(settings["Rigging__DataPath"].Page);
    }

    [Fact]
    public void The_system_page_shows_where_the_server_really_listens()
    {
        var configuration = new Microsoft.Extensions.Configuration.ConfigurationBuilder()
            .AddCommandLine(["--urls=http://127.0.0.1:18480"])
            .Build();

        var listens = Rigging.Web.Components.Parts.EffectiveSettings.Read(configuration, ["http://127.0.0.1:18480"]).Single(s => s.Name == "Listens on");

        Assert.Equal(("ASPNETCORE_URLS", "http://127.0.0.1:18480", "Command line"), (listens.Variable, listens.Value, listens.Source));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData(" 203.0.113.7,2001:DB8::7 ; [2001:db8::8] 203.0.113.7", "203.0.113.7, 2001:db8::7, 2001:db8::8")]
    [InlineData("::ffff:203.0.113.7", "203.0.113.7")]
    public void Expected_public_addresses_are_ip_addresses(string text, string saved)
    {
        Assert.Null(PublicAddressSettings.TryParse(text, out var addresses));
        Assert.Equal(saved, PublicAddressSettings.Format(addresses));
    }

    [Theory]
    [InlineData("home.example.com")]
    [InlineData("10.1")]
    [InlineData("010.0.0.1")]
    [InlineData("fe80::1%eth0")]
    [InlineData("203.0.113.0/24")]
    [InlineData("1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17")]
    public void Expected_public_addresses_refuse_anything_else(string text) =>
        Assert.Equal(PublicAddressSettings.Rule, PublicAddressSettings.TryParse(text, out _));

    [Fact]
    public async Task Expected_public_addresses_are_saved_audited_and_shown_on_the_settings_page()
    {
        var (admin, _) = await CreateAdminAsync(factory, "publicip");
        var token = await AddSessionAsync(factory, admin.Id);
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            Assert.Null(PublicAddressSettings.TryParse("203.0.113.7 2001:db8::7", out var addresses));
            await PublicAddressSettings.SetAsync(db, addresses, "admin publicip", null, Ct);

            Assert.Equal(addresses, await PublicAddressSettings.GetAsync(db, Ct));
            Assert.Contains(await db.Audit.AsNoTracking().ToListAsync(Ct),
                a => a is { Action: "settings.dns.expected", Details: "set to 203.0.113.7, 2001:db8::7" });
        }

        using var client = Client(factory, cookies: false);
        using var response = await GetWithSessionAsync(client, "/settings/dns", token);
        var body = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Expected public addresses", body, StringComparison.Ordinal);
        Assert.Contains("203.0.113.7, 2001:db8::7", body, StringComparison.Ordinal);
    }
}
