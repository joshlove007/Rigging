using System.Net;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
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
        using var response = await GetWithSessionAsync(client, "/settings", token);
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
}
