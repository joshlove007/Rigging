using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Data;
using Rigging.Web.Settings;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

/// <summary>Issue #16: the audit index, the settings first-save race and the Not Found page.</summary>
public sealed class WebFollowUpTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public void Audit_has_an_index_starting_with_at_then_id()
    {
        using var scope = factory.Services.CreateScope();
        var entity = scope.ServiceProvider.GetRequiredService<RiggingDb>().Model.FindEntityType(typeof(AuditEntry))!;

        Assert.Contains(entity.GetIndexes(), index => index.Properties.Select(p => p.Name).SequenceEqual(["At", "Id"]));
    }

    [Fact]
    public async Task Two_first_saves_of_the_same_setting_both_succeed()
    {
        for (var round = 0; round < 3; round++)
        {
            await WithDbAsync(factory, db => db.Settings.Where(s => s.Key == HomePortSettings.UrlKey || s.Key == HomePortSettings.TokenKey).ExecuteDeleteAsync(Ct));

            await Task.WhenAll(
                SaveAsync(db => HomePortSettings.SetUrlAsync(db, "https://one.example.com", "admin one", null, Ct)),
                SaveAsync(db => HomePortSettings.SetUrlAsync(db, "https://two.example.com", "admin two", null, Ct)),
                SaveAsync((db, protection) => HomePortSettings.SetTokenAsync(db, protection, "token one", "admin one", null, Ct)),
                SaveAsync((db, protection) => HomePortSettings.SetTokenAsync(db, protection, "token two", "admin two", null, Ct)));

            var url = await WithDbAsync(factory, db => db.Settings.AsNoTracking().SingleAsync(s => s.Key == HomePortSettings.UrlKey, Ct));
            Assert.True(url.Value is "https://one.example.com/" or "https://two.example.com/", url.Value);
            Assert.Equal(1, await WithDbAsync(factory, db => db.Settings.CountAsync(s => s.Key == HomePortSettings.TokenKey, Ct)));
        }
    }

    [Fact]
    public async Task A_signed_in_browser_gets_the_not_found_page_with_404()
    {
        var (admin, _) = await CreateAdminAsync(factory, "lost");
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var page = await GetWithSessionAsync(client, "/no/such/page", token);
        var body = await page.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.NotFound, page.StatusCode);
        Assert.Contains("There&#x27;s nothing at this address.", body, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors", string.Join(' ', page.Headers.GetValues("Content-Security-Policy")), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("/agent/v1/nothing")]
    [InlineData("/api/v1/nothing")]
    [InlineData("/no-such-file.css")]
    [InlineData("/_framework/nothing.js")]
    public async Task Programs_and_files_keep_a_plain_404(string path)
    {
        var (admin, _) = await CreateAdminAsync(factory, "plain" + (uint)path.GetHashCode(StringComparison.Ordinal));
        var token = await AddSessionAsync(factory, admin.Id);
        using var client = Client(factory, cookies: false);

        using var response = await GetWithSessionAsync(client, path, token);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.DoesNotContain("nothing at this address", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task An_anonymous_visit_to_an_unknown_address_still_goes_to_sign_in()
    {
        using var client = Client(factory);

        using var response = await client.GetAsync(new Uri("/no/such/page", UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/signin", response.Headers.Location?.OriginalString, StringComparison.Ordinal);
    }

    private Task SaveAsync(Func<RiggingDb, Task> save) => SaveAsync((db, _) => save(db));

    private async Task SaveAsync(Func<RiggingDb, IDataProtectionProvider, Task> save)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        await Task.Yield();
        await save(scope.ServiceProvider.GetRequiredService<RiggingDb>(), scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>());
    }
}
