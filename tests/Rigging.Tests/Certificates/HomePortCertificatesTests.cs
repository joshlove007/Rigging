using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Certificates;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.Settings;

namespace Rigging.Tests.Certificates;

public sealed class HomePortCertificatesTests : IAsyncDisposable
{
    private static readonly string[] Names = ["*.example.com", "example.com"];
    private static readonly Actor Admin = new("admin");
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private readonly RiggingFactory _factory = new();
    private readonly FakeHomePort _homePort = new();
    private readonly FakeIssuing _issuing = new();
    private WebApplicationFactory<Program>? _app;

    private async Task<IServiceProvider> StartAsync(string homePort = "https://home.example.com/")
    {
        _app = _factory.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.AddTransient(_ => new HomePortClient(new HttpClient(_homePort, disposeHandler: false), TimeProvider.System));
            s.AddSingleton<ICertificateIssuing>(_issuing);
        }));
        var services = _app.Services;
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await HomePortSettings.SetUrlAsync(db, homePort, "admin", null, Ct);
        await HomePortSettings.SetTokenAsync(db, scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>(), "hp_test_token", "admin", null, Ct);
        return services;
    }

    private static HomePortCertificates Service(IServiceProvider services) => services.GetRequiredService<HomePortCertificates>();

    private static async Task<List<string>> AuditAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit.AsNoTracking()
            .Where(a => a.Action.StartsWith("certificates.")).OrderBy(a => a.Id).Select(a => a.Action).ToListAsync(Ct);
    }

    private static async Task<CertState> StateAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        return await HomePortCertificates.LoadAsync(scope.ServiceProvider.GetRequiredService<RiggingDb>(), Ct);
    }

    [Fact]
    public async Task A_first_certificate_is_requested_issued_and_sent_back()
    {
        var services = await StartAsync();

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        var cert = _homePort.Certs["wildcard"];
        Assert.Equal("ok", cert.State);
        Assert.Equal(Names, cert.Names);
        Assert.Equal(1, _issuing.Orders);
        var post = _homePort.Log.Single(l => l.Method == "POST");
        Assert.NotNull(post.IdempotencyKey);
        Assert.Contains("\"newKey\":false", post.Body, StringComparison.Ordinal);
        Assert.NotNull(_homePort.Log.Single(l => l.Method == "PUT").IdempotencyKey);
        Assert.Equal(["certificates.request", "certificates.issue", "certificates.issued", "certificates.install", HomePortCertificates.RenewedAction],
            await AuditAsync(services));
        Assert.Single((await StateAsync(services)).Issued);

        var view = await Service(services).ReadAsync("homeport", Ct);
        var row = Assert.Single(view.Rows);
        Assert.Equal(CertHealth.Ok, row.Health);
        // inUse is false while HomePort's HTTPS is off: that's not a failure.
        Assert.Contains("Not in use:", row.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(null, "no certificate API")]
    [InlineData("""{ "families": { "gate": { "features": ["by-ref"] } } }""", "can't keep certificates")]
    [InlineData("""{ "families": { "certificates": { "features": [], "kinds": ["public"] } } }""", "doesn't take signing requests")]
    [InlineData("""{ "families": { "certificates": { "features": ["requests"], "kinds": ["private"] } } }""", "public certificates")]
    public async Task Without_the_certificate_capability_nothing_is_done_and_it_needs_setup(string? capabilities, string words)
    {
        var services = await StartAsync();
        _homePort.CapabilitiesBody = capabilities;

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var view = await Service(services).ReadAsync("homeport", Ct);

        Assert.Equal(CertHealth.NeedsSetup, result.Health);
        Assert.Contains(words, result.Message, StringComparison.Ordinal);
        Assert.Equal(CertHealth.NeedsSetup, view.Health);
        Assert.DoesNotContain(_homePort.Calls, c => c.StartsWith("POST", StringComparison.Ordinal));
        Assert.Equal(0, _issuing.Orders);
    }

    [Fact]
    public async Task Capabilities_without_gate_or_tabs_are_fine()
    {
        var services = await StartAsync();
        _homePort.CapabilitiesBody = """{ "families": { "certificates": { "features": ["requests"], "kinds": ["public"] } } }""";

        Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct)).Health);
    }

    [Fact]
    public async Task A_lost_PUT_answer_is_sent_again_exactly_without_a_new_order()
    {
        var services = await StartAsync();
        var drop = true;
        _homePort.Override = (request, _) => request.Method == HttpMethod.Put && drop ? throw new HttpRequestException("gone", null) : null;

        var first = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        Assert.Equal(CertHealth.Working, first.Health);
        Assert.NotNull((await StateAsync(services)).Entries["homeport/wildcard"].Delivery);

        drop = false;
        var second = await Service(services).RenewAsync("homeport", "wildcard", null, false, Admin, Ct);

        Assert.Equal(CertHealth.Ok, second.Health);
        Assert.Equal(1, _issuing.Orders);
        var puts = _homePort.Log.Where(l => l.Method == "PUT").ToList();
        Assert.Equal(2, puts.Count);
        Assert.Equal(puts[0].Body, puts[1].Body);
        Assert.Equal(puts[0].IdempotencyKey, puts[1].IdempotencyKey);
        Assert.Null((await StateAsync(services)).Entries["homeport/wildcard"].Delivery);
    }

    [Fact]
    public async Task Request_used_with_the_same_certificate_in_HomePort_counts_as_delivered()
    {
        var services = await StartAsync();
        // HomePort stored the chain, but the answer says request-used: the fingerprint it lists decides.
        _homePort.Rewrite = (request, answer) => request.Method == HttpMethod.Put ? FakeHomePort.Problem(409, "certificates.request-used") : answer;

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        Assert.Contains(_homePort.Log, l => l.Method == "GET" && l.Path.EndsWith("/certificates/wildcard", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Request_used_by_another_certificate_is_a_problem_and_the_chain_is_dropped()
    {
        var services = await StartAsync();
        Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct)).Health);
        var fingerprint = _homePort.Certs["wildcard"].Fingerprint;
        _homePort.Override = (request, _) => request.Method == HttpMethod.Put ? FakeHomePort.Problem(409, "certificates.request-used") : null;

        var result = await Service(services).RenewAsync("homeport", "wildcard", null, false, Admin, Ct);

        Assert.Equal(CertHealth.Problem, result.Health);
        Assert.Equal(fingerprint, _homePort.Certs["wildcard"].Fingerprint);
        Assert.Null((await StateAsync(services)).Entries["homeport/wildcard"].Delivery);
    }

    [Fact]
    public async Task Answer_lost_on_the_POST_is_sent_again_with_newKey_false_and_a_new_key()
    {
        var services = await StartAsync();
        var once = true;
        _homePort.Override = (request, _) =>
        {
            if (request.Method == HttpMethod.Post && once)
            {
                once = false;
                return FakeHomePort.Problem(409, "idempotency.answer-lost");
            }

            return null;
        };

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        var posts = _homePort.Log.Where(l => l.Method == "POST").ToList();
        Assert.Equal(2, posts.Count);
        Assert.NotEqual(posts[0].IdempotencyKey, posts[1].IdempotencyKey);
        Assert.Contains("\"newKey\":false", posts[1].Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_key_deletes_the_compromised_previous_with_the_PUT_ETag()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var compromised = _homePort.Certs["wildcard"].Fingerprint;

        var result = await Service(services).RenewAsync("homeport", "wildcard", null, true, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        Assert.Contains("\"newKey\":true", _homePort.Log.Last(l => l.Method == "POST").Body, StringComparison.Ordinal);
        Assert.NotEqual(compromised, _homePort.Certs["wildcard"].Fingerprint);
        Assert.Null(_homePort.Certs["wildcard"].PreviousFingerprint);
        var delete = _homePort.Log.Single(l => l.Method == "DELETE");
        Assert.Equal(_homePort.PutTags[^1], delete.IfMatch);
        Assert.Contains("certificates.delete-previous.done", await AuditAsync(services));
    }

    [Fact]
    public async Task A_Replace_key_whose_order_failed_carries_on_with_a_new_key_and_isnt_done_early()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var compromised = _homePort.Certs["wildcard"].Fingerprint;
        _issuing.Answer = new IssueOutcome(false, null, "acme.challenge-invalid", "Let's Encrypt couldn't confirm the DNS record.");

        var failed = await Service(services).RenewAsync("homeport", "wildcard", null, true, Admin, Ct);
        Assert.Equal(CertHealth.Problem, failed.Health);
        Assert.Equal(compromised, _homePort.Certs["wildcard"].Fingerprint);

        // The order still fails: the next try must not report the delete done while the compromised key is in use.
        var again = await Service(services).RenewAsync("homeport", "wildcard", null, false, Admin, Ct);
        Assert.NotEqual(CertHealth.Ok, again.Health);
        Assert.DoesNotContain(_homePort.Log, l => l.Method == "DELETE");
        Assert.NotNull((await StateAsync(services)).Entries["homeport/wildcard"].DeletePrevious);
        Assert.Contains("\"newKey\":true", _homePort.Log.Last(l => l.Method == "POST").Body, StringComparison.Ordinal);

        // Once the order goes through, the run carries on as a Replace key and destroys the compromised key.
        _issuing.Answer = null;
        await ClearBackoffAsync(services);
        await Service(services).RunDueAsync(Ct);

        Assert.NotEqual(compromised, _homePort.Certs["wildcard"].Fingerprint);
        Assert.Contains("\"newKey\":true", _homePort.Log.Last(l => l.Method == "POST").Body, StringComparison.Ordinal);
        Assert.Single(_homePort.Log, l => l.Method == "DELETE");
        Assert.Null(_homePort.Certs["wildcard"].PreviousFingerprint);
        Assert.Null((await StateAsync(services)).Entries["homeport/wildcard"].DeletePrevious);
    }

    [Fact]
    public async Task Request_pending_from_this_Riggings_last_ask_is_replaced_with_a_new_key()
    {
        var services = await StartAsync();
        _homePort.PostForTest("""{ "id": "wildcard", "names": ["old.example.com"], "newKey": false }""");
        await SeedNamesAsync(services, ["old.example.com"]);

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        Assert.Contains("\"newKey\":true", _homePort.Log.Last(l => l.Method == "POST").Body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Request_pending_from_someone_else_waits_and_leaves_it_alone()
    {
        var services = await StartAsync();
        // Another Rigging (a staging one, say) asked for other names for the same id.
        _homePort.PostForTest("""{ "id": "wildcard", "names": ["other.example.com"], "newKey": false }""");

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Working, result.Health);
        Assert.Single(_homePort.Log, l => l.Method == "POST");
        Assert.Single(_homePort.Requests);
        Assert.Equal(0, _issuing.Orders);
    }

    [Fact]
    public async Task A_CSR_Lets_Encrypt_would_refuse_isnt_ordered_or_counted()
    {
        var services = await StartAsync();
        _homePort.ExtraSan = b => b.AddIpAddress(System.Net.IPAddress.Parse("192.0.2.1"));

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Problem, result.Health);
        Assert.Contains("isn't a DNS name", result.Message, StringComparison.Ordinal);
        Assert.Equal(0, _issuing.Orders);
        Assert.Empty((await StateAsync(services)).Issued);
    }

    [Fact]
    public async Task A_412_rereads_and_deletes_only_while_previous_is_still_the_compromised_one()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var stale = true;
        _homePort.Override = (request, _) =>
        {
            if (request.Method == HttpMethod.Delete && stale)
            {
                stale = false;
                // Something else touched it (another chain stored, say): the ETag moved on, previous is unchanged.
                _homePort.Certs["wildcard"].ETag = _homePort.NewTag();
                return FakeHomePort.Problem(412, "precondition-failed", _homePort.Certs["wildcard"].ETag);
            }

            return null;
        };

        var result = await Service(services).RenewAsync("homeport", "wildcard", null, true, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        Assert.Equal(2, _homePort.Log.Count(l => l.Method == "DELETE"));
        Assert.Contains(_homePort.Log, l => l.Method == "GET" && l.Path.EndsWith("/certificates/wildcard", StringComparison.Ordinal));
        Assert.Null(_homePort.Certs["wildcard"].PreviousFingerprint);
    }

    [Fact]
    public async Task A_412_after_an_Admin_removed_previous_deletes_nothing()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        _homePort.Override = (request, _) =>
        {
            if (request.Method == HttpMethod.Delete)
            {
                var cert = _homePort.Certs["wildcard"];
                cert.PreviousFingerprint = "0000000000000000000000000000000000000000000000000000000000000000";
                cert.ETag = _homePort.NewTag();
                _homePort.Override = null;
                return FakeHomePort.Problem(412, "precondition-failed", cert.ETag);
            }

            return null;
        };

        var result = await Service(services).RenewAsync("homeport", "wildcard", null, true, Admin, Ct);

        Assert.Equal(CertHealth.Ok, result.Health);
        Assert.Single(_homePort.Log, l => l.Method == "DELETE");
        Assert.NotNull(_homePort.Certs["wildcard"].PreviousFingerprint);
    }

    [Fact]
    public async Task In_test_mode_a_renewal_tries_staging_and_leaves_HomePort_as_it_is()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var fingerprint = _homePort.Certs["wildcard"].Fingerprint;
        await Service(services).SetTestModeAsync(true, Admin, Ct);

        for (var i = 0; i < HomePortCertificates.WeeklyLimit + 1; i++)
        {
            var result = await Service(services).RenewAsync("homeport", "wildcard", null, false, Admin, Ct);
            Assert.True(result.Health == CertHealth.Ok, result.Message);
            Assert.Contains("Test passed", result.Message, StringComparison.Ordinal);
        }

        Assert.Equal(HomePortCertificates.WeeklyLimit + 1, _issuing.TestOrders);
        Assert.Equal(fingerprint, _homePort.Certs["wildcard"].Fingerprint);
        Assert.Single(_homePort.Log, l => l.Method == "PUT");
        // Test orders don't count against Let's Encrypt's weekly limit.
        Assert.Single((await StateAsync(services)).Issued);
        Assert.Contains(HomePortCertificates.TestAction, await AuditAsync(services));

        // A new key is for a key someone else may have, so it's never a test.
        Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", null, true, Admin, Ct)).Health);
        Assert.Equal(HomePortCertificates.WeeklyLimit + 1, _issuing.TestOrders);
        Assert.NotEqual(fingerprint, _homePort.Certs["wildcard"].Fingerprint);
    }

    [Fact]
    public async Task Testing_other_names_does_not_change_what_a_certificate_is_renewed_with()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        await Service(services).SetTestModeAsync(true, Admin, Ct);

        await Service(services).RenewAsync("homeport", "wildcard", [Names[0]], false, Admin, Ct);

        Assert.Equal(Names.Order(StringComparer.Ordinal), (await StateAsync(services)).Entries["homeport/wildcard"].Names!.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task A_new_certificate_only_tested_is_not_ordered_for_real_by_the_scheduled_run()
    {
        var services = await StartAsync();
        await Service(services).SetTestModeAsync(true, Admin, Ct);
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        await Service(services).RunDueAsync(Ct);

        Assert.Equal(1, _issuing.Orders);
        Assert.DoesNotContain(_homePort.Log, l => l.Method == "PUT");
        var row = Assert.Single((await Service(services).ReadAsync("homeport", Ct)).Rows);
        Assert.Contains("Only tested", row.Message, StringComparison.Ordinal);

        await Service(services).SetTestModeAsync(false, Admin, Ct);
        Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", null, false, Admin, Ct)).Health);
        Assert.Equal("ok", _homePort.Certs["wildcard"].State);
    }

    [Fact]
    public async Task A_failed_test_is_no_alert_and_holds_nothing_back()
    {
        var services = await StartAsync();
        await Service(services).SetTestModeAsync(true, Admin, Ct);
        _issuing.Answer = new IssueOutcome(false, null, "acme.challenge-invalid", "The record wasn't seen.");

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal((CertHealth.Problem, "Test failed: The record wasn't seen."), (result.Health, result.Message));
        Assert.DoesNotContain(HomePortCertificates.FailedAction, await AuditAsync(services));
        var state = await StateAsync(services);
        Assert.Null(state.Entries["homeport/wildcard"].NextTry);
        Assert.Empty(state.Issued);
    }

    [Fact]
    public async Task A_test_still_runs_at_the_weekly_limit()
    {
        var services = await StartAsync();
        for (var i = 0; i < HomePortCertificates.WeeklyLimit; i++)
        {
            Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct)).Health);
        }

        await Service(services).SetTestModeAsync(true, Admin, Ct);
        var result = await Service(services).RenewAsync("homeport", "wildcard", null, false, Admin, Ct);

        Assert.True(result.Health == CertHealth.Ok, result.Message);
        Assert.Equal(1, _issuing.TestOrders);
        Assert.Equal(HomePortCertificates.WeeklyLimit, (await StateAsync(services)).Issued.Count);
    }

    [Fact]
    public async Task A_test_HomePort_refuses_leaves_the_real_renewal_and_alerts_alone()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var before = (await StateAsync(services)).Entries["homeport/wildcard"];
        await Service(services).SetTestModeAsync(true, Admin, Ct);
        _homePort.Override = (request, _) => request.Method == HttpMethod.Post ? FakeHomePort.Problem(422, "certificates.name-not-allowed") : null;

        var result = await Service(services).RenewAsync("homeport", "wildcard", [Names[0]], false, Admin, Ct);

        Assert.Equal(CertHealth.Problem, result.Health);
        Assert.StartsWith("Test failed:", result.Message, StringComparison.Ordinal);
        var after = (await StateAsync(services)).Entries["homeport/wildcard"];
        Assert.Equal((before.Health, before.Message, before.At, before.NextTry, before.Post), (after.Health, after.Message, after.At, after.NextTry, after.Post));
        Assert.DoesNotContain(HomePortCertificates.FailedAction, await AuditAsync(services));
    }

    [Theory]
    [InlineData("https://home.example.com", "*.example.com, example.com", null)]
    [InlineData("https://home.example.duckdns.org:8443", "*.example.duckdns.org", "so example.duckdns.org itself isn't covered")]
    [InlineData("https://example.duckdns.org", "example.duckdns.org", "enter *.example.duckdns.org instead")]
    public void The_suggested_names_cover_HomePort_and_can_be_ordered_together(string homePort, string names, string? note)
    {
        var (suggested, said) = Rigging.Web.Components.Setup.HomePortCertificatesCard.Suggest(new Uri(homePort));

        Assert.Equal(names, suggested);
        if (note is null)
        {
            Assert.Null(said);
        }
        else
        {
            Assert.Contains(note, said, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_page_shows_the_test_mode_switch_as_it_is_without_waiting_for_HomePort(bool on)
    {
        var services = await StartAsync();
        await Service(services).SetTestModeAsync(on, Admin, Ct);
        var (admin, _) = await Rigging.Tests.WebAuth.WebAuthSupport.CreateAdminAsync(_app!, "certificates");
        var token = await Rigging.Tests.WebAuth.WebAuthSupport.AddSessionAsync(_app!, admin.Id);

        using var client = _app!.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false, BaseAddress = new Uri("https://localhost") });
        using var response = await Rigging.Tests.WebAuth.WebAuthSupport.GetWithSessionAsync(client, "/settings/portals", token);
        var body = await response.Content.ReadAsStringAsync(Ct);

        var toggle = System.Text.RegularExpressions.Regex.Match(body, "id=\"certificates\".*?(<input[^>]*>)", System.Text.RegularExpressions.RegexOptions.Singleline);
        Assert.True(toggle.Success, "No test mode switch on the page.");
        Assert.True(on == toggle.Groups[1].Value.Contains(" checked", StringComparison.Ordinal), toggle.Groups[1].Value);
        Assert.DoesNotContain(_homePort.Log, l => l.Path.Contains("certificates", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData(404, "certificates.no-previous", CertHealth.Ok)]
    [InlineData(409, "certificates.last-one", CertHealth.Problem)]
    [InlineData(428, "precondition-required", CertHealth.Problem)]
    public async Task Delete_previous_answers(int status, string code, CertHealth health)
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        _homePort.Override = (request, _) => request.Method == HttpMethod.Delete ? FakeHomePort.Problem(status, code) : null;

        var result = await Service(services).RenewAsync("homeport", "wildcard", null, true, Admin, Ct);

        Assert.Equal(health, result.Health);
        Assert.Equal(health == CertHealth.Ok, (await StateAsync(services)).Entries["homeport/wildcard"].DeletePrevious is null);
    }

    [Theory]
    [InlineData("POST", 409, "certificates.too-many-requests", CertHealth.Problem, "10 pending requests")]
    [InlineData("POST", 409, "certificates.too-many", CertHealth.Problem, "at most 100 certificates")]
    [InlineData("POST", 422, "certificates.name-not-allowed", CertHealth.Problem, "outside HomePort's own domains")]
    [InlineData("POST", 403, "auth.scope", CertHealth.NeedsSetup, "certificates:write")]
    [InlineData("POST", 403, "owner.not-yours", CertHealth.Problem, "isn't Rigging's")]
    [InlineData("POST", 409, "idempotency.in-progress", CertHealth.Working, "still working")]
    [InlineData("PUT", 422, "certificates.not-trusted", CertHealth.Problem, "private authority")]
    [InlineData("PUT", 422, "certificates.key-mismatch", CertHealth.Problem, "signing request")]
    [InlineData("PUT", 404, "certificates.request-not-found", CertHealth.Problem, "new request")]
    [InlineData("PUT", 413, "request.too-large", CertHealth.Problem, "64 KiB")]
    public async Task Refusals_get_a_clear_status_and_an_alert(string method, int status, string code, CertHealth health, string words)
    {
        var services = await StartAsync();
        _homePort.Override = (request, _) => request.Method.Method == method ? FakeHomePort.Problem(status, code) : null;

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(health, result.Health);
        Assert.Contains(words, result.Message, StringComparison.Ordinal);
        var audit = await AuditAsync(services);
        Assert.Contains(health == CertHealth.Working ? "certificates.waiting" : HomePortCertificates.FailedAction, audit);
        Assert.Equal(method == "PUT" ? 1 : 0, _issuing.Orders);
    }

    [Fact]
    public void A_failure_alerts_through_the_alert_watcher()
    {
        var entry = new AuditEntry { Id = 9, At = DateTimeOffset.UtcNow, Actor = "system", Action = HomePortCertificates.FailedAction, Details = "HomePort certificate wildcard: HomePort keeps at most 100 certificates." };

        var alert = Rigging.Web.Alerts.AlertWatcher.Classify(entry);

        Assert.NotNull(alert);
        Assert.Equal("A certificate couldn't be renewed", alert.Title);
        Assert.Contains("100 certificates", alert.Text, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Rate_limited_waits_for_Retry_After()
    {
        var services = await StartAsync();
        _homePort.Override = (request, _) =>
        {
            if (request.Method != HttpMethod.Post)
            {
                return null;
            }

            var answer = FakeHomePort.Problem(429, "rate-limited");
            answer.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromHours(2));
            return answer;
        };

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Working, result.Health);
        Assert.True((await StateAsync(services)).Entries["homeport/wildcard"].NextTry > DateTimeOffset.UtcNow.AddMinutes(100));
    }

    [Fact]
    public async Task Lets_Encrypt_limit_refuses_the_sixth_order_for_the_same_names_before_asking()
    {
        var services = await StartAsync();
        for (var i = 0; i < HomePortCertificates.WeeklyLimit; i++)
        {
            Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct)).Health);
        }

        var posts = _homePort.Calls.Count(c => c.StartsWith("POST", StringComparison.Ordinal));
        var sixth = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.Problem, sixth.Health);
        Assert.Contains("Let's Encrypt allows 5", sixth.Message, StringComparison.Ordinal);
        Assert.Equal(posts, _homePort.Calls.Count(c => c.StartsWith("POST", StringComparison.Ordinal)));
        Assert.Equal(5, _issuing.Orders);
    }

    [Fact]
    public async Task An_order_that_was_never_sent_isnt_counted()
    {
        var services = await StartAsync();
        _issuing.Answer = new IssueOutcome(false, null, null, "No connected host manages DNS for example.com.", NeedsSetup: true);

        var result = await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);

        Assert.Equal(CertHealth.NeedsSetup, result.Health);
        Assert.Empty((await StateAsync(services)).Issued);
    }

    [Fact]
    public async Task After_a_restore_needs_certificate_starts_with_a_new_POST()
    {
        var services = await StartAsync();
        await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct);
        var cert = _homePort.Certs["wildcard"];
        cert.State = "needs-certificate";
        await ClearBackoffAsync(services);

        await Service(services).RunDueAsync(Ct);

        Assert.Equal(2, _homePort.Calls.Count(c => c.StartsWith("POST", StringComparison.Ordinal)));
        Assert.Equal("ok", cert.State);
        Assert.Equal(2, _issuing.Orders);
    }

    [Theory]
    [InlineData("needs-certificate")]
    [InlineData("pending")]
    public async Task A_pending_request_whose_key_is_gone_is_replaced_with_a_new_POST(string state)
    {
        var services = await StartAsync();
        // An id that never had a certificate: names null, its request lost its key, so pending is null as well.
        _homePort.Certs["wildcard"] = new FakeHomePort.Cert { Id = "wildcard", State = state, PendingRequestId = "cr_old", PendingLostKey = true };
        await SeedNamesAsync(services);

        var view = await Service(services).ReadAsync("homeport", Ct);
        Assert.Equal(CertHealth.Working, Assert.Single(view.Rows).Health);

        await Service(services).RunDueAsync(Ct);

        Assert.Single(_homePort.Calls, c => c.StartsWith("POST", StringComparison.Ordinal));
        Assert.Equal("ok", _homePort.Certs["wildcard"].State);
        Assert.Equal(Names, _homePort.Certs["wildcard"].Names);
    }

    [Fact]
    public async Task For_an_id_that_never_had_a_certificate_the_names_come_from_pending()
    {
        var services = await StartAsync();
        // A request was made, then Rigging forgot (a new install): HomePort lists names null and the names in pending.
        _homePort.PostForTest("""{ "id": "wildcard", "names": ["*.example.com", "example.com"], "newKey": false }""");

        var view = await Service(services).ReadAsync("homeport", Ct);
        var row = Assert.Single(view.Rows);
        Assert.Null(row.Certificate.Names);
        Assert.Equal(Names, row.Names);
        Assert.Equal(CertHealth.Working, row.Health);
        Assert.True(row.CanRenew);

        await Service(services).RunDueAsync(Ct);

        Assert.Equal("ok", _homePort.Certs["wildcard"].State);
        // The waiting request was used, not replaced.
        Assert.Single(_homePort.Requests);
    }

    [Fact]
    public async Task Not_Riggings_certificate_is_left_alone()
    {
        var services = await StartAsync();
        _homePort.Certs["admin-cert"] = new FakeHomePort.Cert { Id = "admin-cert", Owner = "homeport", State = "ok", Names = ["home.example.com"] };

        var result = await Service(services).RenewAsync("homeport", "admin-cert", null, false, Admin, Ct);
        var row = Assert.Single((await Service(services).ReadAsync("homeport", Ct)).Rows);

        Assert.Equal(CertHealth.Problem, result.Health);
        Assert.False(row.CanRenew);
        Assert.DoesNotContain(_homePort.Calls, c => c.StartsWith("POST", StringComparison.Ordinal));
    }

    // Exactly the codes HomePort's docs/admin-api.md (8c1787fe) names for certificates, and the common ones the adapter meets.
    [Fact]
    public void Every_code_the_adapter_maps_is_HomePorts()
    {
        string[] expected =
        [
            "auth.required", "auth.token-refused", "auth.token-revoked", "auth.token-expired", "auth.scope", "owner.not-yours",
            "certificates.not-found", "certificates.no-previous", "certificates.request-not-found", "certificates.request-pending",
            "certificates.request-used", "certificates.too-many-requests", "certificates.too-many", "certificates.last-one",
            "certificates.invalid-id", "certificates.invalid-names", "certificates.name-not-allowed", "certificates.invalid-chain",
            "certificates.key-mismatch", "certificates.names-mismatch", "certificates.not-valid-now", "certificates.not-trusted",
            "idempotency.in-progress", "idempotency.answer-lost", "idempotency.key-reused",
            "precondition-failed", "precondition-required", "request.too-large", "rate-limited",
        ];

        Assert.Equal(expected.Order(StringComparer.Ordinal), HomePortCertificates.CodeMessages.Keys.Order(StringComparer.Ordinal));
        Assert.All(HomePortCertificates.CodeMessages.Values, v => Assert.DoesNotContain("—", v.Text, StringComparison.Ordinal));
    }

    [Fact]
    public void Due_at_two_thirds_of_the_life_and_never_during_the_backoff()
    {
        var from = DateTimeOffset.UtcNow.AddDays(-59);
        var c = new HomePortCertificate { Id = "wildcard", Owner = "rigging", State = "ok", Names = Names, NotBefore = from, NotAfter = from.AddDays(90) };

        Assert.False(HomePortCertificates.IsDue(c, null, [], from.AddDays(59)));
        Assert.True(HomePortCertificates.IsDue(c, null, [], from.AddDays(61)));
        Assert.False(HomePortCertificates.IsDue(c, new CertEntry { NextTry = from.AddDays(62) }, [], from.AddDays(61)));
        Assert.False(HomePortCertificates.IsDue(c with { Owner = "homeport" }, null, [], from.AddDays(61)));
    }

    // "wildcard" keeps the only certificate for HomePort's own name (home.example.com) as previous, the current one is for
    // another name, and HomePort's HTTPS is on: the next renewal would push that previous one out.
    private async Task<IServiceProvider> StartWithTheLastOneAsPreviousAsync(string homePort = "https://home.example.com/")
    {
        var services = await StartAsync(homePort);
        Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", Names, false, Admin, Ct)).Health);
        Assert.Equal(CertHealth.Ok, (await Service(services).RenewAsync("homeport", "wildcard", ["apps.example.com"], false, Admin, Ct)).Health);
        _homePort.HttpsName = "home.example.com";
        return services;
    }

    private void AddByHand(string id, params string[] names) => _homePort.Certs[id] = new FakeHomePort.Cert
    {
        Id = id, Owner = "homeport", State = "ok", Names = [.. names], Fingerprint = id, NotAfter = DateTimeOffset.UtcNow.AddDays(30),
    };

    private void ExpireTheHeldRequest()
    {
        _homePort.Requests.Remove(_homePort.Certs["wildcard"].PendingRequestId!);
        _homePort.Certs["wildcard"].PendingRequestId = null;
    }

    private int Count(string method) => _homePort.Log.Count(l => l.Method == method);

    private (int Orders, int Posts, int Puts) Sent() => (_issuing.Orders, Count("POST"), Count("PUT"));

    private static Task<CertResult> RenewNowAsync(IServiceProvider services, IReadOnlyList<string>? names = null, bool newKey = false) =>
        Service(services).RenewAsync("homeport", "wildcard", names, newKey, Admin, Ct);

    private static async Task RunScheduleAsync(IServiceProvider services)
    {
        await ClearBackoffAsync(services);
        await Service(services).RunDueAsync(Ct);
    }

    private static async Task<CertEntry> EntryAsync(IServiceProvider services) => (await StateAsync(services)).Entries["homeport/wildcard"];

    private static async Task<CertificateRow> WildcardRowAsync(IServiceProvider services) =>
        (await Service(services).ReadAsync("homeport", Ct)).Rows.Single(r => r.Certificate.Id == "wildcard");

    [Theory]
    [InlineData(true, true, "Add another one for home.example.com first, or turn HTTPS off.", "another one for home.example.com")]
    [InlineData(true, false, "Add another one for home.example.com first, or turn HTTPS off.", "another one for that address")]
    [InlineData(false, false, "That's the last certificate for HomePort's own address.", "another one for that address")]
    public async Task A_PUT_refused_as_the_last_one_is_held_until_another_certificate_covers_the_name(bool detail, bool named, string words, string waits)
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        _homePort.SendsDetail = detail;
        _homePort.SentName = named ? name => name.ToUpperInvariant() + "." : null;

        var result = await RenewNowAsync(services);

        Assert.Equal(CertHealth.Problem, result.Health);
        Assert.Contains(words, result.Message, StringComparison.Ordinal);
        Assert.Contains(waits, result.Message, StringComparison.Ordinal);
        Assert.Single(await AuditAsync(services), HomePortCertificates.FailedAction);
        // The request stays open, and the chain is kept for it.
        var waiting = (await EntryAsync(services)).Delivery!;
        Assert.Equal(_homePort.Certs["wildcard"].PendingRequestId, waiting.RequestId);
        Assert.Equal("home.example.com", (await EntryAsync(services)).Hold!.Name);
        Assert.Contains(words, (await WildcardRowAsync(services)).Message, StringComparison.Ordinal);
        var before = Sent();

        // Nothing is ordered, asked for or sent while nothing else covers the name, however often the schedule runs.
        AddByHand("elsewhere", "docs.example.com");
        AddByHand("deeper", "*.home.example.com", "example.com");
        await RunScheduleAsync(services);
        await RunScheduleAsync(services);
        Assert.Equal(before, Sent());

        // Renew now sends the same chain again (HTTPS may be off by now), and still orders nothing.
        Assert.Equal(CertHealth.Problem, (await RenewNowAsync(services)).Health);
        Assert.Equal(before with { Puts = before.Puts + 1 }, Sent());

        AddByHand("by-hand", "*.example.com");
        await RunScheduleAsync(services);

        Assert.Equal(before with { Puts = before.Puts + 2 }, Sent());
        Assert.Equal(waiting.Fingerprint, _homePort.Certs["wildcard"].Fingerprint);
        Assert.Null((await EntryAsync(services)).Delivery);
        Assert.Null((await EntryAsync(services)).Hold);
        Assert.Equal(CertHealth.Ok, (await WildcardRowAsync(services)).Health);
    }

    [Theory]
    [InlineData(500, "server-error")]
    [InlineData(429, "rate-limited")]
    [InlineData(403, "auth.scope")]
    public async Task A_held_chain_survives_an_error_on_the_resend(int status, string code)
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        await RenewNowAsync(services);
        var held = await EntryAsync(services);
        var before = Sent();
        _homePort.Override = (request, _) => request.Method == HttpMethod.Put ? FakeHomePort.Problem(status, code) : null;

        await RenewNowAsync(services);

        var row = await WildcardRowAsync(services);
        Assert.Equal(CertHealth.Problem, row.Health);
        Assert.Contains("Add another one for home.example.com first", row.Message, StringComparison.Ordinal);
        Assert.Contains("Last try:", row.Message, StringComparison.Ordinal);
        Assert.Equal(held.Delivery!.RequestId, (await EntryAsync(services)).Delivery?.RequestId);
        Assert.NotNull((await EntryAsync(services)).Hold);
        _homePort.Override = null;
        await RunScheduleAsync(services);
        Assert.Equal(before with { Puts = before.Puts + 1 }, Sent());

        AddByHand("by-hand", "home.example.com");
        await RunScheduleAsync(services);

        Assert.Equal(before with { Puts = before.Puts + 2 }, Sent());
        Assert.Null((await EntryAsync(services)).Hold);
    }

    [Fact]
    public async Task A_held_request_that_expired_is_not_replaced_until_the_name_is_covered()
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        _homePort.SentName = name => name;
        await RenewNowAsync(services);
        var before = Sent();
        ExpireTheHeldRequest();

        Assert.Equal(CertHealth.Problem, (await RenewNowAsync(services)).Health);
        Assert.Equal(CertHealth.Problem, (await RenewNowAsync(services)).Health);
        await RunScheduleAsync(services);

        Assert.Equal((before.Orders, before.Posts), (_issuing.Orders, Count("POST")));
        Assert.NotNull((await EntryAsync(services)).Hold);
        Assert.Equal(CertHealth.Problem, (await WildcardRowAsync(services)).Health);

        AddByHand("by-hand", "home.example.com");
        await RunScheduleAsync(services);

        Assert.Equal((before.Orders + 1, before.Posts + 1), (_issuing.Orders, Count("POST")));
        Assert.Null((await EntryAsync(services)).Hold);
    }

    // A name Rigging only took from the address it uses is enough to resend, not to order.
    [Fact]
    public async Task Without_HomePorts_name_an_expired_request_is_only_replaced_by_Renew_now()
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        await RenewNowAsync(services);
        var before = Sent();
        ExpireTheHeldRequest();
        AddByHand("by-hand", "home.example.com");

        await RunScheduleAsync(services);
        await RunScheduleAsync(services);

        Assert.Equal((before.Orders, before.Posts), (_issuing.Orders, Count("POST")));
        Assert.NotNull((await EntryAsync(services)).Hold);

        var result = await RenewNowAsync(services);

        Assert.True(result.Health == CertHealth.Ok, result.Message);
        Assert.Equal((before.Orders + 1, before.Posts + 1), (_issuing.Orders, Count("POST")));
    }

    // Reached by a LAN address, Rigging can't know the public name unless HomePort says it.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_certificate_for_another_name_never_starts_an_order(bool named)
    {
        var services = await StartWithTheLastOneAsPreviousAsync("https://192.168.1.10/");
        _homePort.SentName = named ? name => name : null;
        var result = await RenewNowAsync(services);
        Assert.Equal(!named, result.Message!.Contains("didn't say which address", StringComparison.Ordinal));
        var before = Sent();

        AddByHand("docs", "docs.example.com");
        await RunScheduleAsync(services);
        Assert.Equal(before, Sent());
        ExpireTheHeldRequest();
        AddByHand("more", "more.example.com");
        await RunScheduleAsync(services);
        Assert.Equal(before, Sent());

        AddByHand("by-hand", "home.example.com");
        await RunScheduleAsync(services);

        Assert.Equal(before.Orders + (named ? 1 : 0), _issuing.Orders);
    }

    [Fact]
    public async Task With_HomePorts_HTTPS_off_Renew_now_replaces_an_expired_held_request()
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        _homePort.SentName = name => name;
        await RenewNowAsync(services);
        var orders = _issuing.Orders;
        ExpireTheHeldRequest();
        _homePort.HttpsName = null;

        await RunScheduleAsync(services);
        Assert.Equal(orders, _issuing.Orders);
        var result = await RenewNowAsync(services);

        Assert.True(result.Health == CertHealth.Ok, result.Message);
        Assert.Equal(orders + 1, _issuing.Orders);
        Assert.Null((await EntryAsync(services)).Hold);
    }

    [Fact]
    public async Task A_second_refusal_naming_another_address_keeps_the_one_held_chain()
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        _homePort.MovingTo = "portal.example.com";
        _homePort.SentName = name => name;
        await RenewNowAsync(services);
        var held = (await EntryAsync(services)).Delivery!;
        Assert.Equal("home.example.com", (await EntryAsync(services)).Hold!.Name);
        var before = Sent();

        AddByHand("old", "home.example.com");
        await RunScheduleAsync(services);

        Assert.Equal("portal.example.com", (await EntryAsync(services)).Hold!.Name);
        Assert.Contains("another one for portal.example.com", (await WildcardRowAsync(services)).Message, StringComparison.Ordinal);
        Assert.Equal(held.RequestId, (await EntryAsync(services)).Delivery!.RequestId);
        Assert.Equal(before with { Puts = before.Puts + 1 }, Sent());
        await RunScheduleAsync(services);
        Assert.Equal(before with { Puts = before.Puts + 1 }, Sent());

        AddByHand("new", "portal.example.com");
        await RunScheduleAsync(services);

        Assert.Equal(before with { Puts = before.Puts + 2 }, Sent());
        Assert.Equal(held.Fingerprint, _homePort.Certs["wildcard"].Fingerprint);
        Assert.Null((await EntryAsync(services)).Hold);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task While_held_only_names_that_cover_HomePorts_own_get_a_new_order(bool named)
    {
        var services = await StartWithTheLastOneAsPreviousAsync();
        _homePort.SentName = named ? name => name : null;
        await RenewNowAsync(services);
        var before = Sent();

        // A new key, or other names that miss it, would only be refused again.
        Assert.Equal(CertHealth.Problem, (await RenewNowAsync(services, newKey: true)).Health);
        Assert.Equal(CertHealth.Problem, (await RenewNowAsync(services, ["docs.example.com"])).Health);
        Assert.Equal(before, Sent());
        Assert.Null((await EntryAsync(services)).DeletePrevious);

        var result = await RenewNowAsync(services, Names);

        Assert.True(result.Health == CertHealth.Ok, result.Message);
        Assert.Equal(before.Orders + 1, _issuing.Orders);
        Assert.Null((await EntryAsync(services)).Hold);
    }

    [Theory]
    [InlineData("*.example.com")]
    [InlineData("https://home.example.com/")]
    [InlineData("not a name")]
    public async Task A_name_that_isnt_a_plain_DNS_name_is_ignored(string sent)
    {
        var services = await StartWithTheLastOneAsPreviousAsync("https://192.168.1.10/");
        _homePort.SentName = _ => sent;

        await RenewNowAsync(services);

        Assert.Null((await EntryAsync(services)).Hold!.Name);
    }

    [Theory]
    // The address Rigging uses, when the kept certificate covers it and the new one doesn't.
    [InlineData("https://home.example.com/", "home.example.com")]
    [InlineData("https://HOME.Example.com/", "home.example.com")]
    // Anything else, and Rigging can't know.
    [InlineData("http://192.168.1.10:8080/", null)]
    [InlineData("http://nas:5000/", null)]
    [InlineData("https://apps.example.com/", null)]
    public void The_guarded_name_is_only_guessed_from_the_address_Rigging_uses(string homePort, string? name) =>
        Assert.Equal(name, HomePortCertificates.GuessName(Names, ["apps.example.com"], new Uri(homePort)));

    private static async Task SeedNamesAsync(IServiceProvider services, string[]? names = null)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var state = new CertState();
        state.Entries["homeport/wildcard"] = new CertEntry { Names = names ?? Names };
        await HomePortCertificates.SaveAsync(db, state, DateTimeOffset.UtcNow, Ct);
    }

    private static async Task ClearBackoffAsync(IServiceProvider services)
    {
        await using var scope = services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var state = await HomePortCertificates.LoadAsync(db, Ct);
        foreach (var key in state.Entries.Keys.ToList())
        {
            state.Entries[key] = state.Entries[key] with { NextTry = null };
        }

        await HomePortCertificates.SaveAsync(db, state, DateTimeOffset.UtcNow, Ct);
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        await _factory.DisposeAsync();
        _homePort.Dispose();
        _issuing.Dispose();
    }
}
