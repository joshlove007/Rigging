using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.SignInR1;

/// <summary>Rigging with three providers: Entra (app role mapping, TOTP fallback), SHIP (group mapping, provider MFA only) and one without a mapping.</summary>
public sealed class ProvidersFixture : IAsyncDisposable
{
    public const string EntraIssuer = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0";
    public const string ShipIssuer = "https://ship.example.com";
    public const string PlainIssuer = "https://idp.example.com";

    public ProvidersFixture() =>
        App = Root.WithWebHostBuilder(builder => builder
            .UseSetting("Rigging:PublicUrl", "http://localhost")
            .UseSetting("Rigging:SignIn:Providers:entra:Preset", "entra")
            .UseSetting("Rigging:SignIn:Providers:entra:Enabled", "true")
            .UseSetting("Rigging:SignIn:Providers:entra:ClientId", "entra-client")
            .UseSetting("Rigging:SignIn:Providers:entra:ClientAuth", "secret")
            .UseSetting("Rigging:SignIn:Providers:entra:ClientSecretFile", "/run/secrets/unused")
            .UseSetting("Rigging:SignIn:Providers:entra:TenantId", "00000000-0000-0000-0000-000000000001")
            .UseSetting("Rigging:SignIn:Providers:entra:GroupMappings:Rigging.Admin", "admin")
            .UseSetting("Rigging:SignIn:Providers:ship:Preset", "ship")
            .UseSetting("Rigging:SignIn:Providers:ship:Enabled", "true")
            .UseSetting("Rigging:SignIn:Providers:ship:ClientId", "ship-client")
            .UseSetting("Rigging:SignIn:Providers:ship:ClientAuth", "secret")
            .UseSetting("Rigging:SignIn:Providers:ship:ClientSecretFile", "/run/secrets/unused")
            .UseSetting("Rigging:SignIn:Providers:ship:Issuer", ShipIssuer)
            .UseSetting("Rigging:SignIn:Providers:ship:GroupMappings:Rigging-Admins", "admin")
            .UseSetting("Rigging:SignIn:Providers:plain:Enabled", "true")
            .UseSetting("Rigging:SignIn:Providers:plain:ClientId", "plain-client")
            .UseSetting("Rigging:SignIn:Providers:plain:ClientAuth", "secret")
            .UseSetting("Rigging:SignIn:Providers:plain:ClientSecretFile", "/run/secrets/unused")
            .UseSetting("Rigging:SignIn:Providers:plain:Issuer", PlainIssuer));

    // Only App runs. App saves its sign-in providers in the data folder they share, so Root started after it would load
    // them without App's PublicUrl and refuse to start, depending on which test happened to run first.
    private RiggingFactory Root { get; } = new();

    public WebApplicationFactory<Program> App { get; }

    public async ValueTask DisposeAsync()
    {
        await App.DisposeAsync();
        await Root.DisposeAsync();
    }
}

/// <summary>The end of every external sign-in (docs/design-signin.md §3 to §5), with the provider part faked.</summary>
public sealed class ExternalSignInTests(ProvidersFixture fixture) : IClassFixture<ProvidersFixture>
{
    private static readonly GroupList Admins = new(["Rigging-Admins"], false);
    private static readonly GroupList AppRole = new(["Rigging.Admin"], false);

    [Fact]
    public async Task A_mapped_person_with_proven_mfa_becomes_an_active_admin_and_signs_in()
    {
        var (outcome, http) = await CompleteAsync(Ship("guid-1", "Kim@example.com", Admins, mfa: true));

        Assert.Equal(ExternalOutcome.SignedIn, outcome);
        Assert.Contains(http.Response.Headers.SetCookie, c => c!.StartsWith("rigging=", StringComparison.Ordinal));
        var kim = await AdminAsync("kim");
        Assert.Equal((AdminStatuses.Active, "oidc:ship", (string?)null), (kim.Status, kim.Origin, kim.PasswordHash));
        Assert.InRange(kim.AuthorizedUntil!.Value - DateTimeOffset.UtcNow, TimeSpan.FromHours(7.9), TimeSpan.FromHours(8));
        var link = await WithDbAsync(fixture.App, db => db.AdminLinks.SingleAsync(l => l.AdminId == kim.Id, Ct));
        Assert.Equal(LinkGrants.Jit, link.Grant);
        var session = await WithDbAsync(fixture.App, db => db.AdminSessions.SingleAsync(s => s.AdminId == kim.Id, Ct));
        Assert.Equal(("oidc:ship", SecondFactors.Provider, ProvidersFixture.ShipIssuer, "sid-1"),
            (session.Method, session.SecondFactor, session.ProviderIssuer, session.ProviderSid));
        Assert.NotNull(session.IdTokenProtected);
        Assert.DoesNotContain("id-token", session.IdTokenProtected, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Without_proven_mfa_a_new_account_waits_for_approval()
    {
        var (outcome, http) = await CompleteAsync(Entra("oid-2", "lee@example.com", AppRole, mfa: false));

        Assert.Equal(ExternalOutcome.AwaitingApproval, outcome);
        Assert.Equal(0, http.Response.Headers.SetCookie.Count);
        var lee = await AdminAsync("lee");
        Assert.Equal(AdminStatuses.Pending, lee.Status);
        Assert.Null(lee.AuthorizedUntil);
        // Still pending at the next sign-in, even with MFA: only an admin approves.
        Assert.Equal(ExternalOutcome.AwaitingApproval, (await CompleteAsync(Entra("oid-2", "lee@example.com", AppRole, mfa: true))).Outcome);
    }

    [Fact]
    public async Task An_approved_account_without_provider_mfa_goes_through_rigging_totp_and_only_then_gets_its_deadline()
    {
        await CompleteAsync(Entra("oid-3", "mo@example.com", AppRole, mfa: false));
        await WithDbAsync(fixture.App, db => db.Admins.Where(a => a.UserName == "mo").ExecuteUpdateAsync(s => s.SetProperty(a => a.Status, AdminStatuses.Active), Ct));

        var (outcome, http) = await CompleteAsync(Entra("oid-3", "mo@example.com", AppRole, mfa: false) with { ProviderSid = "entra-sid", IdToken = "entra-token" });

        Assert.Equal(ExternalOutcome.NeedsSetup, outcome);
        var pendingCookie = http.Response.Headers.SetCookie.Select(c => c!).Single(c => c.StartsWith("rigging-pending=", StringComparison.Ordinal));
        Assert.Null((await AdminAsync("mo")).AuthorizedUntil);

        // The code step finishes it: the deadline is set in the same transaction as the session, which also gets the
        // provider's session details for later renewals and logouts.
        var code = await IssueEnrollmentCodeAsync(fixture.App, "mo");
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var next = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        next.Request.Headers.Cookie = pendingCookie[..pendingCookie.IndexOf(';', StringComparison.Ordinal)];
        var pending = await flow.ReadPendingAsync(next);
        Assert.NotNull(pending);
        Assert.Equal("oidc:entra", pending.Method);
        var mo = pending.Admin;
        var key = flow.NewSetupKey(pending, EnrollmentCodes.HashTyped(code)!, out var secret);
        var result = await flow.FinishSetupAsync(new DefaultHttpContext { RequestServices = scope.ServiceProvider }, pending, key, CodeNow(secret));

        Assert.Equal(SignInResult.SignedIn, result);
        Assert.NotNull((await AdminAsync("mo")).AuthorizedUntil);
        // The same pending sign-in under a changed policy (another mapping or MFA rule) would have been refused.
        Assert.False(await ExternalSignIn.AuthorizeAsync(
            scope.ServiceProvider.GetRequiredService<RiggingDb>(), scope.ServiceProvider.GetRequiredService<SignInSettings>(),
            mo.Id, pending.StartedAt, pending.Generation, "another policy", DateTimeOffset.UtcNow, Ct));
        var session = await WithDbAsync(fixture.App, db => db.AdminSessions.SingleAsync(s => s.AdminId == mo.Id, Ct));
        Assert.Equal(("oidc:entra", SecondFactors.Totp), (session.Method, session.SecondFactor));
        Assert.Equal((ProvidersFixture.EntraIssuer, "entra-sid"), (session.ProviderIssuer, session.ProviderSid));
        Assert.NotNull(session.IdTokenProtected);
    }

    [Fact]
    public async Task A_provider_that_must_prove_mfa_makes_no_account_without_it()
    {
        var (outcome, _) = await CompleteAsync(Ship("guid-9", "una@example.com", Admins, mfa: false));

        Assert.Equal(ExternalOutcome.Refused, outcome);
        Assert.False(await WithDbAsync(fixture.App, db => db.Admins.AnyAsync(a => a.UserName == "una", Ct)));
    }

    [Fact]
    public async Task A_provider_that_must_prove_mfa_is_refused_without_it()
    {
        await CompleteAsync(Ship("guid-4", "nia@example.com", Admins, mfa: true));

        var (outcome, http) = await CompleteAsync(Ship("guid-4", "nia@example.com", Admins, mfa: false));

        Assert.Equal(ExternalOutcome.Refused, outcome);
        Assert.Equal(0, http.Response.Headers.SetCookie.Count);
    }

    [Fact]
    public async Task Without_a_mapping_only_a_link_made_with_the_cli_signs_in()
    {
        var (unlinked, _) = await CompleteAsync(Plain("sub-5", "oli@example.com"));
        Assert.Equal(ExternalOutcome.Refused, unlinked);
        Assert.Null(await WithDbAsync(fixture.App, db => db.Admins.FirstOrDefaultAsync(a => a.UserName == "oli", Ct)));

        var oli = await LinkAsync("oli", "plain", ProvidersFixture.PlainIssuer, "sub-5", LinkGrants.Cli);
        Assert.Equal(ExternalOutcome.SignedIn, (await CompleteAsync(Plain("sub-5", "oli@example.com"))).Outcome);

        // The same with a link made just in time: it never grants anything without a mapping, nor finishes a TOTP step.
        await WithDbAsync(fixture.App, db => db.AdminLinks.Where(l => l.AdminId == oli.Id).ExecuteUpdateAsync(s => s.SetProperty(l => l.Grant, LinkGrants.Jit), Ct));
        Assert.Equal(ExternalOutcome.Refused, (await CompleteAsync(Plain("sub-5", "oli@example.com"))).Outcome);
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var settings = scope.ServiceProvider.GetRequiredService<SignInSettings>();
        var generation = (await SsoSwitch.ReadAsync(db, Ct)).Generation;
        Assert.False(await ExternalSignIn.AuthorizeAsync(db, settings, oli.Id, DateTimeOffset.UtcNow, generation, settings.PolicyFor("plain"), DateTimeOffset.UtcNow, Ct));
    }

    [Theory]
    [InlineData("no mapped group")]
    [InlineData("incomplete groups")]
    [InlineData("taken name")]
    public async Task Just_in_time_accounts_need_a_mapped_role_and_a_free_name(string why)
    {
        var subject = "guid-6-" + why.Replace(' ', '-');
        var name = why == "taken name" ? "taken" : "pat-" + why.Replace(' ', '-');
        if (why == "taken name")
        {
            await CreateAdminAsync(fixture.App, "taken");
        }

        var groups = why switch
        {
            "no mapped group" => new GroupList(["Domain Users"], false),
            "incomplete groups" => new GroupList(["Rigging-Admins"], true),
            _ => Admins,
        };

        var (outcome, _) = await CompleteAsync(Ship(subject, name + "@example.com", groups, mfa: true));

        Assert.Equal(ExternalOutcome.Refused, outcome);
        Assert.False(await WithDbAsync(fixture.App, db => db.AdminLinks.AnyAsync(l => l.Subject == subject, Ct)));
    }

    [Theory]
    [InlineData("sso switched")]
    [InlineData("logout after start")]
    [InlineData("deprovisioned")]
    public async Task A_first_sign_in_is_stopped_by_what_happened_since_it_started(string what)
    {
        var subject = "guid-7-" + what.Replace(' ', '-');
        var started = DateTimeOffset.UtcNow.AddSeconds(-5);
        var generation = (await WithDbAsync(fixture.App, db => SsoSwitch.ReadAsync(db, Ct))).Generation;
        await WithDbAsync(fixture.App, async db =>
        {
            if (what == "sso switched")
            {
                await SsoSwitch.SetAsync(db, off: true, DateTimeOffset.UtcNow, Ct);
                await db.SaveChangesAsync(Ct);
                await SsoSwitch.SetAsync(db, off: false, DateTimeOffset.UtcNow, Ct);
            }
            else
            {
                await IdentityRevocations.RecordAsync(db, "ship", ProvidersFixture.ShipIssuer, subject,
                    what == "deprovisioned" ? RevocationKinds.Deprovisioned : RevocationKinds.Logout, DateTimeOffset.UtcNow, Ct);
            }

            return await db.SaveChangesAsync(Ct);
        });
        var (outcome, _) = await CompleteAsync(
            Ship(subject, "q" + what.Replace(' ', '-') + "@example.com", Admins, mfa: true) with { StartedAt = started, Generation = generation },
            currentGeneration: false);

        Assert.Equal(ExternalOutcome.Refused, outcome);
        Assert.False(await WithDbAsync(fixture.App, db => db.AdminLinks.AnyAsync(l => l.Subject == subject, Ct)));
    }

    [Fact]
    public async Task Access_taken_away_after_the_attempt_started_wins()
    {
        await CompleteAsync(Ship("guid-8", "rae@example.com", Admins, mfa: true));
        var started = DateTimeOffset.UtcNow;
        await WithDbAsync(fixture.App, db => db.Admins.Where(a => a.UserName == "rae")
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.DeauthorizedAt, started.AddSeconds(1)).SetProperty(a => a.AuthorizedUntil, (DateTimeOffset?)null), Ct));

        var (outcome, _) = await CompleteAsync(Ship("guid-8", "rae@example.com", Admins, mfa: true) with { StartedAt = started });

        Assert.Equal(ExternalOutcome.Refused, outcome);
        Assert.Null((await AdminAsync("rae")).AuthorizedUntil);
    }

    [Theory]
    [InlineData("Sam.Smith@example.com", "sam.smith")]
    [InlineData("  ÅSA  ", "sa")]
    [InlineData("@example.com", null)]
    [InlineData(null, null)]
    public void Just_in_time_names_are_made_valid(string? preferred, string? expected) =>
        Assert.Equal(expected, ExternalSignIn.JitName(preferred));

    // Other tests here move the SSO generation, so an attempt starts under the current one unless a test says otherwise.
    private async Task<(ExternalOutcome Outcome, DefaultHttpContext Http)> CompleteAsync(ExternalIdentity person, bool currentGeneration = true)
    {
        if (currentGeneration)
        {
            person = person with { Generation = (await WithDbAsync(fixture.App, db => SsoSwitch.ReadAsync(db, Ct))).Generation };
        }

        await using var scope = fixture.App.Services.CreateAsyncScope();
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        http.Request.Scheme = "http";
        var outcome = await scope.ServiceProvider.GetRequiredService<ExternalSignIn>().CompleteAsync(http, person);
        return (outcome, http);
    }

    private async Task<Admin> LinkAsync(string name, string provider, string issuer, string subject, string grant)
    {
        var (admin, _) = await CreateAdminAsync(fixture.App, name);
        await WithDbAsync(fixture.App, async db =>
        {
            await db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(s => s.SetProperty(a => a.PasswordHash, (string?)null), Ct);
            db.AdminLinks.Add(new AdminLink { AdminId = admin.Id, Provider = provider, Issuer = issuer, Subject = subject, Grant = grant });
            return await db.SaveChangesAsync(Ct);
        });
        return admin;
    }

    private Task<Admin> AdminAsync(string name) =>
        WithDbAsync(fixture.App, db => db.Admins.AsNoTracking().SingleAsync(a => a.UserName == name, Ct));

    private static ExternalIdentity Ship(string subject, string name, GroupList groups, bool mfa) =>
        new("ship", ProvidersFixture.ShipIssuer, subject, name, groups, mfa, DateTimeOffset.UtcNow, 0, "/", "sid-1", "id-token");

    private static ExternalIdentity Entra(string subject, string name, GroupList groups, bool mfa) =>
        new("entra", ProvidersFixture.EntraIssuer, subject, name, groups, mfa, DateTimeOffset.UtcNow, 0, "/");

    private static ExternalIdentity Plain(string subject, string name) =>
        new("plain", ProvidersFixture.PlainIssuer, subject, name, GroupList.Empty, true, DateTimeOffset.UtcNow, 0, "/");
}
