using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.SignInR1;

/// <summary>Applying renewal results to an external admin's deadline (docs/design-signin.md §4).</summary>
public sealed class RenewalTests(ProvidersFixture fixture) : IClassFixture<ProvidersFixture>
{
    private static readonly TimeSpan Grace = TimeSpan.FromMinutes(60);

    [Fact]
    public async Task A_renewal_moves_the_deadline_and_clears_the_used_grace()
    {
        var (admin, session, seen) = await ExternalAdminAsync("ren-ok", graceUsed: true);

        Assert.True(await ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.Renewed));

        var after = await AdminAsync(admin.Id);
        Assert.InRange(after.AuthorizedUntil!.Value - DateTimeOffset.UtcNow, TimeSpan.FromHours(7.9), TimeSpan.FromHours(8));
        Assert.Null(after.GraceUsedAt);
        var renewed = await WithDbAsync(fixture.Root, db => db.AdminSessions.SingleAsync(s => s.Id == AdminSessionsHash(session), Ct));
        Assert.Equal((ProvidersFixture.ShipIssuer, "new-sid"), (renewed.ProviderIssuer, renewed.ProviderSid));
        Assert.NotNull(renewed.IdTokenProtected);
        Assert.NotNull(renewed.CheckedAt);
    }

    [Fact]
    public async Task Renewals_of_two_sessions_both_apply()
    {
        var (admin, session, seen) = await ExternalAdminAsync("ren-twice");
        var other = await AddSessionAsync(fixture.Root, admin.Id);
        var now = DateTimeOffset.UtcNow;

        Assert.True(await ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.Renewed, now));
        Assert.True(await ApplyAsync(await AttemptAsync(admin, other, seen), RenewalResult.Renewed, now.AddSeconds(1)));

        Assert.Equal(now.AddSeconds(1) + TimeSpan.FromHours(8), (await AdminAsync(admin.Id)).AuthorizedUntil);
        Assert.NotNull(await WithDbAsync(fixture.Root, db => db.AdminSessions.Where(s => s.Id == AdminSessionsHash(other)).Select(s => s.CheckedAt).SingleAsync(Ct)));
    }

    [Fact]
    public async Task A_provider_switched_off_in_the_settings_renews_nothing()
    {
        var (admin, session, seen) = await ExternalAdminAsync("ren-off");
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var none = SignInSettings.Read(new Microsoft.Extensions.Configuration.ConfigurationBuilder().Build());
        var protection = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>();

        Assert.False(await AuthorizationRenewal.ApplyAsync(
            db, none, protection, await AttemptAsync(admin, session, seen), new RenewalAnswer(RenewalResult.Renewed, "test"), DateTimeOffset.UtcNow, Ct));
        Assert.False(await ExternalSignIn.AuthorizeAsync(db, none, admin.Id, DateTimeOffset.UtcNow.AddMinutes(-1), (await SsoSwitch.ReadAsync(db, Ct)).Generation, none.PolicyFor("ship"), DateTimeOffset.UtcNow, Ct));
    }

    [Theory]
    [InlineData("deauthorized since")]
    [InlineData("new stamp")]
    [InlineData("session ended")]
    [InlineData("sso switched")]
    [InlineData("logout since")]
    public async Task A_stale_renewal_is_discarded(string change)
    {
        var (admin, session, seen) = await ExternalAdminAsync("ren-" + change.Replace(' ', '-'));
        var attempt = await AttemptAsync(admin, session, seen);
        await WithDbAsync(fixture.Root, async db =>
        {
            var row = db.Admins.Where(a => a.Id == admin.Id);
            switch (change)
            {
                case "deauthorized since":
                    await row.ExecuteUpdateAsync(s => s.SetProperty(a => a.DeauthorizedAt, DateTimeOffset.UtcNow), Ct);
                    break;
                case "new stamp":
                    await row.ExecuteUpdateAsync(s => s.SetProperty(a => a.CredentialStamp, "changed"), Ct);
                    break;
                case "session ended":
                    await AdminSessions.RevokeAsync(db, AdminSessionsHash(session), Ct);
                    break;
                case "sso switched":
                    await SsoSwitch.SetAsync(db, off: false, DateTimeOffset.UtcNow, Ct);
                    break;
                default:
                    var link = await db.AdminLinks.SingleAsync(l => l.AdminId == admin.Id, Ct);
                    await IdentityRevocations.RecordAsync(db, link.Provider, link.Issuer, link.Subject, RevocationKinds.Logout, DateTimeOffset.UtcNow, Ct);
                    break;
            }

            return await db.SaveChangesAsync(Ct);
        });

        Assert.False(await ApplyAsync(attempt, RenewalResult.Renewed));
        Assert.False(await ApplyAsync(attempt, RenewalResult.Outage));
        Assert.Equal(seen, (await AdminAsync(admin.Id)).AuthorizedUntil);
    }

    [Fact]
    public async Task An_outage_extends_once_from_the_old_deadline()
    {
        var seen = DateTimeOffset.UtcNow.AddMinutes(-5);
        var (admin, session, _) = await ExternalAdminAsync("out-once", until: seen);

        // Two outage results at the same time: one extension.
        var results = await Task.WhenAll(ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.Outage), ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.Outage));

        Assert.Equal(1, results.Count(r => r));
        var after = await AdminAsync(admin.Id);
        Assert.Equal(seen + Grace, after.AuthorizedUntil);
        Assert.NotNull(after.GraceUsedAt);
        Assert.False(await ApplyAsync(await AttemptAsync(admin, session, after.AuthorizedUntil), RenewalResult.Outage));
    }

    [Fact]
    public async Task A_successful_renewal_during_the_grace_replaces_the_grace_deadline()
    {
        var seen = DateTimeOffset.UtcNow.AddMinutes(-5);
        var (admin, session, _) = await ExternalAdminAsync("out-then-ok", until: seen);
        Assert.True(await ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.Outage));
        var extended = (await AdminAsync(admin.Id)).AuthorizedUntil!.Value;

        // A renewal whose own deadline is earlier than the grace one replaces it, so a check that succeeded bounds access
        // to one window again, and the grace is free for a later outage.
        var renewedAt = seen.AddMinutes(-7 * 60 - 30);
        Assert.True(await ApplyAsync(await AttemptAsync(admin, session, extended), RenewalResult.Renewed, renewedAt));
        var after = await AdminAsync(admin.Id);
        Assert.Equal(renewedAt + TimeSpan.FromHours(8), after.AuthorizedUntil);
        Assert.True(after.AuthorizedUntil < extended);
        Assert.Null(after.GraceUsedAt);
    }

    [Fact]
    public async Task A_deadline_that_lapsed_longer_ago_than_the_grace_stays_lapsed()
    {
        var seen = DateTimeOffset.UtcNow - Grace - TimeSpan.FromMinutes(1);
        var (admin, session, _) = await ExternalAdminAsync("out-late", until: seen);

        Assert.False(await ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.Outage));
        Assert.Equal(seen, (await AdminAsync(admin.Id)).AuthorizedUntil);
    }

    [Fact]
    public async Task End_access_revokes_everything_and_a_later_renewal_does_not_bring_tokens_back()
    {
        var (admin, session, seen) = await ExternalAdminAsync("end");
        var other = await AddSessionAsync(fixture.Root, admin.Id);
        await WithDbAsync(fixture.Root, async db =>
            (await Rigging.Web.Api.ApiTokens.CreateAsync(db, admin.Id, "t", null, "token", 1, null, TimeProvider.System, Ct)).Token);
        var fake = new FakeAccountCheck("ship", new RenewalAnswer(RenewalResult.EndAccess, "disabled at the provider"));

        var answer = await fake.CheckAsync(await WithDbAsync(fixture.Root, db => db.AdminLinks.SingleAsync(l => l.AdminId == admin.Id, Ct)), Ct);
        Assert.True(await ApplyAsync(await AttemptAsync(admin, session, seen), answer.Result));

        var after = await AdminAsync(admin.Id);
        Assert.Null(after.AuthorizedUntil);
        Assert.NotNull(after.DeauthorizedAt);
        Assert.Equal(2, await WithDbAsync(fixture.Root, db => db.AdminSessions.CountAsync(s => s.AdminId == admin.Id && s.RevokedAt != null, Ct)));
        Assert.True(await WithDbAsync(fixture.Root, db => db.ApiTokens.Where(t => t.CreatedByAdminId == admin.Id).AllAsync(t => t.RevokedAt != null, Ct)));

        // An outage can't extend a deadline that's gone, and a later sign-in renews only the deadline.
        Assert.False(await ApplyAsync(await AttemptAsync(admin, null, seen), RenewalResult.Outage));
        await WithDbAsync(fixture.Root, db => db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(s => s.SetProperty(a => a.AuthorizedUntil, DateTimeOffset.UtcNow.AddHours(1)), Ct));
        Assert.True(await WithDbAsync(fixture.Root, db => db.ApiTokens.Where(t => t.CreatedByAdminId == admin.Id).AllAsync(t => t.RevokedAt != null, Ct)));
        Assert.NotNull(other);
    }

    [Fact]
    public async Task A_no_about_an_identity_no_longer_linked_changes_nothing()
    {
        var (admin, session, seen) = await ExternalAdminAsync("end-moved");
        var attempt = await AttemptAsync(admin, session, seen);
        // Moved to another provider meanwhile (admin link --replace).
        await WithDbAsync(fixture.Root, db => db.AdminLinks.Where(l => l.AdminId == admin.Id)
            .ExecuteUpdateAsync(s => s.SetProperty(l => l.Provider, "entra").SetProperty(l => l.Issuer, ProvidersFixture.EntraIssuer), Ct));

        Assert.False(await ApplyAsync(attempt, RenewalResult.EndAccess));

        var after = await AdminAsync(admin.Id);
        Assert.Equal(seen, after.AuthorizedUntil);
        Assert.Null(after.DeauthorizedAt);
        Assert.Null(await SessionRevokedAtAsync(session));
    }

    [Fact]
    public async Task Sign_in_again_ends_only_that_session()
    {
        var (admin, session, seen) = await ExternalAdminAsync("again");
        var other = await AddSessionAsync(fixture.Root, admin.Id);

        Assert.True(await ApplyAsync(await AttemptAsync(admin, session, seen), RenewalResult.SignInAgain));

        Assert.NotNull(await SessionRevokedAtAsync(session));
        Assert.Null(await SessionRevokedAtAsync(other));
        var after = await AdminAsync(admin.Id);
        Assert.Equal(seen, after.AuthorizedUntil);
        Assert.Null(after.DeauthorizedAt);
    }

    public static TheoryData<string, string?, bool, int?, string?, string?, string> PromptNoneCases => new()
    {
        { "access_denied from SHIP before R5", "access_denied", false, null, null, null, "SignInAgain" },
        { "login_required", "login_required", false, null, null, null, "SignInAgain" },
        { "temporarily_unavailable", "temporarily_unavailable", false, null, null, null, "Outage" },
        { "no answer", null, true, null, null, null, "Outage" },
        { "429 with an OAuth body", null, false, 429, "invalid_grant", null, "Outage" },
        { "503", null, false, 503, null, null, "Outage" },
        { "400 without a body", null, false, 400, null, null, "Outage" },
        { "invalid_grant", null, false, 400, "invalid_grant", null, "SignInAgain" },
        { "another person", null, false, 200, null, "someone-else", "SignInAgain" },
        { "same person, admin, mfa", null, false, 200, null, "hint", "Renewed" },
    };

    [Theory]
    [MemberData(nameof(PromptNoneCases))]
    public void Prompt_none_answers_map_as_the_profile_says(
        string name, string? error, bool noAnswer, int? status, string? oauthError, string? subject, string expected)
    {
        var ship = fixture.App.Services.GetRequiredService<SignInSettings>().Provider("ship")!;
        var exchange = status is null ? null : new TokenExchange(status, oauthError, IdTokenValid: subject is not null, subject,
            new GroupList(["Rigging-Admins"], false), SecondFactorProven: true);

        var answer = PromptNone.Map(error, noAnswer, exchange, "hint", ship, LinkGrants.Jit);

        Assert.True(Enum.Parse<RenewalResult>(expected) == answer.Result, $"{name}: {answer}");
    }

    [Fact]
    public void Prompt_none_needs_the_role_and_the_second_factor()
    {
        var entra = fixture.App.Services.GetRequiredService<SignInSettings>().Provider("entra")!;
        TokenExchange Token(GroupList groups, bool mfa) => new(200, null, true, "hint", groups, mfa);

        Assert.Equal("role-gone", PromptNone.Map(null, false, Token(new(["Other"], false), true), "hint", entra, LinkGrants.Cli).Reason);
        Assert.Equal("groups-unread", PromptNone.Map(null, false, Token(new([], true), true), "hint", entra, LinkGrants.Cli).Reason);
        // Under provider-or-totp a silent renewal still needs the provider's proof; without it, sign in again with TOTP.
        Assert.Equal(RenewalResult.SignInAgain, PromptNone.Map(null, false, Token(new(["Rigging.Admin"], false), false), "hint", entra, LinkGrants.Cli).Result);
        Assert.Equal(RenewalResult.Renewed, PromptNone.Map(null, false, Token(new(["Rigging.Admin"], false), true), "hint", entra, LinkGrants.Cli).Result);
    }

    private sealed class FakeAccountCheck(string provider, RenewalAnswer answer) : IAccountCheck
    {
        public string Provider => provider;

        public Task<RenewalAnswer> CheckAsync(AdminLink link, CancellationToken ct) => Task.FromResult(answer);
    }

    private async Task<(Admin Admin, string Session, DateTimeOffset Seen)> ExternalAdminAsync(
        string name, DateTimeOffset? until = null, bool graceUsed = false)
    {
        var seen = until ?? DateTimeOffset.UtcNow.AddMinutes(10);
        var (admin, _) = await CreateAdminAsync(fixture.Root, name);
        await WithDbAsync(fixture.Root, async db =>
        {
            await db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(s => s
                .SetProperty(a => a.PasswordHash, (string?)null)
                .SetProperty(a => a.AuthorizedUntil, seen)
                .SetProperty(a => a.GraceUsedAt, graceUsed ? DateTimeOffset.UtcNow.AddHours(-1) : null), Ct);
            db.AdminLinks.Add(new AdminLink
            {
                AdminId = admin.Id, Provider = "ship", Issuer = ProvidersFixture.ShipIssuer, Subject = name, Grant = LinkGrants.Jit,
            });
            return await db.SaveChangesAsync(Ct);
        });
        var session = await AddSessionAsync(fixture.Root, admin.Id);
        return (await AdminAsync(admin.Id), session, seen);
    }

    private async Task<RenewalAttempt> AttemptAsync(Admin admin, string? session, DateTimeOffset? seen) =>
        new(admin.Id, session is null ? null : AdminSessionsHash(session), DateTimeOffset.UtcNow.AddSeconds(-1), seen, admin.CredentialStamp,
            (await WithDbAsync(fixture.Root, db => SsoSwitch.ReadAsync(db, Ct))).Generation, "ship", ProvidersFixture.ShipIssuer, admin.UserName);

    private async Task<bool> ApplyAsync(RenewalAttempt attempt, RenewalResult result, DateTimeOffset? now = null)
    {
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var settings = scope.ServiceProvider.GetRequiredService<SignInSettings>();
        var protection = scope.ServiceProvider.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>();
        var answer = result == RenewalResult.Renewed
            ? new RenewalAnswer(result, "test", ProvidersFixture.ShipIssuer, "new-sid", "new-id-token")
            : new RenewalAnswer(result, "test");
        return await AuthorizationRenewal.ApplyAsync(db, settings, protection, attempt, answer, now ?? DateTimeOffset.UtcNow, Ct);
    }

    private Task<Admin> AdminAsync(int id) => WithDbAsync(fixture.Root, db => db.Admins.AsNoTracking().SingleAsync(a => a.Id == id, Ct));

    private Task<DateTimeOffset?> SessionRevokedAtAsync(string token) =>
        WithDbAsync(fixture.Root, db => db.AdminSessions.Where(s => s.Id == AdminSessionsHash(token)).Select(s => s.RevokedAt).SingleAsync(Ct));

    private static string AdminSessionsHash(string token) => AdminSessions.HashToken(token);
}
