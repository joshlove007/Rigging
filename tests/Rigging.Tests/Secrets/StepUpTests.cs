using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.Channel;
using Rigging.Tests.WebAuth;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Tests.Secrets;

public sealed class StepUpTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static StepUp New(RiggingFactory factory, TimeProvider time) => new(
        factory.Services.GetRequiredService<IServiceScopeFactory>(), factory.Services.GetRequiredService<IDataProtectionProvider>(),
        factory.Services.GetRequiredService<SignInThrottle>(), factory.Services.GetRequiredService<SignInSettings>(), time);

    private static Task<string> AuditAsync(RiggingFactory factory) => WebAuthSupport.WithDbAsync(factory, async db =>
        string.Join('\n', await db.Audit.Select(a => a.Action + " " + a.Details).ToListAsync(Ct)));

    [Fact]
    public async Task A_fresh_authenticator_code_confirms_the_session_for_five_minutes_and_works_once()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var (admin, secret) = await WebAuthSupport.CreateAdminAsync(factory, "ada");
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id));
        var time = new ManualTime();
        var stepUp = New(factory, time);

        Assert.Equal(StepUpWay.Code, (await stepUp.HowAsync(session, "/hosts/h1", Ct)).Way);
        Assert.Equal(StepUpWay.None, (await stepUp.HowAsync("not-a-session", "/hosts/h1", Ct)).Way);
        Assert.False(stepUp.IsFresh(session));
        Assert.False(await stepUp.ConfirmCodeAsync(session, "000000" == WebAuthSupport.CodeNow(secret) ? "111111" : "000000", null, Ct));
        Assert.False(stepUp.IsFresh(session));

        var code = WebAuthSupport.CodeNow(secret);
        Assert.True(await stepUp.ConfirmCodeAsync(session, code, "192.168.1.5", Ct));
        Assert.True(stepUp.IsFresh(session));
        Assert.False(stepUp.IsFresh(session + "x"));
        Assert.False(await stepUp.ConfirmCodeAsync(session, code, null, Ct));

        time.Advance(StepUp.Lifetime);
        Assert.False(stepUp.IsFresh(session));

        var audit = await AuditAsync(factory);
        Assert.Contains("admin.stepup with the authenticator", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed wrong code", audit, StringComparison.Ordinal);
        Assert.DoesNotContain(code, audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signed_out_session_or_one_without_a_second_factor_isnt_confirmed()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var (admin, secret) = await WebAuthSupport.CreateAdminAsync(factory, "bea");
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id, s => s.RevokedAt = DateTimeOffset.UtcNow));
        var (plain, _) = await WebAuthSupport.CreateAdminAsync(factory, "cy", withTotp: false);
        var plainSession = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, plain.Id));
        var stepUp = factory.Services.GetRequiredService<StepUp>();

        Assert.False(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), null, Ct));
        Assert.Equal(StepUpWay.None, (await stepUp.HowAsync(plainSession, "/", Ct)).Way);
        Assert.False(await stepUp.ConfirmCodeAsync(plainSession, "123456", null, Ct));
        Assert.False(stepUp.IsFresh(session) || stepUp.IsFresh(plainSession));
    }

    [Fact]
    public async Task A_provider_sign_in_confirms_only_the_same_linked_person_with_a_second_factor()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var (admin, _) = await WebAuthSupport.CreateAdminAsync(factory, "dee", withTotp: false);
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id, s =>
        {
            s.Method = SessionMethods.Oidc("entra");
            s.SecondFactor = SecondFactors.Provider;
        }));
        var provider = SignInSettings.NewProvider("entra", "entra") with
        {
            Enabled = true, Issuer = "https://login.example.test/tenant/v2.0", TwoFactor = TwoFactorRule.Provider,
        };
        await WebAuthSupport.WithDbAsync(factory, async db =>
        {
            db.AdminLinks.Add(new AdminLink
            {
                AdminId = admin.Id, Provider = "entra", Issuer = provider.Issuer!, Subject = "person-1", Grant = LinkGrants.Cli,
                CreatedAt = DateTimeOffset.UtcNow,
            });
            // As a provider sign-in leaves it: authorized for a while.
            (await db.Admins.SingleAsync(a => a.Id == admin.Id, Ct)).AuthorizedUntil = DateTimeOffset.UtcNow.AddHours(1);
            return await db.SaveChangesAsync(Ct);
        });
        var stepUp = factory.Services.GetRequiredService<StepUp>();

        var generation = await WebAuthSupport.WithDbAsync(factory, async db => (await SsoSwitch.ReadAsync(db, Ct)).Generation);

        async Task<bool> Confirm(string subject, bool mfa, SignInProvider? other = null, long? since = null) =>
            await WebAuthSupport.WithDbAsync(factory, db => stepUp.ConfirmProviderAsync(
                db, session, other ?? provider, subject, new GroupList([], false), mfa, DateTimeOffset.UtcNow, since ?? generation, null, Ct));

        Assert.False(await Confirm("person-1", mfa: true, since: generation + 1));
        Assert.False(await Confirm("person-2", mfa: true));
        Assert.False(await Confirm("person-1", mfa: false));
        Assert.False(await Confirm("person-1", mfa: true, provider with { Id = "ship" }));
        Assert.False(stepUp.IsFresh(session));
        Assert.True(await Confirm("person-1", mfa: true));
        Assert.True(stepUp.IsFresh(session));

        var audit = await AuditAsync(factory);
        Assert.Contains("admin.stepup.failed entra: another person signed in", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed entra: external sign-in was switched off and on", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed entra: no second factor", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup with entra", audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_step_up_intent_only_works_for_the_session_it_was_made_for()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var stepUp = factory.Services.GetRequiredService<StepUp>();
        var intent = factory.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector("Rigging.Auth.StepUpIntent")
            .ToTimeLimitedDataProtector().Protect("session-a", TimeSpan.FromMinutes(10));

        Assert.True(stepUp.IntentMatches(intent, "session-a"));
        Assert.False(stepUp.IntentMatches(intent, "session-b"));
        Assert.False(stepUp.IntentMatches(intent, null));
        Assert.False(stepUp.IntentMatches("not an intent", "session-a"));
    }
}
