using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.Channel;
using Rigging.Tests.WebAuth;
using Rigging.Web.Framing;
using Rigging.Web.Alerts;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Tests.Secrets;

public sealed class StepUpTests
{
    private static readonly ConfirmPolicy On8 = ConfirmPolicy.Default;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static StepUp New(RiggingFactory factory, TimeProvider time, string? policyFile = null) => new(
        factory.Services.GetRequiredService<IServiceScopeFactory>(), factory.Services.GetRequiredService<IDataProtectionProvider>(),
        factory.Services.GetRequiredService<SignInThrottle>(), factory.Services.GetRequiredService<SignInSettings>(), time, policyFile);

    private static Task<string> AuditAsync(RiggingFactory factory) => WebAuthSupport.WithDbAsync(factory, async db =>
        string.Join('\n', await db.Audit.Select(a => a.Action + " " + a.Details).ToListAsync(Ct)));

    private static async Task<(string Session, byte[] Secret)> SignedInAsync(
        RiggingFactory factory, string name, Action<AdminSession>? change = null)
    {
        _ = factory.CreateClient();
        var (admin, secret) = await WebAuthSupport.CreateAdminAsync(factory, name);
        return (AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id, change)), secret);
    }

    [Fact]
    public async Task A_code_starts_a_window_of_hours_that_nothing_moves_and_works_once()
    {
        await using var factory = new RiggingFactory();
        var (session, secret) = await SignedInAsync(factory, "ada");
        var time = new ManualTime();
        using var stepUp = New(factory, time);

        Assert.Equal(StepUpWay.Code, (await stepUp.HowAsync(session, Ct)).Way);
        Assert.Equal(StepUpWay.None, (await stepUp.HowAsync("not-a-session", Ct)).Way);
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        var wrong = "000000" == WebAuthSupport.CodeNow(secret) ? "111111" : "000000";
        Assert.False(await stepUp.ConfirmCodeAsync(session, wrong, ConfirmGroup.Recovery, null, Ct));
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));

        var code = WebAuthSupport.CodeNow(secret);
        Assert.True(await stepUp.ConfirmCodeAsync(session, code, ConfirmGroup.Recovery, "192.168.1.5", Ct));
        // One confirm covers every group that follows the setting.
        foreach (var group in ConfirmPolicy.Groups)
        {
            Assert.True(await stepUp.AllowsAsync(session, group.Group, Ct));
        }

        Assert.False(await stepUp.AllowsAsync(session + "x", ConfirmGroup.Recovery, Ct));
        Assert.False(await stepUp.ConfirmCodeAsync(session, code, ConfirmGroup.Recovery, null, Ct));

        // Using it doesn't move it: counted from the confirm.
        time.Advance(TimeSpan.FromHours(7.9));
        Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.False(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
        time.Advance(TimeSpan.FromHours(0.1));
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.True(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));

        var audit = await AuditAsync(factory);
        Assert.Contains("admin.stepup with the authenticator, for Recovery", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed wrong code", audit, StringComparison.Ordinal);
        Assert.DoesNotContain(code, audit, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_recovery_code_confirms_once()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var (admin, _) = await WebAuthSupport.CreateAdminAsync(factory, "ria");
        var codes = Totp.NewRecoveryCodes();
        var hashes = Totp.HashRecoveryCodes(codes);
        await WebAuthSupport.WithDbAsync(factory, db =>
            db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(s => s.SetProperty(a => a.RecoveryCodes, hashes), Ct));
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id));
        var stepUp = factory.Services.GetRequiredService<StepUp>();

        Assert.True(await stepUp.ConfirmCodeAsync(session, codes[0], ConfirmGroup.Recovery, null, Ct));
        Assert.False(await stepUp.ConfirmCodeAsync(session, codes[0], ConfirmGroup.Recovery, null, Ct));
        Assert.Contains("admin.stepup with a recovery code", await AuditAsync(factory), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_signed_out_session_or_one_without_a_second_factor_isnt_confirmed()
    {
        await using var factory = new RiggingFactory();
        var (session, secret) = await SignedInAsync(factory, "bea", s =>
        {
            s.RevokedAt = DateTimeOffset.UtcNow;
            s.ConfirmedAt = DateTimeOffset.UtcNow;
        });
        var (plain, _) = await WebAuthSupport.CreateAdminAsync(factory, "cy", withTotp: false);
        var plainSession = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, plain.Id));
        var stepUp = factory.Services.GetRequiredService<StepUp>();

        Assert.False(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), ConfirmGroup.Recovery, null, Ct));
        Assert.Equal(StepUpWay.None, (await stepUp.HowAsync(plainSession, Ct)).Way);
        Assert.False(await stepUp.ConfirmCodeAsync(plainSession, "123456", ConfirmGroup.Recovery, null, Ct));
        // Signing out ends the window with the session.
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.False(await stepUp.AllowsAsync(plainSession, ConfirmGroup.Recovery, Ct));
    }

    [Fact]
    public async Task Each_group_can_ask_every_time_or_not_at_all_and_off_stops_the_ones_that_follow()
    {
        await using var factory = new RiggingFactory();
        var (session, secret) = await SignedInAsync(factory, "gil");
        var time = new ManualTime();
        using var stepUp = New(factory, time);
        var actor = new Actor("admin gil", null);

        // Asking more needs no confirm.
        var strict = On8.With(ConfirmGroup.Recovery, ConfirmChoice.EveryTime);
        Assert.Equal(ConfirmSaved.Saved, await stepUp.SetPolicyAsync(strict, actor, session, Ct));
        Assert.True(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), ConfirmGroup.Recovery, null, Ct));

        // Every time: the confirm made for it works once, whatever the window says.
        Assert.True(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.True(await stepUp.HasNewAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Adopt, Ct));

        // Don't ask and Off both ask to be saved, then nothing asks for them, confirmed or not.
        time.Advance(TimeSpan.FromHours(9));
        var loose = strict.With(ConfirmGroup.Adopt, ConfirmChoice.DontAsk);
        Assert.Equal(ConfirmSaved.NeedsConfirm, await stepUp.SetPolicyAsync(loose, actor, session, Ct));
        var later = Totp.Code(secret, Totp.StepAt(time.GetUtcNow()));
        Assert.True(await stepUp.ConfirmCodeAsync(session, later, ConfirmScope.Setting, null, Ct));
        Assert.Equal(ConfirmSaved.Saved, await stepUp.SetPolicyAsync(loose, actor, session, Ct));
        time.Advance(TimeSpan.FromHours(9));
        Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Adopt, Ct));
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Installs, Ct));
    }

    [Fact]
    public async Task The_frame_guards_confirm_counts_once_for_its_own_click()
    {
        await using var factory = new RiggingFactory();
        var (session, secret) = await SignedInAsync(factory, "fern");
        using var stepUp = New(factory, new ManualTime());
        // The account's own code answers the guard's ask.
        Assert.True(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), ConfirmScope.ForSubmit("apps.delete"), null, Ct));
        Assert.Equal(ConfirmSaved.Saved,
            await stepUp.SetPolicyAsync(On8.With(ConfirmGroup.Recovery, ConfirmChoice.EveryTime), new Actor("admin fern", null), session, Ct));
        var page = new FramedSubmits(null!, TimeProvider.System) { Sees = true };
        FramedSubmit.Enter(page);
        try
        {
            // A click the browser could see carries no confirm.
            page.Report("apps.delete", GuardPass.Seen);
            Assert.True(page.Take("apps.delete"));
            Assert.True(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
            Assert.False(await stepUp.AllowsNewAsync(session, ConfirmScope.Setting, Ct));

            // One the guard asked about isn't asked twice, and counts for one change.
            page.ConfirmedAnew("apps.delete");
            page.Report("apps.delete", GuardPass.Confirmed);
            Assert.True(page.Take("apps.delete"));
            Assert.False(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
            Assert.False(await stepUp.AllowsNewAsync("another-session", ConfirmScope.Setting, Ct));
            Assert.True(await stepUp.AllowsNewAsync(session, ConfirmScope.Setting, Ct));
            Assert.False(await stepUp.AllowsNewAsync(session, ConfirmScope.Setting, Ct));
            Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        }
        finally
        {
            FramedSubmit.Leave();
        }
    }

    [Fact]
    public async Task Asking_less_needs_a_confirm_made_for_it_and_is_audited_and_alerted()
    {
        await using var factory = new RiggingFactory();
        var (session, secret) = await SignedInAsync(factory, "hal", s => s.ConfirmedAt = DateTimeOffset.UtcNow);
        var time = new ManualTime();
        using var stepUp = New(factory, time);
        var actor = new Actor("admin hal", "192.168.1.5");
        var off = On8.WithSetting(on: false, 8);

        // Signed in and inside the window: still asked, for the setting itself.
        Assert.False(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.Equal(ConfirmSaved.NeedsConfirm, await stepUp.SetPolicyAsync(off, actor, session, Ct));
        Assert.Equal(ConfirmSaved.NeedsConfirm, await stepUp.SetPolicyAsync(On8.WithSetting(true, 9), actor, session, Ct));
        Assert.Equal(On8, await stepUp.PolicyAsync(Ct));
        // Without a signed-in person, never.
        Assert.Equal(ConfirmSaved.Refused, await stepUp.SetPolicyAsync(off, actor, null, Ct));
        Assert.Equal(ConfirmSaved.Refused, await stepUp.SetPolicyAsync(off, actor, "token", Ct));

        // A confirm for a change isn't one for the setting.
        Assert.True(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), ConfirmGroup.Recovery, null, Ct));
        Assert.Equal(ConfirmSaved.NeedsConfirm, await stepUp.SetPolicyAsync(off, actor, session, Ct));

        Assert.True(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret, 1), ConfirmScope.Setting, null, Ct));
        Assert.Equal(ConfirmSaved.Saved, await stepUp.SetPolicyAsync(off, actor, session, Ct));
        Assert.Equal(off, await stepUp.PolicyAsync(Ct));
        time.Advance(TimeSpan.FromDays(2));
        Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));

        // Back on needs nothing.
        Assert.Equal(ConfirmSaved.Saved, await stepUp.SetPolicyAsync(On8, actor, session, Ct));

        var entry = await WebAuthSupport.WithDbAsync(factory, db => db.Audit.SingleAsync(a => a.Action == StepUp.WeakenedAction, Ct));
        Assert.Equal(("admin hal", "from on, every 8 hours to off"), (entry.Actor, entry.Details));
        Assert.Equal(AlertEvent.SignInChange, AlertWatcher.Classify(entry)?.Event);
        Assert.Contains("settings.confirm.changed from off to on, every 8 hours", await AuditAsync(factory), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_restored_database_keeps_the_stronger_choice_and_says_so()
    {
        await using var factory = new RiggingFactory();
        var (session, _) = await SignedInAsync(factory, "ivy");
        var file = Path.Combine(Path.GetTempPath(), $"rigging-confirm-{Guid.NewGuid():N}.json");
        try
        {
            using var stepUp = New(factory, new ManualTime(), file);
            await stepUp.KeepStrongerAsync(Ct);
            Assert.Null(await stepUp.RestoredNoteAsync(Ct));

            var mine = On8.WithSetting(true, 2).With(ConfirmGroup.Recovery, ConfirmChoice.EveryTime);
            Assert.Equal(ConfirmSaved.Saved, await stepUp.SetPolicyAsync(mine, new Actor("admin ivy", null), session, Ct));

            // An older database comes back: longer hours, and another group stricter than now.
            var restored = On8.WithSetting(false, 8).With(ConfirmGroup.Address, ConfirmChoice.EveryTime);
            await WebAuthSupport.WithDbAsync(factory, db => db.Settings.Where(s => s.Key == StepUp.SettingKey)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.Value, restored.Serialize()), Ct));
            await stepUp.KeepStrongerAsync(Ct);

            var kept = await stepUp.PolicyAsync(Ct);
            Assert.Equal(mine.With(ConfirmGroup.Address, ConfirmChoice.EveryTime), kept);
            Assert.Contains("restored database had off", await stepUp.RestoredNoteAsync(Ct), StringComparison.Ordinal);
            Assert.Contains(StepUp.RestoredAction, await AuditAsync(factory), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void The_setting_reads_back_and_orders_weaker_and_stronger()
    {
        var policy = On8.With(ConfirmGroup.HostAlerts, ConfirmChoice.EveryTime).With(ConfirmGroup.DynamicDns, ConfirmChoice.DontAsk);
        Assert.Equal(policy, ConfirmPolicy.Parse(policy.Serialize()));
        Assert.Equal(On8, ConfirmPolicy.Parse(null));
        Assert.Equal(On8, ConfirmPolicy.Parse("not json"));
        Assert.Equal(On8, ConfirmPolicy.Parse("{\"on\":\"no\",\"hours\":8}"));
        Assert.Equal(24, ConfirmPolicy.Parse("{\"on\":true,\"hours\":9999}").Hours);

        var off = On8.WithSetting(false, 8);
        Assert.True(On8.IsWeakenedBy(off));
        Assert.False(off.IsWeakenedBy(On8));
        Assert.True(On8.IsWeakenedBy(On8.WithSetting(true, 9)));
        Assert.False(On8.IsWeakenedBy(On8.WithSetting(true, 1)));
        Assert.True(On8.IsWeakenedBy(On8.With(ConfirmGroup.Adopt, ConfirmChoice.DontAsk)));
        Assert.True(policy.IsWeakenedBy(On8));
        Assert.Equal(On8.WithSetting(true, 1), ConfirmPolicy.Stronger(off, On8.WithSetting(true, 1)));
    }

    [Fact]
    public async Task A_provider_sign_in_confirms_only_the_same_linked_person_with_a_second_factor_signed_in_again()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        // A password here, so there is no way around a provider that doesn't ask again.
        var (admin, _) = await WebAuthSupport.CreateAdminAsync(factory, "dee");
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id, s =>
        {
            s.Method = SessionMethods.Oidc("entra");
            s.SecondFactor = SecondFactors.Provider;
        }));
        var provider = SignInSettings.NewProvider("entra", "entra") with
        {
            Enabled = true, Issuer = "https://login.example.test/tenant/v2.0", TwoFactor = TwoFactorRule.Provider,
        };
        await LinkAsync(factory, admin.Id, provider);
        var stepUp = factory.Services.GetRequiredService<StepUp>();
        var generation = await WebAuthSupport.WithDbAsync(factory, async db => (await SsoSwitch.ReadAsync(db, Ct)).Generation);

        async Task<bool> Confirm(string subject, bool mfa, SignInProvider? other = null, long? since = null, bool again = true) =>
            await WebAuthSupport.WithDbAsync(factory, db => stepUp.ConfirmProviderAsync(
                db, session, other ?? provider, subject, new GroupList([], false), mfa, again, DateTimeOffset.UtcNow, since ?? generation,
                ConfirmGroup.Recovery, null, Ct));

        Assert.False(await Confirm("person-1", mfa: true, since: generation + 1));
        Assert.False(await Confirm("person-2", mfa: true));
        Assert.False(await Confirm("person-1", mfa: false));
        Assert.False(await Confirm("person-1", mfa: true, provider with { Id = "ship" }));
        Assert.False(await Confirm("person-1", mfa: true, again: false));
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.True(await Confirm("person-1", mfa: true));
        Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));

        var audit = await AuditAsync(factory);
        Assert.Contains("admin.stepup.failed entra: another person signed in", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed entra: external sign-in was switched off and on", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed entra: no second factor", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup.failed entra: the provider didn't ask for a new sign-in", audit, StringComparison.Ordinal);
        Assert.Contains("admin.stepup with entra", audit, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(2, true)]
    [InlineData(11, false)]
    public async Task An_account_with_nothing_here_and_a_provider_that_doesnt_ask_again_needs_a_sign_in_just_before(int minutes, bool expected)
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var (admin, _) = await WebAuthSupport.CreateAdminAsync(factory, "eve", withTotp: false);
        await WebAuthSupport.WithDbAsync(factory, db =>
            db.Admins.Where(a => a.Id == admin.Id).ExecuteUpdateAsync(s => s.SetProperty(a => a.PasswordHash, (string?)null), Ct));
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id, s =>
        {
            s.Method = SessionMethods.Oidc("entra");
            s.SecondFactor = SecondFactors.Provider;
            s.CreatedAt = DateTimeOffset.UtcNow.AddMinutes(-minutes);
        }));
        var provider = SignInSettings.NewProvider("entra", "entra") with
        {
            Enabled = true, Issuer = "https://login.example.test/tenant/v2.0", TwoFactor = TwoFactorRule.Provider,
        };
        await LinkAsync(factory, admin.Id, provider);
        var stepUp = factory.Services.GetRequiredService<StepUp>();
        var generation = await WebAuthSupport.WithDbAsync(factory, async db => (await SsoSwitch.ReadAsync(db, Ct)).Generation);

        Task<bool> Confirm(ConfirmScope scope, bool again) => WebAuthSupport.WithDbAsync(factory, db => stepUp.ConfirmProviderAsync(
            db, session, provider, "person-1", new GroupList([], false), true, again, DateTimeOffset.UtcNow, generation, scope, null, Ct));

        Assert.Equal(expected, await Confirm(ConfirmGroup.Recovery, again: false));
        // The frame guard's ask is never answered by a provider, however recent the sign-in.
        Assert.False(await Confirm(ConfirmScope.ForSubmit("apps.delete"), again: false));
        Assert.False(await Confirm(ConfirmScope.ForSubmit("apps.delete"), again: true));
        Assert.False(await stepUp.AllowsNewAsync(session, ConfirmScope.ForSubmit("apps.delete"), Ct));
    }

    // Framed where covering can't be seen, a provider can't be asked. Rigging's own authenticator answers instead, but
    // only where sign-in still uses it: the provider's rule falls back on it.
    [Theory]
    [InlineData(1, true)]
    [InlineData(0, false)]
    [InlineData(2, false)]
    public async Task A_provider_account_answers_the_frame_guards_ask_with_its_own_authenticator_when_sign_in_uses_it(
        int rule, bool counts)
    {
        var (factory, session, secret, stepUp) = await ProviderAccountAsync("finn", (TwoFactorRule)rule, withTotp: true);
        await using var _ = factory;
        var ask = ConfirmScope.ForSubmit("apps.delete");

        Assert.Equal(counts ? StepUpWay.Code : StepUpWay.Provider, (await stepUp.HowAsync(session, ask, Ct)).Way);
        Assert.Equal(counts, await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), ask, null, Ct));
        Assert.Equal(counts, await stepUp.AllowsNewAsync(session, ask, Ct));
        Assert.False(await stepUp.AllowsNewAsync(session, ask, Ct));
        // Anywhere else it still signs in at the provider again.
        Assert.Equal(StepUpWay.Provider, (await stepUp.HowAsync(session, Ct)).Way);
        Assert.False(await stepUp.ConfirmCodeAsync(session, WebAuthSupport.CodeNow(secret), ConfirmGroup.Recovery, null, Ct));
    }

    // The code stands in for the provider for the one framed change, not for the hours after it.
    [Fact]
    public async Task A_provider_accounts_framed_code_covers_that_change_and_starts_no_hours()
    {
        var (factory, session, secret, stepUp) = await ProviderAccountAsync("hana", TwoFactorRule.ProviderOrTotp, withTotp: true);
        await using var _ = factory;
        Assert.True(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.True(await stepUp.ConfirmCodeAsync(
            session, WebAuthSupport.CodeNow(secret), ConfirmScope.ForSubmit("apps.delete"), null, Ct));
        var page = new FramedSubmits(null!, TimeProvider.System) { Sees = true };
        FramedSubmit.Enter(page);
        try
        {
            page.ConfirmedAnew("apps.delete");
            page.Report("apps.delete", GuardPass.Confirmed);
            Assert.True(page.Take("apps.delete"));
            // A group that follows the setting takes the confirm made for this click.
            Assert.False(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
            Assert.True(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        }
        finally
        {
            FramedSubmit.Leave();
        }

        // The next change, at the top level, asks at the provider.
        Assert.True(await stepUp.NeedsAskingAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.False(await stepUp.AllowsAsync(session, ConfirmGroup.Recovery, Ct));
        Assert.Equal(StepUpWay.Provider, (await stepUp.HowAsync(session, Ct)).Way);
    }

    [Fact]
    public async Task A_provider_account_without_an_authenticator_has_no_code_to_answer_with()
    {
        var (factory, session, _, stepUp) = await ProviderAccountAsync("gwen", TwoFactorRule.ProviderOrTotp, withTotp: false);
        await using var _ = factory;
        var ask = ConfirmScope.ForSubmit("apps.delete");

        Assert.Equal(StepUpWay.Provider, (await stepUp.HowAsync(session, ask, Ct)).Way);
        Assert.False(await stepUp.ConfirmCodeAsync(session, "123456", ask, null, Ct));
    }

    private static async Task<(RiggingFactory Factory, string Session, byte[] Secret, StepUp StepUp)> ProviderAccountAsync(
        string name, TwoFactorRule rule, bool withTotp)
    {
        var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var (admin, secret) = await WebAuthSupport.CreateAdminAsync(factory, name, withTotp: withTotp);
        var session = AdminSessions.HashToken(await WebAuthSupport.AddSessionAsync(factory, admin.Id, s =>
        {
            s.Method = SessionMethods.Oidc("entra");
            s.SecondFactor = SecondFactors.Provider;
        }));
        factory.Services.GetRequiredService<SignInSettings>().UseProviders(new Dictionary<string, SignInProvider>
        {
            ["entra"] = SignInSettings.NewProvider("entra", "entra") with { Enabled = true, TwoFactor = rule },
        });
        return (factory, session, secret, factory.Services.GetRequiredService<StepUp>());
    }

    [Fact]
    public async Task A_provider_window_belongs_to_the_session_that_opened_it_and_grows_old()
    {
        await using var factory = new RiggingFactory();
        _ = factory.CreateClient();
        var time = new ManualTime();
        using var stepUp = New(factory, time);
        var window = stepUp.OpenWindow("session-a", ConfirmGroup.Recovery);

        Assert.Same(window, stepUp.Window(window.Id, "session-a"));
        Assert.Null(stepUp.Window(window.Id, "session-b"));
        Assert.Null(stepUp.Window(window.Id, null));
        Assert.Null(stepUp.Window("nothing", "session-a"));
        Assert.StartsWith("/signin/oidc/ship?confirm=", StepUp.WindowPath(window, "ship"), StringComparison.Ordinal);

        time.Advance(TimeSpan.FromMinutes(10));
        Assert.Null(stepUp.Window(window.Id, "session-a"));
    }

    [Fact]
    public async Task Signing_in_with_a_code_starts_the_window()
    {
        await using var factory = new RiggingFactory();
        using var client = WebAuthSupport.Client(factory);
        var (admin, secret) = await WebAuthSupport.CreateAdminAsync(factory, "joy");

        using var response = await WebAuthSupport.SignInAsync(client, "joy", secret);

        Assert.True(response.StatusCode is HttpStatusCode.Redirect or HttpStatusCode.OK);
        var session = await WebAuthSupport.WithDbAsync(factory, db => db.AdminSessions.SingleAsync(s => s.AdminId == admin.Id, Ct));
        Assert.True(await factory.Services.GetRequiredService<StepUp>().AllowsAsync(session.Id, ConfirmGroup.Recovery, Ct));
    }

    private static Task<int> LinkAsync(RiggingFactory factory, int adminId, SignInProvider provider) =>
        WebAuthSupport.WithDbAsync(factory, async db =>
        {
            db.AdminLinks.Add(new AdminLink
            {
                AdminId = adminId, Provider = provider.Id, Issuer = provider.Issuer!, Subject = "person-1", Grant = LinkGrants.Cli,
                CreatedAt = DateTimeOffset.UtcNow,
            });
            // As a provider sign-in leaves it: authorized for a while.
            (await db.Admins.SingleAsync(a => a.Id == adminId, Ct)).AuthorizedUntil = DateTimeOffset.UtcNow.AddHours(1);
            return await db.SaveChangesAsync(Ct);
        });
}
