using System.Reflection;
using Microsoft.Extensions.Configuration;
using MudBlazor;
using Rigging.Contracts;
using Rigging.Web.Auth;
using Rigging.Web.Components.Layout;
using Rigging.Web.Components.Pages;
using Rigging.Web.Components.Parts;
using Rigging.Web.Components.Setup;
using Rigging.Web.Wiring;

namespace Rigging.Tests.UiPages;

/// <summary>The small UX fixes from the review (group 1): dialogs, banner, copy, labels and local times.</summary>
public sealed class UxQuickWinsTests
{
    // UX-024 and UX-042
    [Fact]
    public async Task A_second_question_while_one_is_open_gets_no_second_dialog_and_counts_as_cancel()
    {
        var dialogs = FakeDialogs.Create(out var fake);
        var page = new Rigging.Web.Framing.FramedSubmits(null!, TimeProvider.System) { TopLevel = true };
        var confirm = new ConfirmDialogs(dialogs, page);

        var first = confirm.AskAsync("Restart uxlab?", "It's unavailable for a moment.", "Restart");
        var second = await confirm.AskAsync("Restart uxlab?", "It's unavailable for a moment.", "Restart");

        Assert.False(second);
        Assert.Equal(1, fake.Shown);
        Assert.True(fake.LastOptions?.CloseOnEscapeKey);
        fake.Answer(true);
        Assert.True(await first);

        // Closed, the next question opens again; Escape or Cancel (null) is no.
        var third = confirm.AskAsync("Stop uxlab?", "", "Stop");
        Assert.Equal(2, fake.Shown);
        fake.Answer(null);
        Assert.False(await third);
    }

    // A one-time code (a new enrollment code) mustn't go with a stray Escape or click outside.
    [Fact]
    public void One_time_secret_dialogs_close_only_with_their_own_button()
    {
        Assert.False(Rigging.Web.Components.SignInAdmin.UsersPage.OneTimeSecret.CloseOnEscapeKey);
        Assert.False(Rigging.Web.Components.SignInAdmin.UsersPage.OneTimeSecret.BackdropClick);
        Assert.True(ConfirmDialogs.Options.CloseOnEscapeKey);
    }

    // UX-004
    [Fact]
    public void The_break_glass_banner_needs_a_sign_in_provider_that_is_switched_on()
    {
        var settings = SignInSettings.Read(new ConfigurationBuilder().Build());
        Assert.False(SignInBanners.HasProvider(settings));

        settings.UseProviders(new Dictionary<string, SignInProvider> { ["entra"] = SignInSettings.NewProvider("entra", "entra") });
        Assert.False(SignInBanners.HasProvider(settings));

        settings.UseProviders(new Dictionary<string, SignInProvider>
        {
            ["entra"] = SignInSettings.NewProvider("entra", "entra") with { Enabled = true },
        });
        Assert.True(SignInBanners.HasProvider(settings));

        settings.UseProviders(new Dictionary<string, SignInProvider>());
        settings.UseLdap(settings.Ldap with { Enabled = true });
        Assert.True(SignInBanners.HasProvider(settings));
    }

    // UX-037
    [Fact]
    public void Try_again_keeps_the_address_and_marks_the_message_as_the_last_try()
    {
        WireStep[] steps =
        [
            new(WireSteps.Dns, "DNS", StepState.Ok, "Made."),
            new(WireSteps.Verify, "Check", StepState.Failed, "uxlab.example.com doesn't resolve yet."),
        ];
        var run = new WireRun("h1", "compose:uxlab", "uxlab", "uxlab.example.com", Unwire: false, steps, Finished: true);

        Assert.Equal("Last try: uxlab.example.com doesn't resolve yet.", WirePanel.LastTry(run));
        Assert.Null(WirePanel.LastTry(run with { Steps = [steps[0]] }));
        Assert.Equal("uxlab.example.com", WirePanel.AddressForRetry(run, null));
        Assert.Equal("typed.example.com", WirePanel.AddressForRetry(run with { Unwire = true }, "typed.example.com"));
        Assert.Equal("typed.example.com", WirePanel.AddressForRetry(null, "typed.example.com"));
    }

    // UX-029
    [Theory]
    [InlineData("http://homeport.lan:8080", true)]
    [InlineData("https://homeport.example.com", false)]
    [InlineData("http://localhost:8080", false)]
    [InlineData("http://127.0.0.1:8080", false)]
    [InlineData("homeport.lan", false)]
    [InlineData(null, false)]
    public void A_plain_http_address_for_a_connection_with_a_secret_is_warned_about(string? url, bool warned)
    {
        var homePort = ProviderCatalog.Find(ProviderCatalog.HomePort)!;

        var warning = ConnectionsPanel.PlainHttpWarning(homePort, url);

        Assert.Equal(warned, warning is not null);
        if (warned)
        {
            Assert.Equal("This address is plain http, so the HomePort service token may cross the network unencrypted. Use https if HomePort offers it.", warning);
        }
    }

    [Fact]
    public void The_name_field_says_what_the_name_is_for()
    {
        var homePort = ProviderCatalog.Find(ProviderCatalog.HomePort)!;
        var synology = ProviderCatalog.Find(ProviderCatalog.SynologyProxy)!;

        Assert.Equal("Shown in Rigging, for example \"HomePort\".", ConnectionsPanel.NameHelp(homePort, fixedName: false));
        Assert.Equal("Shown in Rigging. The first one keeps this name.", ConnectionsPanel.NameHelp(homePort, fixedName: true));
        Assert.Contains("so the password may cross", ConnectionsPanel.PlainHttpWarning(synology, "http://192.168.1.10:5000"), StringComparison.Ordinal);
    }

    // UX-041
    [Theory]
    [InlineData("apitoken.create", "API token made")]
    [InlineData("connections.save", "Connection saved")]
    [InlineData("store.recovery.show", "Recovery key shown")]
    [InlineData("store.recovery.unlock", "Secret store unlock tried")]
    [InlineData("proxy.rule.saved.result", "Proxy rule saved")]
    [InlineData("admin.authorization.expired", "Access ended: the sign-in provider's check didn't renew it")]
    [InlineData("something.new", "something.new")]
    public void Audit_actions_read_as_sentences(string action, string words) => Assert.Equal(words, Audit.Describe(action));

    // UX-025
    [Theory]
    [InlineData("app.restart.result", "web on nas: failed. No. [wiring:h1:container:web]", "Restart failed")]
    [InlineData("app.restart.result", "web on nas: succeeded. Restarted 1 container.", "Restart finished")]
    [InlineData("library.install.result", "who: failed. No.", "Install failed")]
    [InlineData("library.install.result", "who: refused. Nothing was started.", "Install failed")]
    [InlineData("library.install.result", "who: running. who is running.", "Install finished")]
    [InlineData("library.install.result", "who: deploying. ", "Install not confirmed")]
    [InlineData("app.redeploy.result", "web on nas: unknown. The agent doesn't know that job.", "Redeploy not confirmed")]
    [InlineData("app.redeploy.result", "web on nas: running. ", "Redeploy not confirmed")]
    [InlineData("disk.cleanup.result", "every unused image on agent nas (h1): succeeded. Done.", "Disk clean-up finished")]
    [InlineData("disk.cleanup.result", "the build cache on agent nas (h1): failed. No.", "Disk clean-up failed")]
    [InlineData("disk.cleanup.result", "leftover images on agent nas (h1): not confirmed. Measure again.", "Disk clean-up not confirmed")]
    [InlineData("app.stop", "web on nas", "App stop asked")]
    public void A_failed_action_doesnt_read_as_finished(string action, string details, string words) =>
        Assert.Equal(words, Audit.Describe(action, details));

    [Fact]
    public void Audit_details_keep_the_internal_id_for_the_hover()
    {
        Assert.Equal(("uxlab: Ok. Restarted.", "[wiring:h1:compose:uxlab]"), Audit.SplitDetails("uxlab: Ok. Restarted. [wiring:h1:compose:uxlab]"));
        Assert.Equal(("admin josh, wrong code", null), Audit.SplitDetails("admin josh, wrong code"));
        Assert.Equal(("[only an id]", null), Audit.SplitDetails("[only an id]"));
        // Other brackets are part of what happened and stay visible.
        Assert.Equal(("asked: AAAA uxlab on agent nas (h1): points at [fd00::5]", null),
            Audit.SplitDetails("asked: AAAA uxlab on agent nas (h1): points at [fd00::5]"));
        Assert.Equal(("[wiring:h1:a] then [fd00::5]", null), Audit.SplitDetails("[wiring:h1:a] then [fd00::5]"));
        Assert.Equal((null, null), Audit.SplitDetails(null));
        Assert.Equal("Not signed in", Audit.Who("anonymous"));
        Assert.Equal("admin josh", Audit.Who("admin josh"));
    }

    // UX-016
    [Fact]
    public void Times_show_in_the_viewers_zone_and_say_UTC_until_it_is_known()
    {
        var at = new DateTime(2026, 12, 30, 2, 12, 0, DateTimeKind.Utc);
        var chicago = BrowserTimeZone.From(null, -360);

        Assert.Equal("02:12 UTC", BrowserTimeZone.Utc.Clock(at));
        // The audit log and sessions show the exact time as text, not only on hover.
        Assert.Equal("30 Dec 2026, 02:12:00 UTC", BrowserTimeZone.Utc.Exact(at));
        Assert.Equal("29 Dec 2026, 20:12:00", chicago.Exact(at));
        Assert.Equal("20:12", chicago.Clock(at));
        Assert.Equal("Tue 29 Dec 2026, 20:12:00 (UTC-06:00)", chicago.Full(at));
        // 05:00 UTC on the 30th is the 29th in Chicago; 23:00 UTC on the 31st is still the 31st there.
        var then = new DateTime(2026, 12, 30, 5, 0, 0, DateTimeKind.Utc);
        var now = new DateTime(2026, 12, 31, 23, 0, 0, DateTimeKind.Utc);
        Assert.Equal("yesterday", RelativeTime.Describe(then, now));
        Assert.Equal("2 days ago", RelativeTime.Describe(then, now, chicago.Zone));
        Assert.Equal("in 10 minutes", RelativeTime.Describe(at.AddMinutes(10), at));
    }

    // UX-017
    [Fact]
    public void The_keyboard_focus_ring_beats_MudBlazors_outline_none()
    {
        var css = File.ReadAllText(Path.Combine(RepoRoot(), "src", "Rigging.Web", "wwwroot", "app.css"));

        // MudBlazor's a:focus-visible and button:focus are (0,1,1); this is (0,2,2) or more for links and buttons.
        Assert.Contains("html :is(a, button, summary, [role=\"button\"], [tabindex]:not([tabindex=\"-1\"])):not(.mud-table-row-link-anchor):focus-visible {", css, StringComparison.Ordinal);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "src", "Rigging.Web", "wwwroot", "app.css")))
        {
            dir = dir.Parent;
        }

        return dir?.FullName ?? throw new InvalidOperationException("The repository root wasn't found.");
    }

    /// <summary>An <see cref="IDialogService"/> whose message boxes stay open until the test answers.</summary>
    public class FakeDialogs : DispatchProxy
    {
        private TaskCompletionSource<bool?>? _open;

        public int Shown { get; private set; }

        public DialogOptions? LastOptions { get; private set; }

        public static IDialogService Create(out FakeDialogs fake)
        {
            var proxy = DispatchProxy.Create<IDialogService, FakeDialogs>();
            fake = (FakeDialogs)(object)proxy;
            return proxy;
        }

        public void Answer(bool? answer) => _open!.SetResult(answer);

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod?.Name != nameof(IDialogService.ShowMessageBoxAsync))
            {
                throw new NotSupportedException(targetMethod?.Name);
            }

            Shown++;
            LastOptions = args?.OfType<DialogOptions>().LastOrDefault();
            _open = new TaskCompletionSource<bool?>(TaskCreationOptions.RunContinuationsAsynchronously);
            return _open.Task;
        }
    }
}
