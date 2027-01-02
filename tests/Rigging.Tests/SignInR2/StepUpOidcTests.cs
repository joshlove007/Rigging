using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Dock;
using static Rigging.Tests.SignInR2.OidcFixture;

namespace Rigging.Tests.SignInR2;

/// <summary>Confirming it's them again at the provider, in its small window (<see cref="StepUp"/>), end to end.</summary>
public sealed class StepUpOidcTests(OidcFixture fixture) : IClassFixture<OidcFixture>
{
    private async Task<(HttpClient Client, string Session)> SignedInAsync(string subject)
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; c["amr"] = new[] { "pwd", "mfa" }; };
        var client = fixture.Client();
        using var callback = await SignInAsync(client, "ship", fixture.Ship, subject);
        Assert.Equal("/settings", await NavigationTargetAsync(callback));
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var admin = await db.Admins.SingleAsync(a => a.UserName == subject, Ct);
        var session = await db.AdminSessions.Where(s => s.AdminId == admin.Id).Select(s => s.Id).SingleAsync(Ct);
        return (client, session);
    }

    // The dialog's window: it opens the provider through Rigging, and the provider sends it back to Rigging's callback.
    private async Task<(ConfirmWindow Window, HttpResponseMessage Back)> ConfirmAsync(
        HttpClient client, string session, string subject, ConfirmScope? scope = null)
    {
        var stepUp = fixture.App.Services.GetRequiredService<StepUp>();
        var need = await stepUp.HowAsync(session, Ct);
        Assert.Equal((StepUpWay.Provider, "SHIP", "ship"), (need.Way, need.ProviderName, need.ProviderId));
        var window = stepUp.OpenWindow(session, scope ?? ConfirmGroup.Recovery);
        using var start = await client.GetAsync(new Uri(StepUp.WindowPath(window, need.ProviderId!), UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var callback = new Uri(fixture.Ship.Authorize(start.Headers.Location!, subject));
        return (window, await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct));
    }

    private Task<bool> AllowsAsync(string session) =>
        fixture.App.Services.GetRequiredService<StepUp>().AllowsAsync(session, ConfirmGroup.Recovery, Ct);

    // As if the sign-in that made the session was long ago, so its own window is over.
    private async Task ForgetAsync(string session)
    {
        await using var scope = fixture.App.Services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<RiggingDb>().AdminSessions.Where(s => s.Id == session).ExecuteUpdateAsync(
            s => s.SetProperty(x => x.ConfirmedAt, (DateTimeOffset?)null).SetProperty(x => x.CreatedAt, DateTimeOffset.UtcNow.AddHours(-1)), Ct);
    }

    [Fact]
    public async Task Signing_in_again_in_the_window_confirms_the_session()
    {
        var (client, session) = await SignedInAsync("guid-stepup-1");
        using var _ = client;
        // The sign-in itself counted: the provider says a second factor was used.
        Assert.True(await AllowsAsync(session));
        await ForgetAsync(session);
        Assert.False(await AllowsAsync(session));

        var (window, back) = await ConfirmAsync(client, session, "guid-stepup-1");
        using var __ = back;

        Assert.Equal("login", fixture.Ship.LastAuthorize["prompt"]);
        Assert.Equal("0", fixture.Ship.LastAuthorize["max_age"]);
        Assert.Contains("Done, you can close this window.", await back.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.True(window.Confirmed);
        Assert.True(await AllowsAsync(session));
    }

    [Fact]
    public async Task An_account_that_also_has_an_authenticator_here_can_still_confirm_at_the_provider()
    {
        var (client, session) = await SignedInAsync("guid-stepup-6");
        using var _ = client;
        await ForgetAsync(session);
        await using (var scope = fixture.App.Services.CreateAsyncScope())
        {
            // An authenticator kept from before the account was linked: asked for first, and not the only way.
            await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.Where(a => a.UserName == "guid-stepup-6")
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.TotpSecretProtected, "kept"), Ct);
        }

        var stepUp = fixture.App.Services.GetRequiredService<StepUp>();
        var need = await stepUp.HowAsync(session, Ct);
        Assert.Equal((StepUpWay.Code, "SHIP", "ship"), (need.Way, need.ProviderName, need.ProviderId));
        var window = stepUp.OpenWindow(session, ConfirmGroup.Recovery);
        using var start = await client.GetAsync(new Uri(StepUp.WindowPath(window, "ship"), UriKind.Relative), Ct);
        var callback = new Uri(fixture.Ship.Authorize(start.Headers.Location!, "guid-stepup-6"));
        using var back = await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct);

        Assert.True(window.Confirmed);
        Assert.True(await AllowsAsync(session));
    }

    // The Dock pairing page for a provider account that also has an authenticator here: it offers both, and either
    // brings up the approval form for the portal that asked.
    [Theory]
    [InlineData("guid-stepup-7", true)]
    [InlineData("guid-stepup-8", false)]
    public async Task The_Dock_pairing_page_offers_the_code_and_the_provider_and_either_shows_the_approval(string subject, bool byCode)
    {
        const string portal = "https://home.example.com";
        var page = $"{DockPairingNames.PagePath}?dock=1&host_origin={Uri.EscapeDataString(portal)}&host_name=Home"
            + $"&return_uri={Uri.EscapeDataString(portal + "/dock/return")}&state=abc123&capabilities=theme";
        var (client, session) = await SignedInAsync(subject);
        using var _ = client;
        await ForgetAsync(session);
        var secret = Totp.NewSecret();
        await using (var scope = fixture.App.Services.CreateAsyncScope())
        {
            var kept = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>()
                .CreateProtector(SignInFlow.TotpPurpose).Protect(Totp.ToBase32(secret));
            await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.Where(a => a.UserName == subject)
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.TotpSecretProtected, kept), Ct);
        }

        var asks = await DocumentAsync(client, page);
        Assert.Contains("Two-factor code", asks, StringComparison.Ordinal);
        var window = Regex.Match(asks, "href=\"([^\"]+)\"[^>]*data-rg-confirm-window");
        Assert.True(window.Success, "The page offers no sign-in window.");
        Assert.DoesNotContain(">Allow<", asks, StringComparison.Ordinal);

        if (byCode)
        {
            var token = Regex.Match(asks, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"").Groups[1].Value;
            using var form = new FormUrlEncodedContent(
            [
                new("__RequestVerificationToken", WebUtility.HtmlDecode(token)),
                new("code", Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow))), new("return", page), new("host_origin", portal),
            ]);
            using var confirm = await client.PostAsync(new Uri(DockPairingNames.ConfirmPath, UriKind.Relative), form, Ct);
            Assert.Equal(page, confirm.Headers.Location?.OriginalString);
        }
        else
        {
            using var start = await client.GetAsync(new Uri(WebUtility.HtmlDecode(window.Groups[1].Value), UriKind.Relative), Ct);
            var callback = new Uri(fixture.Ship.Authorize(start.Headers.Location!, subject));
            using var back = await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct);
            Assert.Contains("Done, you can close this window.", await back.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }

        var approval = await DocumentAsync(client, page);
        Assert.Contains(">Allow<", approval, StringComparison.Ordinal);
        Assert.Contains($"value=\"{portal}\"", approval, StringComparison.Ordinal);
    }

    // A top-level load, as the pairing page insists on.
    private static async Task<string> DocumentAsync(HttpClient client, string path)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("Sec-Fetch-Dest", "document");
        using var response = await client.SendAsync(request, Ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync(Ct);
    }

    [Fact]
    public async Task Another_person_or_an_old_sign_in_at_the_provider_doesnt_confirm_it()
    {
        var (client, session) = await SignedInAsync("guid-stepup-2");
        using var _ = client;
        await ForgetAsync(session);

        var (window, other) = await ConfirmAsync(client, session, "guid-someone-else");
        using (other)
        {
            Assert.Equal(HttpStatusCode.OK, other.StatusCode);
        }

        Assert.False(window.Confirmed);
        Assert.False(await AllowsAsync(session));

        // The provider answers with a sign-in from ten minutes ago instead of a new one.
        fixture.Ship.Claims = c =>
        {
            c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; c["amr"] = new[] { "pwd", "mfa" };
            c["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 600;
        };
        var (again, old) = await ConfirmAsync(client, session, "guid-stepup-2");
        using (old)
        {
            // Still signed in: the window says so, rather than going to the sign-in page.
            Assert.Contains("confirm it", await old.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }

        Assert.False(again.Confirmed);
        Assert.False(await AllowsAsync(session));
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var audit = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit
            .Where(a => a.Actor == "admin guid-stepup-2").Select(a => a.Action + " " + a.Details).ToListAsync(Ct);
        Assert.Contains("admin.stepup.failed ship: another person signed in", audit);
        Assert.Contains("admin.stepup.failed ship: the provider didn't ask for a new sign-in", audit);
    }

    [Fact]
    public async Task A_confirm_at_SHIP_takes_a_new_sign_in_even_just_after_signing_in()
    {
        var (client, session) = await SignedInAsync("guid-stepup-9");
        using var _ = client;
        // The hours are over, but the session itself is only seconds old.
        await using (var scope = fixture.App.Services.CreateAsyncScope())
        {
            await scope.ServiceProvider.GetRequiredService<RiggingDb>().AdminSessions.Where(s => s.Id == session)
                .ExecuteUpdateAsync(s => s.SetProperty(x => x.ConfirmedAt, (DateTimeOffset?)null), Ct);
        }

        fixture.Ship.Claims = c =>
        {
            c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; c["amr"] = new[] { "pwd", "mfa" };
            c["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 5;
        };
        var (window, back) = await ConfirmAsync(client, session, "guid-stepup-9");
        using var __ = back;

        Assert.False(window.Confirmed);
        Assert.False(await AllowsAsync(session));
    }

    [Theory]
    [InlineData(-30, false)]
    [InlineData(-1, false)]
    [InlineData(0, false)]
    [InlineData(1, true)]
    [InlineData(65, true)]
    [InlineData(66, false)]
    [InlineData(null, false)]
    public void A_confirm_takes_a_sign_in_later_than_its_start_and_no_more_than_a_minute_ahead(int? secondsFromStart, bool expected)
    {
        // Started half a second into a second, answered five seconds later: 65 seconds from the start is 60 ahead of now.
        var started = new DateTimeOffset(2027, 1, 1, 12, 0, 0, 500, TimeSpan.Zero);

        Assert.Equal(expected, StepUp.SignedInFor(started.ToUnixTimeSeconds() + secondsFromStart, started, started.AddSeconds(5)));
    }

    [Fact]
    public async Task A_sign_in_counts_only_when_the_provider_says_a_second_factor_was_used_then()
    {
        fixture.Ship.Claims = c => { c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; };
        using var client = fixture.Client();
        using var callback = await SignInAsync(client, "ship", fixture.Ship, "guid-stepup-4");
        Assert.Equal("/settings", await NavigationTargetAsync(callback));
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var admin = await db.Admins.SingleAsync(a => a.UserName == "guid-stepup-4", Ct);

        // Enough to sign in (acr), but no amr "mfa": nothing says a factor was entered at this sign-in.
        var session = await db.AdminSessions.SingleAsync(s => s.AdminId == admin.Id, Ct);
        Assert.Null(session.ConfirmedAt);
        Assert.False(await AllowsAsync(session.Id));
    }

    [Fact]
    public async Task Signing_in_again_never_answers_the_frame_guards_ask()
    {
        var (client, session) = await SignedInAsync("guid-stepup-5");
        using var _ = client;
        var scope = ConfirmScope.ForSubmit("apps.delete");

        var (window, back) = await ConfirmAsync(client, session, "guid-stepup-5", scope);
        using var __ = back;

        Assert.False(window.Confirmed);
        Assert.False(await fixture.App.Services.GetRequiredService<StepUp>().AllowsNewAsync(session, scope, Ct));
    }

    [Fact]
    public async Task A_window_opened_for_another_session_does_nothing()
    {
        var (client, session) = await SignedInAsync("guid-stepup-3");
        using var _ = client;
        await ForgetAsync(session);
        var window = fixture.App.Services.GetRequiredService<StepUp>().OpenWindow(session, ConfirmGroup.Recovery);
        using var stranger = fixture.Client();

        using var start = await stranger.GetAsync(new Uri(StepUp.WindowPath(window, "ship"), UriKind.Relative), Ct);

        // Not sent to the provider at all.
        Assert.Equal(HttpStatusCode.OK, start.StatusCode);
        Assert.Null(window.Confirmed);
        Assert.False(await AllowsAsync(session));
    }
}
