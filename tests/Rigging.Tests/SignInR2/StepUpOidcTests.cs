using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.SignInR2.OidcFixture;

namespace Rigging.Tests.SignInR2;

/// <summary>Confirming it's them again at the provider before a sensitive action (<see cref="StepUp"/>), end to end.</summary>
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

    private async Task<HttpResponseMessage> StepUpAsync(HttpClient client, string session, string subject)
    {
        var need = await fixture.App.Services.GetRequiredService<StepUp>().HowAsync(session, "/hosts/h1", Ct);
        Assert.Equal((StepUpWay.Provider, "SHIP"), (need.Way, need.ProviderName));
        using var start = await client.GetAsync(new Uri(need.StartUrl!, UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        var callback = new Uri(fixture.Ship.Authorize(start.Headers.Location!, subject));
        return await client.GetAsync(new Uri(callback.PathAndQuery, UriKind.Relative), Ct);
    }

    [Fact]
    public async Task Signing_in_again_at_the_provider_confirms_the_session()
    {
        var (client, session) = await SignedInAsync("guid-stepup-1");
        using var _ = client;
        var stepUp = fixture.App.Services.GetRequiredService<StepUp>();
        Assert.False(stepUp.IsFresh(session));

        using var back = await StepUpAsync(client, session, "guid-stepup-1");

        Assert.Equal("login", fixture.Ship.LastAuthorize["prompt"]);
        Assert.Equal("0", fixture.Ship.LastAuthorize["max_age"]);
        Assert.Equal("/hosts/h1", await NavigationTargetAsync(back));
        Assert.True(stepUp.IsFresh(session));
    }

    [Fact]
    public async Task Another_person_or_an_old_sign_in_at_the_provider_doesnt_confirm_it()
    {
        var (client, session) = await SignedInAsync("guid-stepup-2");
        using var _ = client;
        var stepUp = fixture.App.Services.GetRequiredService<StepUp>();

        using (var other = await StepUpAsync(client, session, "guid-someone-else"))
        {
            await NavigationTargetAsync(other);
        }

        Assert.False(stepUp.IsFresh(session));

        // The provider answers with a sign-in from ten minutes ago instead of a new one.
        fixture.Ship.Claims = c =>
        {
            c["groups"] = new[] { "Rigging-Admins" }; c["acr"] = "mfa"; c["amr"] = new[] { "pwd", "mfa" };
            c["auth_time"] = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 600;
        };
        using (var old = await StepUpAsync(client, session, "guid-stepup-2"))
        {
            // Still signed in, so back to the page rather than to the sign-in page.
            Assert.Equal("/hosts/h1", await NavigationTargetAsync(old));
        }

        Assert.False(stepUp.IsFresh(session));
        await using var scope = fixture.App.Services.CreateAsyncScope();
        var audit = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Audit
            .Where(a => a.Actor == "admin guid-stepup-2").Select(a => a.Action + " " + a.Details).ToListAsync(Ct);
        Assert.Contains("admin.stepup.failed ship: another person signed in", audit);
        Assert.Contains("admin.stepup.failed ship: ID token refused (auth-time)", audit);
    }

    [Fact]
    public async Task A_step_up_started_for_another_session_does_nothing()
    {
        var (client, session) = await SignedInAsync("guid-stepup-3");
        using var _ = client;
        var need = await fixture.App.Services.GetRequiredService<StepUp>().HowAsync(session, "/hosts/h1", Ct);
        using var stranger = fixture.Client();

        using var start = await stranger.GetAsync(new Uri(need.StartUrl!, UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, start.StatusCode);
        Assert.Equal("/hosts/h1", start.Headers.Location!.OriginalString);
    }
}
