using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Playwright;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.GateTests;

/// <summary>
/// Signing in to Rigging with a provider while HomePort's gate stands in front (docs/design-signin.md §7, "The callback,
/// SameSite and the gate"): the provider's answer is a cross-site top-level GET, which the gate must let through, and
/// Rigging answers it with a same-origin page so its Strict session cookie is sent on the next request.
/// </summary>
[Trait("Needs", "Docker")]
public sealed class GateSignInTests(GateEnvironment gate) : IClassFixture<GateEnvironment>
{
    private const string Callback = "/signin/oidc/entra/callback";
    private static readonly string Rigging = "https://" + GateEnvironment.RiggingHost;
    private readonly System.Collections.Concurrent.ConcurrentQueue<string> _trace = new();

    [Fact]
    public Task With_the_host_only_cookie_the_callback_gets_through_the_gate() => RunAsync(async () =>
    {
        await gate.ConfigureAppAsync(hostOnlyCookie: true, publicSignInPath: false);
        var page = await gate.SignedInToHomePortAsync();
        var answers = Record(page);

        await SignInToRiggingAsync(page);

        // Rigging itself answered the callback (its continue page), and the next page had the Strict session cookie.
        Assert.Contains(Snapshot(answers), a => a.Path == Callback && a.Status == 200);
        Assert.Equal(Rigging + "/apps", page.Url);
        Assert.True(await page.GetByLabel("Account").IsVisibleAsync());
        Assert.True(await WithDbAsync(db => db.AdminSessions.AnyAsync(s => s.Method == "oidc:entra" && s.RevokedAt == null)));
        await page.Context.CloseAsync();
    });

    [Fact]
    public Task Without_the_host_only_cookie_the_callback_needs_the_public_rule() => RunAsync(async () =>
    {
        // The shared Organizr cookie isn't counted on a cross-site request, so the gate turns the callback away.
        await gate.ConfigureAppAsync(hostOnlyCookie: false, publicSignInPath: false);
        var page = await gate.SignedInToHomePortAsync();
        var answers = Record(page);
        await page.GotoAsync(Rigging + "/apps");
        await page.WaitForURLAsync(url => url.StartsWith(Rigging + "/signin", StringComparison.Ordinal));
        await page.GetByText("Sign in with Microsoft").ClickAsync();
        await page.WaitForURLAsync(url => !url.StartsWith("https://" + GateEnvironment.IdpHost, StringComparison.Ordinal));
        await page.WaitForLoadStateAsync(LoadState.NetworkIdle);

        var first = Snapshot(answers).First(a => a.Path == Callback);
        Assert.Equal(302, first.Status);
        Assert.StartsWith("https://" + GateEnvironment.HomeHost + "/", first.Location, StringComparison.Ordinal);
        await page.Context.CloseAsync();

        // With the Public /signin/oidc/ rule it reaches Rigging.
        await gate.ConfigureAppAsync(hostOnlyCookie: false, publicSignInPath: true);
        page = await gate.SignedInToHomePortAsync();
        answers = Record(page);

        await SignInToRiggingAsync(page);

        Assert.Equal(200, Snapshot(answers).First(a => a.Path == Callback).Status);
        Assert.Equal(Rigging + "/apps", page.Url);
        await page.Context.CloseAsync();
    });

    [Fact]
    public Task Signing_out_goes_to_the_provider_and_back_through_the_gate() => RunAsync(async () =>
    {
        await gate.ConfigureAppAsync(hostOnlyCookie: true, publicSignInPath: false);
        var page = await gate.SignedInToHomePortAsync();
        Record(page);
        await SignInToRiggingAsync(page);
        var before = gate.Logouts.Count;

        await (await OpenAccountMenuAsync(page)).ClickAsync();
        await page.WaitForURLAsync(Rigging + "/signin");

        Assert.Equal(before + 1, gate.Logouts.Count);
        var logout = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(gate.Logouts.Last());
        Assert.Equal(GateEnvironment.ClientId, logout["client_id"]);
        Assert.False(string.IsNullOrEmpty(logout["id_token_hint"]));
        await page.GotoAsync(Rigging + "/apps");
        Assert.StartsWith(Rigging + "/signin", page.Url, StringComparison.Ordinal);
        await page.Context.CloseAsync();
    });

    [Fact]
    public Task Inside_a_homeport_frame_the_sign_in_page_is_a_notice() => RunAsync(async () =>
    {
        await gate.ConfigureAppAsync(hostOnlyCookie: true, publicSignInPath: false);
        var page = await gate.SignedInToHomePortAsync();
        Record(page);
        // HomePort's own page shows Rigging in a frame, as a tab does. (A page the test made up instead would have no
        // address, and Chrome's local network checks would refuse it a frame of the private rigging.example.test.)
        await page.GotoAsync("https://" + GateEnvironment.HomeHost + "/");
        await page.EvaluateAsync(
            "src => { const frame = document.createElement('iframe'); frame.id = 'tab'; frame.src = src; document.body.append(frame); }",
            Rigging + "/signin?returnUrl=%2Fapps");

        var frame = page.FrameLocator("#tab");
        await frame.GetByText("You're signed out").WaitForAsync();
        Assert.Equal("_blank", await frame.GetByText(FramedSignIn.LinkText).GetAttributeAsync("target"));
        Assert.Equal(0, await frame.Locator("input[type=password]").CountAsync());
        await page.Context.CloseAsync();
    });

    /// <summary>From Rigging's sign-in page through the provider and back to <c>/apps</c>.</summary>
    private static async Task SignInToRiggingAsync(IPage page)
    {
        await page.GotoAsync(Rigging + "/apps");
        await page.WaitForURLAsync(url => url.StartsWith(Rigging + "/signin", StringComparison.Ordinal));
        await page.GetByText("Sign in with Microsoft").ClickAsync();
        await page.WaitForURLAsync(Rigging + "/apps");
    }

    /// <summary>
    /// The account menu's "Sign out" button. The menu only opens once the page is live (its Blazor circuit is up), so a
    /// click on the prerendered button may do nothing yet: try again until the menu shows.
    /// </summary>
    private static async Task<ILocator> OpenAccountMenuAsync(IPage page)
    {
        var signOut = page.GetByRole(AriaRole.Button, new() { Name = "Sign out", Exact = true });
        for (var i = 0; ; i++)
        {
            await page.GetByLabel("Account").ClickAsync();
            try
            {
                await signOut.WaitForAsync(new() { Timeout = 2000 });
                return signOut;
            }
            catch (TimeoutException) when (i < 10)
            {
            }
        }
    }

    private sealed record Answer(string Path, int Status, string? Location);

    // The browser keeps answering while the test looks.
    private static Answer[] Snapshot(List<Answer> answers)
    {
        lock (answers)
        {
            return [.. answers];
        }
    }

    /// <summary>Rigging's answers to the page, and what went wrong in it (for a failure message).</summary>
    private List<Answer> Record(IPage page)
    {
        page.Console += (_, message) => { if (message.Type == "error") { _trace.Enqueue("console: " + message.Text); } };
        page.RequestFailed += (_, request) => _trace.Enqueue("failed: " + request.Url + " " + request.Failure);
        page.FrameNavigated += (_, frame) => _trace.Enqueue("page: " + frame.Url);
        var answers = new List<Answer>();
        page.Response += (_, response) =>
        {
            var url = new Uri(response.Url);
            if (url.Host == GateEnvironment.RiggingHost)
            {
                lock (answers)
                {
                    answers.Add(new Answer(url.AbsolutePath, response.Status, response.Headers.GetValueOrDefault("location")));
                }
            }
        };
        return answers;
    }

    private async Task<T> WithDbAsync<T>(Func<RiggingDb, Task<T>> action)
    {
        await using var scope = gate.RiggingServices.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<RiggingDb>());
    }

    /// <summary>Skips without <c>RIGGING_GATE_TESTS=1</c>; on a failure, adds HomePort's log.</summary>
    private async Task RunAsync(Func<Task> scenario)
    {
        Assert.SkipUnless(GateEnvironment.Enabled, "Set RIGGING_GATE_TESTS=1 to run the gate tests (they need Docker).");
        await gate.StartAsync();
        try
        {
            await scenario();
        }
        catch (Exception e) when (e is not Xunit.Sdk.SkipException)
        {
            throw new InvalidOperationException(
                e.Message + "\n--- In the browser ---\n" + string.Join("\n", _trace.TakeLast(60)) + "\n--- HomePort's log ---\n" + await gate.HomePortLogsAsync(), e);
        }
    }
}
