using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

public sealed partial class SignInTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public async Task Password_then_code_signs_in_with_a_host_only_session_cookie()
    {
        var (_, secret) = await CreateAdminAsync(factory, "alex");
        using var client = Client(factory);
        using var start = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct);
        Assert.Equal("/signin?returnUrl=%2Fsettings", start.Headers.Location?.OriginalString);

        using var password = await PostFormAsync(client, "/signin?returnUrl=%2Fsettings", "signin",
            new() { ["UserName"] = "Alex", ["Password"] = Password });
        Assert.Equal(SignInPaths.Code, password.Headers.Location?.OriginalString);
        using var code = await PostFormAsync(client, SignInPaths.Code, "signin-code", new() { ["Code"] = CodeNow(secret) });

        Assert.Equal(HttpStatusCode.Redirect, code.StatusCode);
        Assert.Equal("/settings", code.Headers.Location?.OriginalString);
        var cookie = Assert.Single(code.Headers.GetValues("Set-Cookie"), c => c.StartsWith("__Host-rigging=", StringComparison.Ordinal));
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", cookie, StringComparison.OrdinalIgnoreCase);

        // Only the token's hash is stored.
        var token = cookie["__Host-rigging=".Length..cookie.IndexOf(';', StringComparison.Ordinal)];
        var session = await WithDbAsync(factory, db => db.AdminSessions.SingleAsync(s => s.Id == AdminSessions.HashToken(token), Ct));
        Assert.NotEqual(token, session.Id);
        using var page = await client.GetAsync(new Uri("/settings", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.True(await WithDbAsync(factory, db => db.Audit.AnyAsync(a => a.Action == "admin.signin" && a.Actor == "admin alex", Ct)));
    }

    [Fact]
    public async Task A_fresh_install_says_how_to_make_the_first_admin_until_there_is_one()
    {
        await using var fresh = new RiggingFactory();
        using var client = Client(fresh);
        Assert.Contains("No admin yet.", await client.GetStringAsync(new Uri(SignInPaths.SignIn, UriKind.Relative), Ct), StringComparison.Ordinal);

        await CreateAdminAsync(fresh, "alex");
        Assert.DoesNotContain("No admin yet.", await client.GetStringAsync(new Uri(SignInPaths.SignIn, UriKind.Relative), Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Wrong_password_and_unknown_user_get_the_same_answer_and_are_audited()
    {
        await CreateAdminAsync(factory, "careful");
        using var client = Client(factory);

        using var wrong = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "careful", ["Password"] = "not the password" });
        using var unknown = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "nobody", ["Password"] = "my secret password" });

        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        Assert.Contains("That didn&#x27;t work.", await wrong.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Contains("That didn&#x27;t work.", await unknown.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        var failures = await WithDbAsync(factory, db => db.Audit.Where(a => a.Action == "admin.signin.failed").Select(a => a.Details).ToListAsync(Ct));
        Assert.Contains("admin careful, wrong password", failures);
        Assert.Contains("unknown user name", failures);
        Assert.DoesNotContain(failures, d => d!.Contains("secret", StringComparison.Ordinal) || d.Contains("nobody", StringComparison.Ordinal));
    }

    [Fact]
    public async Task A_code_works_only_once()
    {
        var (_, secret) = await CreateAdminAsync(factory, "once");
        var code = CodeNow(secret);
        using var first = Client(factory);
        using var second = Client(factory);

        using var signedIn = await SignInAsync(first, "once", secret, code);
        using var replay = await SignInAsync(second, "once", secret, code);

        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        Assert.Equal(HttpStatusCode.OK, replay.StatusCode);
        // Past the password, the code step says which part to check.
        Assert.Contains(SignInMessages.WrongCode, WebUtility.HtmlDecode(await replay.Content.ReadAsStringAsync(Ct)), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Code_page_without_a_password_goes_back_to_sign_in()
    {
        using var client = Client(factory);

        using var response = await client.GetAsync(new Uri(SignInPaths.Code, UriKind.Relative), Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(SignInPaths.SignIn, response.Headers.Location?.OriginalString);
    }

    [Fact]
    public async Task First_sign_in_sets_up_the_authenticator_before_letting_in()
    {
        await CreateAdminAsync(factory, "newbie", withTotp: false);
        var enrollment = await IssueEnrollmentCodeAsync(factory, "newbie");
        using var client = Client(factory);

        using var password = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "newbie", ["Password"] = Password });
        Assert.Equal(SignInPaths.Setup, password.Headers.Location?.OriginalString);
        using var notYet = await client.GetAsync(new Uri("/apps", UriKind.Relative), Ct);
        Assert.Equal(HttpStatusCode.Redirect, notYet.StatusCode);

        // No QR code until the enrollment code an admin handed over is entered (in any case, with or without the dash).
        var codePage = await client.GetStringAsync(new Uri(SignInPaths.Setup, UriKind.Relative), Ct);
        Assert.DoesNotContain("<svg", codePage, StringComparison.Ordinal);
        Assert.DoesNotContain("Finish and sign in", codePage, StringComparison.Ordinal);
        Assert.Contains("admin create", codePage, StringComparison.Ordinal);
        using var badCode = await PostFormAsync(client, SignInPaths.Setup, "signin-enroll", new() { ["EnrollmentCode"] = "AAAAA-AAAAA" }, codePage);
        var badCodePage = await badCode.Content.ReadAsStringAsync(Ct);
        Assert.DoesNotContain("<svg", badCodePage, StringComparison.Ordinal);
        Assert.Contains(SignInMessages.WrongEnrollmentCode, WebUtility.HtmlDecode(badCodePage), StringComparison.Ordinal);
        using var accepted = await PostFormAsync(
            client, SignInPaths.Setup, "signin-enroll", new() { ["EnrollmentCode"] = enrollment.Replace("-", "", StringComparison.Ordinal).ToLowerInvariant() }, codePage);
        var page = await accepted.Content.ReadAsStringAsync(Ct);
        Assert.Contains("<svg", page, StringComparison.Ordinal);
        var secret = Totp.FromBase32(SecretKey().Match(page).Groups[1].Value);
        var wrongCode = Enumerable.Range(0, 10).Select(i => new string((char)('0' + i), 6))
            .First(c => c != CodeNow(secret, -1) && c != CodeNow(secret) && c != CodeNow(secret, 1));
        using var wrong = await PostFormAsync(client, SignInPaths.Setup, "signin-setup", new() { ["Code"] = wrongCode }, page);
        var again = await wrong.Content.ReadAsStringAsync(Ct);
        Assert.Contains(SignInMessages.WrongSetupCode, WebUtility.HtmlDecode(again), StringComparison.Ordinal);
        // The same secret stays on the page after a wrong code.
        Assert.Equal(secret, Totp.FromBase32(SecretKey().Match(again).Groups[1].Value));
        using var done = await PostFormAsync(client, SignInPaths.Setup, "signin-setup", new() { ["Code"] = CodeNow(secret) }, again);

        Assert.Equal(HttpStatusCode.Redirect, done.StatusCode);
        Assert.Equal("/", done.Headers.Location?.OriginalString);
        var admin = await WithDbAsync(factory, db => db.Admins.SingleAsync(a => a.UserName == "newbie", Ct));
        Assert.NotNull(admin.TotpSecretProtected);
        Assert.DoesNotContain(Totp.ToBase32(secret), admin.TotpSecretProtected, StringComparison.Ordinal);
        Assert.NotNull(admin.LastTotpStep);
        // The enrollment code is used up with the setup.
        Assert.Null(admin.EnrollmentCodeHash);
        Assert.Null(admin.EnrollmentCodeExpiresAt);
    }

    [Fact]
    public async Task A_setup_page_from_an_earlier_sign_in_is_refused()
    {
        await CreateAdminAsync(factory, "staletab", withTotp: false);
        var enrollment = await IssueEnrollmentCodeAsync(factory, "staletab");
        using var client = Client(factory);

        using var first = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "staletab", ["Password"] = Password });
        using var opened = await PostFormAsync(client, SignInPaths.Setup, "signin-enroll", new() { ["EnrollmentCode"] = enrollment });
        var oldTab = await opened.Content.ReadAsStringAsync(Ct);
        var oldSecret = Totp.FromBase32(SecretKey().Match(oldTab).Groups[1].Value);

        // A fresh sign-in in the same browser; then the old tab is submitted with a valid code for its own secret.
        using var second = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "staletab", ["Password"] = Password });
        using var stale = await PostFormAsync(client, SignInPaths.Setup, "signin-setup", new() { ["Code"] = CodeNow(oldSecret) }, oldTab);

        Assert.Equal(HttpStatusCode.OK, stale.StatusCode);
        Assert.Contains(SignInMessages.WrongSetupCode, WebUtility.HtmlDecode(await stale.Content.ReadAsStringAsync(Ct)), StringComparison.Ordinal);
        Assert.Null(await WithDbAsync(factory, db => db.Admins.Where(a => a.UserName == "staletab").Select(a => a.TotpSecretProtected).SingleAsync(Ct)));
    }

    [GeneratedRegex("<code class=\"rg-secret\">([A-Z2-7 ]+)</code>")]
    private static partial Regex SecretKey();
}

public sealed class SignInThrottleTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    [Fact]
    public async Task Too_many_failures_from_one_address_for_a_user_name_refuse_even_the_right_password()
    {
        await CreateAdminAsync(factory, "target");
        using var client = Client(factory);
        for (var i = 0; i < 5; i++)
        {
            using var attempt = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "target", ["Password"] = "guess number " + i });
        }

        using var right = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = "target", ["Password"] = Password });

        Assert.Equal(HttpStatusCode.OK, right.StatusCode);
        Assert.Contains("Too many attempts", await right.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_made_up_name_gets_the_same_answers_as_a_real_one()
    {
        await CreateAdminAsync(factory, "realname");
        using var client = Client(factory);

        async Task<List<string>> AnswersAsync(string name)
        {
            var answers = new List<string>();
            for (var i = 0; i < 6; i++)
            {
                answers.Add(await AnswerAsync(client, name, "wrong password " + i));
            }

            return answers;
        }

        var real = await AnswersAsync("realname");
        var madeUp = await AnswersAsync("madeupname");

        Assert.Equal(real, madeUp);
        Assert.Equal(["200 didn't work", "200 didn't work", "200 didn't work", "200 didn't work", "200 didn't work", "200 too many"], real);
    }

    [Fact]
    public async Task A_filled_pair_table_gives_real_and_made_up_names_the_same_answers()
    {
        await CreateAdminAsync(factory, "filledreal");

        // The probe from #15: four failures for a name, then enough other names to fill the (address, name) table and push
        // that entry out, then the name again. A real name used to keep its count there and be refused one try sooner.
        async Task<List<string>> ProbeAsync(string name)
        {
            await using var app = factory.WithWebHostBuilder(b =>
                b.ConfigureTestServices(s => s.AddSingleton(new SignInThrottle(pairCapacity: 2))));
            using var client = app.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
            var answers = new List<string>();
            string[] names = [name, name, name, name, "filler-a", "filler-b", name, name];
            foreach (var tried in names)
            {
                answers.Add(await AnswerAsync(client, tried, "wrong password"));
            }

            return answers;
        }

        var real = await ProbeAsync("filledreal");
        var madeUp = await ProbeAsync("filledghost");

        Assert.Equal(real, madeUp);
        Assert.All(real, answer => Assert.Equal("200 didn't work", answer));
    }

    private static async Task<string> AnswerAsync(HttpClient client, string name, string password)
    {
        using var response = await PostFormAsync(client, SignInPaths.SignIn, "signin", new() { ["UserName"] = name, ["Password"] = password });
        var page = await response.Content.ReadAsStringAsync(Ct);
        return $"{(int)response.StatusCode} {(page.Contains("Too many attempts", StringComparison.Ordinal) ? "too many" : page.Contains("That didn&#x27;t work.", StringComparison.Ordinal) ? "didn't work" : "other")}";
    }
}
