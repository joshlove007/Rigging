using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

/// <summary>An admin is disabled or their credentials change between checking the code and starting the session.</summary>
public sealed class SignInRaceTests(RiggingFactory factory) : IClassFixture<RiggingFactory>
{
    public static TheoryData<string> Changes => ["disable", "reset two-factor", "new password", "nothing"];

    [Theory]
    [MemberData(nameof(Changes))]
    public async Task A_change_during_the_code_step_stops_the_sign_in(string change)
    {
        var name = "code-" + change.Replace(' ', '-');
        var (_, secret) = await CreateAdminAsync(factory, name);
        await using var scope = factory.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var admin = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.SingleAsync(a => a.UserName == name, Ct);
        var pending = new SignInFlow.Pending(admin, "/");

        await ChangeAsync(admin.Id, change);
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        var result = await flow.VerifyCodeAsync(http, pending, CodeNow(secret));

        await AssertOutcomeAsync(admin.Id, change, result, http);
    }

    [Theory]
    [MemberData(nameof(Changes))]
    public async Task A_change_during_setup_stops_the_enrollment(string change)
    {
        var name = "setup-" + change.Replace(' ', '-');
        await CreateAdminAsync(factory, name, withTotp: false);
        await using var scope = factory.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var admin = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.SingleAsync(a => a.UserName == name, Ct);
        var pending = new SignInFlow.Pending(admin, "/");
        var setupKey = flow.NewSetupKey(admin, out var secret);

        // "reset two-factor" here means another setup finished first.
        await ChangeAsync(admin.Id, change == "reset two-factor" ? "other setup" : change);
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        var result = await flow.FinishSetupAsync(http, pending, setupKey, CodeNow(secret));

        await AssertOutcomeAsync(admin.Id, change, result, http);
        if (change == "disable")
        {
            Assert.Null(await WithDbAsync(factory, db => db.Admins.Where(a => a.Id == admin.Id).Select(a => a.TotpSecretProtected).SingleAsync(Ct)));
        }
    }

    private async Task ChangeAsync(int adminId, string change)
    {
        var anotherHash = AdminPasswords.Hash("another long password");
        await WithDbAsync(factory, db =>
        {
            var admin = db.Admins.Where(a => a.Id == adminId);
            return change switch
            {
                "disable" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.Disabled, true), Ct),
                "reset two-factor" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.TotpSecretProtected, (string?)null).SetProperty(a => a.LastTotpStep, (long?)null), Ct),
                "other setup" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.TotpSecretProtected, "someone else's"), Ct),
                "new password" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.PasswordHash, anotherHash), Ct),
                _ => Task.FromResult(0),
            };
        });
    }

    private async Task AssertOutcomeAsync(int adminId, string change, SignInResult result, HttpContext http)
    {
        var sessions = await WithDbAsync(factory, db => db.AdminSessions.CountAsync(s => s.AdminId == adminId, Ct));
        var cookie = http.Response.Headers.SetCookie.Any(c => c!.StartsWith("rigging=", StringComparison.Ordinal));
        if (change == "nothing")
        {
            Assert.Equal(SignInResult.SignedIn, result);
            Assert.Equal(1, sessions);
            Assert.True(cookie);
        }
        else
        {
            Assert.Equal(SignInResult.Failed, result);
            Assert.Equal(0, sessions);
            Assert.False(cookie);
        }
    }
}
