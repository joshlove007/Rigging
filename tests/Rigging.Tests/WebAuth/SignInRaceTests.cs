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
    public static TheoryData<string> CodeChanges => ["disable", "disable and enable", "reset two-factor", "new password", "nothing"];

    // "reset two-factor" here is a reset before the first setup: the secret is null before and after, only the stamp moves.
    public static TheoryData<string> SetupChanges => ["disable", "reset two-factor", "other setup", "new password", "nothing"];

    [Theory]
    [MemberData(nameof(CodeChanges))]
    public async Task A_change_during_the_code_step_stops_the_sign_in(string change)
    {
        var name = "code-" + change.Replace(' ', '-');
        var (_, secret) = await CreateAdminAsync(factory, name);
        await using var scope = factory.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var admin = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.SingleAsync(a => a.UserName == name, Ct);
        var pending = new SignInFlow.Pending(admin, "/", admin.CredentialStamp, "nonce");

        await ChangeAsync(admin.Id, change);
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        var result = await flow.VerifyCodeAsync(http, pending, CodeNow(secret));

        await AssertOutcomeAsync(admin.Id, change, result, http);
    }

    [Theory]
    [MemberData(nameof(SetupChanges))]
    public async Task A_change_during_setup_stops_the_enrollment(string change)
    {
        var name = "setup-" + change.Replace(' ', '-');
        await CreateAdminAsync(factory, name, withTotp: false);
        var code = await IssueEnrollmentCodeAsync(factory, name);
        await using var scope = factory.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var admin = await scope.ServiceProvider.GetRequiredService<RiggingDb>().Admins.SingleAsync(a => a.UserName == name, Ct);
        var pending = new SignInFlow.Pending(admin, "/", admin.CredentialStamp, "nonce");
        var setupKey = flow.NewSetupKey(pending, EnrollmentCodes.HashTyped(code)!, out var secret);

        await ChangeAsync(admin.Id, change);
        var http = new DefaultHttpContext { RequestServices = scope.ServiceProvider };
        var result = await flow.FinishSetupAsync(http, pending, setupKey, CodeNow(secret));

        await AssertOutcomeAsync(admin.Id, change, result, http);
        var after = await WithDbAsync(factory, db => db.Admins.AsNoTracking().SingleAsync(a => a.Id == admin.Id, Ct));
        if (change == "nothing")
        {
            Assert.NotNull(after.TotpSecretProtected);
            Assert.NotEqual(admin.CredentialStamp, after.CredentialStamp);
        }
        else if (change != "other setup")
        {
            Assert.Null(after.TotpSecretProtected);
        }
    }

    [Fact]
    public async Task A_setup_key_only_opens_for_the_sign_in_it_was_made_for()
    {
        var (admin, _) = await CreateAdminAsync(factory, "setup-key", withTotp: false);
        await using var scope = factory.Services.CreateAsyncScope();
        var flow = scope.ServiceProvider.GetRequiredService<SignInFlow>();
        var pending = new SignInFlow.Pending(admin, "/", admin.CredentialStamp, "first");
        var key = flow.NewSetupKey(pending, "code hash", out var secret);

        Assert.Equal(secret, flow.ReadSetupKey(pending, key)?.Secret);
        Assert.Equal("code hash", flow.ReadSetupKey(pending, key)?.CodeHash);
        Assert.Null(flow.ReadSetupKey(pending with { Nonce = "second" }, key));
        Assert.Null(flow.ReadSetupKey(pending with { Stamp = "another stamp" }, key));
    }

    // What the admin command does for each change, including a new credential stamp.
    private async Task ChangeAsync(int adminId, string change)
    {
        var anotherHash = AdminPasswords.Hash("another long password");
        var stamp = CredentialStamps.New();
        await WithDbAsync(factory, db =>
        {
            var admin = db.Admins.Where(a => a.Id == adminId);
            return change switch
            {
                "disable" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.Disabled, true).SetProperty(a => a.CredentialStamp, stamp), Ct),
                "disable and enable" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.CredentialStamp, stamp), Ct),
                "reset two-factor" => admin.ExecuteUpdateAsync(s => s
                    .SetProperty(a => a.TotpSecretProtected, (string?)null).SetProperty(a => a.LastTotpStep, (long?)null).SetProperty(a => a.CredentialStamp, stamp), Ct),
                "other setup" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.TotpSecretProtected, "someone else's").SetProperty(a => a.CredentialStamp, stamp), Ct),
                "new password" => admin.ExecuteUpdateAsync(s => s.SetProperty(a => a.PasswordHash, anotherHash).SetProperty(a => a.CredentialStamp, stamp), Ct),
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
