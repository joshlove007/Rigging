using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Contracts.Mail;
using static Rigging.Tests.WebAuth.WebAuthSupport;

namespace Rigging.Tests.WebAuth;

/// <summary>Recovery codes, remember me, registration and the password reset link for local admins.</summary>
public sealed class LocalAccountTests
{
    [Fact]
    public async Task A_recovery_code_signs_in_once_and_remember_me_off_keeps_only_a_browser_session()
    {
        await using var factory = new RiggingFactory();
        var (admin, _) = await CreateAdminAsync(factory, "alex");
        var codes = Totp.NewRecoveryCodes();
        await WithDbAsync(factory, db => db.Admins.ExecuteUpdateAsync(s => s.SetProperty(a => a.RecoveryCodes, Totp.HashRecoveryCodes(codes)), Ct));

        using (var client = Client(factory))
        {
            using var password = await PostFormAsync(client, "/signin", "signin", new() { ["UserName"] = "alex", ["Password"] = Password });
            using var code = await PostFormAsync(client, "/signin/code", "signin-code", new() { ["Code"] = codes[0] });
            Assert.Equal(HttpStatusCode.Redirect, code.StatusCode);
            var cookie = code.Headers.GetValues("Set-Cookie").Single(c => c.StartsWith("__Host-rigging=", StringComparison.Ordinal));
            Assert.DoesNotContain("expires", cookie, StringComparison.OrdinalIgnoreCase);
        }

        using var again = Client(factory);
        using var secondPassword = await PostFormAsync(again, "/signin", "signin", new() { ["UserName"] = "alex", ["Password"] = Password, ["Remember"] = "true" });
        using var reused = await PostFormAsync(again, "/signin/code", "signin-code", new() { ["Code"] = codes[0] });
        Assert.Equal(HttpStatusCode.OK, reused.StatusCode);
        using var fresh = await PostFormAsync(again, "/signin/code", "signin-code", new() { ["Code"] = codes[1] });
        Assert.Equal(HttpStatusCode.Redirect, fresh.StatusCode);
        var remembered = await WithDbAsync(factory, db => db.AdminSessions.Where(s => s.AdminId == admin.Id && s.RememberDays != null).SingleAsync(Ct));
        Assert.Equal(7, remembered.RememberDays);
        Assert.Equal(8, (await WithDbAsync(factory, db => db.Admins.SingleAsync(Ct))).RecoveryCodes!.Split(' ').Length);
    }

    [Fact]
    public async Task Registration_makes_a_pending_account_only_with_the_registration_password()
    {
        await using var factory = new RiggingFactory();
        using var client = Client(factory);
        var store = factory.Services.GetRequiredService<LocalSignInStore>();
        Assert.Null(await store.SaveAsync(store.Current with { Registration = true }, "the registration password", null, false, "admin test", null, Ct));

        using (var wrong = await PostFormAsync(client, "/signin/register", "register", new()
               { ["UserName"] = "newbie", ["Password"] = Password, ["RegistrationPassword"] = "guess" }))
        {
            Assert.Contains("registration password is wrong", await wrong.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        }

        using var made = await PostFormAsync(client, "/signin/register", "register", new()
        { ["UserName"] = "newbie", ["Password"] = Password, ["RegistrationPassword"] = "the registration password" });

        var admin = await WithDbAsync(factory, db => db.Admins.SingleAsync(Ct));
        Assert.Equal(("newbie", AdminStatuses.Pending), (admin.UserName, admin.Status));
    }

    [Fact]
    public async Task A_reset_link_changes_a_local_password_once()
    {
        await using var factory = new RiggingFactory();
        using var client = Client(factory);
        var (admin, _) = await CreateAdminAsync(factory, "alex");
        var store = factory.Services.GetRequiredService<LocalSignInStore>();
        Assert.Null(await store.SaveAsync(
            store.Current with { Recovery = true, MailHost = "mail.example.com", MailFrom = "rigging@example.com", MailSecurity = MailSettings.SecurityTls },
            null, null, publicUrlHttps: true, "admin test", null, Ct));
        // The link as emailed: the admin id and the credential stamp it was made for.
        var token = Microsoft.AspNetCore.DataProtection.DataProtectionCommonExtensions
            .CreateProtector(factory.Services.GetRequiredService<Microsoft.AspNetCore.DataProtection.IDataProtectionProvider>(), "Rigging.Auth.PasswordReset");
        var link = Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.Protect(
            Microsoft.AspNetCore.DataProtection.DataProtectionAdvancedExtensions.ToTimeLimitedDataProtector(token), $"{admin.Id}\n{admin.CredentialStamp}", TimeSpan.FromMinutes(30));
        var recovery = factory.Services.GetRequiredService<PasswordRecovery>();

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        Assert.True(await recovery.ResetAsync(db, link, "a brand new password", null, Ct));
        Assert.False(await recovery.ResetAsync(db, link, "another password entirely", null, Ct));
        var after = await WithDbAsync(factory, d => d.Admins.SingleAsync(Ct));
        Assert.True(AdminPasswords.Verify("a brand new password", after.PasswordHash));
    }
}
