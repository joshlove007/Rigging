using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Tests.Recovery;

/// <summary>A session that has just confirmed it's the admin with a two-factor code.</summary>
internal static class StepUpSession
{
    public static async Task<string> StartAsync(EngineHarness h)
    {
        var secret = Totp.NewSecret();
        var session = AdminSessions.HashToken(Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)));
        await AgentTestHost.WithDbAsync(h.App, async db =>
        {
            var protector = h.App.Services.GetRequiredService<IDataProtectionProvider>().CreateProtector(SignInFlow.TotpPurpose);
            var admin = new Admin
            {
                UserName = "export" + Guid.NewGuid().ToString("N")[..8], PasswordHash = "x", CreatedAt = DateTimeOffset.UtcNow,
                CredentialStamp = "stamp", TotpSecretProtected = protector.Protect(Totp.ToBase32(secret)),
            };
            db.Admins.Add(admin);
            await db.SaveChangesAsync(h.Ct);
            var now = DateTimeOffset.UtcNow;
            db.AdminSessions.Add(new AdminSession
            {
                Id = session, AdminId = admin.Id, CreatedAt = now, LastSeenAt = now, ExpiresAt = now + AdminSessions.IdleTimeout,
            });
            return await db.SaveChangesAsync(h.Ct);
        });
        var code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow));
        Assert.True(await h.Get<StepUp>().ConfirmCodeAsync(session, code, ConfirmGroup.Recovery, EngineHarness.Admin.Address, h.Ct));
        return session;
    }
}
