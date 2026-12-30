using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// "Link my account" (HomePort's account linking): a signed-in admin proves an identity at a provider and is linked to it
/// with the same rules as <c>admin link</c>, so from then on they sign in there.
/// </summary>
internal sealed class AccountLinker(RiggingDb db, SignInSettings settings)
{
    public const string Linked = "linked";
    private const string IntentPurpose = "Rigging.Auth.LinkIntent";

    /// <summary>
    /// What the account page puts in its link buttons: the session it was shown to, so another site (a sibling subdomain
    /// included) can't start a link in someone's browser.
    /// </summary>
    public static string Intent(IDataProtectionProvider protection, string sessionId) =>
        protection.CreateProtector(IntentPurpose).ToTimeLimitedDataProtector().Protect(sessionId, TimeSpan.FromHours(1));

    public static bool IntentMatches(IDataProtectionProvider protection, string intent, string? sessionId)
    {
        try
        {
            return sessionId is not null && protection.CreateProtector(IntentPurpose).ToTimeLimitedDataProtector().Unprotect(intent) == sessionId;
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return false;
        }
    }

    /// <summary><see cref="Linked"/>, or why not: <c>off</c>, <c>expired</c>, <c>group</c>, <c>mfa</c> or <c>refused</c>.</summary>
    public async Task<string> LinkAsync(
        string sessionId, SignInProvider provider, string subject, GroupList groups, bool mfaProven, long generation, CancellationToken ct)
    {
        var sso = await SsoSwitch.ReadAsync(db, ct);
        if (sso.Off || sso.Generation != generation)
        {
            return "off";
        }

        if (await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is not { } found)
        {
            return "expired";
        }

        // Never a link that couldn't sign in afterwards: the groups decide when there's a mapping, and 2FA must work.
        if (provider.HasMapping && GroupMapping.Role(provider.GroupMappings, groups) is null)
        {
            return "group";
        }

        var mfa = mfaProven || provider.TwoFactor == TwoFactorRule.TrustProvider;
        if (!mfa && (provider.TwoFactor == TwoFactorRule.Provider || found.Admin.TotpSecretProtected is null))
        {
            return "mfa";
        }

        // Only an admin may bring back a deprovisioned identity, with the admin command.
        if (await db.RevokedIdentities.AnyAsync(
                r => r.Provider == provider.Id && r.Issuer == provider.Issuer && r.Subject == subject && r.Kind == RevocationKinds.Deprovisioned, ct))
        {
            return "refused";
        }

        db.ChangeTracker.Clear();
        var cli = new AdminCli.Session(db, settings, TextWriter.Null, TextWriter.Null, $"admin {found.Admin.UserName}");
        var linked = await cli.LinkAsync(found.Admin.UserName, provider.Id, subject, provider.Issuer, replace: true, allowed: async () =>
        {
            // Checked again inside the link's transaction, so a sign-out, the SSO switch or a deprovisioning wins.
            var now = await SsoSwitch.ReadAsync(db, ct);
            return !now.Off && now.Generation == generation &&
                   await AdminSessions.ValidateAsync(db, sessionId, slide: false, ct) is not null &&
                   !await db.RevokedIdentities.AnyAsync(
                       r => r.Provider == provider.Id && r.Issuer == provider.Issuer && r.Subject == subject && r.Kind == RevocationKinds.Deprovisioned, ct);
        });
        return linked == 0 ? Linked : "refused";
    }
}
