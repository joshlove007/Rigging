using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

internal enum SignInResult
{
    /// <summary>Wrong name, password or code, a disabled account, or a code used before. One message for all of them.</summary>
    Failed,

    /// <summary>Too many attempts from this address or for this user name.</summary>
    Limited,

    /// <summary>The password was right; ask for the code.</summary>
    NeedsCode,

    /// <summary>The password was right and the admin has no authenticator yet; set one up.</summary>
    NeedsSetup,

    SignedIn,
}

/// <summary>
/// Signing in: the password, then a TOTP code (or, the first time, setting up the authenticator). Between the two steps
/// a short-lived encrypted cookie remembers who passed the password, so the password is never sent twice or stored.
/// Nothing here logs or audits a password or a code.
/// </summary>
internal sealed class SignInFlow(RiggingDb db, IDataProtectionProvider protection, SignInThrottle throttle)
{
    public const string Issuer = "Rigging";
    public const string TotpPurpose = "Rigging.Auth.TotpSecret";

    private static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan SetupLifetime = TimeSpan.FromMinutes(15);

    /// <summary>An admin who passed the password step, and where to go after the code.</summary>
    public sealed record Pending(Admin Admin, string ReturnUrl);

    private ITimeLimitedDataProtector PendingProtector =>
        protection.CreateProtector("Rigging.Auth.PendingSignIn").ToTimeLimitedDataProtector();

    private IDataProtector TotpProtector => protection.CreateProtector(TotpPurpose);

    private ITimeLimitedDataProtector SetupProtector(int adminId) =>
        protection.CreateProtector("Rigging.Auth.TotpSetup", adminId.ToString(CultureInfo.InvariantCulture)).ToTimeLimitedDataProtector();

    public async Task<SignInResult> CheckPasswordAsync(HttpContext http, string? userName, string? password, string? returnUrl)
    {
        // Look the account up before the throttle decides, for every name, so neither the answer nor the time taken says
        // whether it exists; a name that isn't an account still pays for a full (decoy) password check below.
        var name = AdminNames.Normalize(userName);
        var admin = name is null ? null : await db.Admins.FirstOrDefaultAsync(a => a.UserName == name, http.RequestAborted);
        if (throttle.StartPassword(http, name ?? userName ?? string.Empty, accountExists: admin is not null) is not { } attempt)
        {
            return SignInResult.Limited;
        }

        var passwordOk = admin is null ? AdminPasswords.VerifyDecoy(password) : AdminPasswords.Verify(password, admin.PasswordHash);
        if (admin is null || !passwordOk || admin.Disabled)
        {
            // Only a known admin's name goes in the audit: a typed "name" could be someone's password.
            var details = admin is null ? "unknown user name" : $"admin {admin.UserName}, {(passwordOk ? "account disabled" : "wrong password")}";
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", details);
            await db.SaveChangesAsync(http.RequestAborted);
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        var payload = string.Join('\n', admin.Id.ToString(CultureInfo.InvariantCulture), Stamp(admin), SignInPaths.LocalOrHome(returnUrl));
        AuthCookies.Write(http, AuthCookies.Pending, PendingProtector.Protect(payload, PendingLifetime), DateTimeOffset.UtcNow + PendingLifetime);
        return admin.TotpSecretProtected is null ? SignInResult.NeedsSetup : SignInResult.NeedsCode;
    }

    /// <summary>Who passed the password step in this browser, if it was recently and nothing about the account changed since.</summary>
    public async Task<Pending?> ReadPendingAsync(HttpContext http)
    {
        if (AuthCookies.Read(http.Request, AuthCookies.Pending) is not { Length: > 0 } cookie)
        {
            return null;
        }

        string[] parts;
        try
        {
            parts = PendingProtector.Unprotect(cookie).Split('\n');
        }
        catch (CryptographicException)
        {
            return null;
        }

        if (parts is not [var idText, var stamp, var returnUrl] ||
            !int.TryParse(idText, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
            await db.Admins.FindAsync([id], http.RequestAborted) is not { Disabled: false } admin ||
            Stamp(admin) != stamp)
        {
            return null;
        }

        return new Pending(admin, SignInPaths.LocalOrHome(returnUrl));
    }

    public async Task<SignInResult> VerifyCodeAsync(HttpContext http, Pending pending, string? code)
    {
        var admin = pending.Admin;
        if (throttle.StartCode(admin.UserName) is not { } attempt)
        {
            return SignInResult.Limited;
        }

        byte[]? key;
        try
        {
            key = admin.TotpSecretProtected is { } stored ? Totp.FromBase32(TotpProtector.Unprotect(stored)) : null;
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            // The Data Protection keys were lost or replaced; an admin can reset two-factor with the CLI.
            key = null;
        }

        var step = key is null ? null : Totp.Match(key, code, DateTimeOffset.UtcNow, admin.LastTotpStep);
        // Claim the step in one statement, so the same code can't win twice even when two requests race.
        if (step is null || await db.Admins
                .Where(a => a.Id == admin.Id && (a.LastTotpStep == null || a.LastTotpStep < step))
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.LastTotpStep, step), http.RequestAborted) == 0)
        {
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"admin {admin.UserName}, wrong code");
            await db.SaveChangesAsync(http.RequestAborted);
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        await CompleteAsync(http, pending);
        return SignInResult.SignedIn;
    }

    /// <summary>A new authenticator secret, and the encrypted form the setup page carries until a code confirms it.</summary>
    public string NewSetupKey(Admin admin, out byte[] secret)
    {
        secret = Totp.NewSecret();
        return SetupProtector(admin.Id).Protect(Totp.ToBase32(secret), SetupLifetime);
    }

    /// <summary>The secret inside a setup key, or null when it's expired, tampered with or for another admin.</summary>
    public byte[]? ReadSetupKey(Admin admin, string? setupKey)
    {
        if (string.IsNullOrEmpty(setupKey))
        {
            return null;
        }

        try
        {
            return Totp.FromBase32(SetupProtector(admin.Id).Unprotect(setupKey));
        }
        catch (Exception e) when (e is CryptographicException or FormatException)
        {
            return null;
        }
    }

    public async Task<SignInResult> FinishSetupAsync(HttpContext http, Pending pending, string? setupKey, string? code)
    {
        var admin = pending.Admin;
        if (throttle.StartCode(admin.UserName) is not { } attempt)
        {
            return SignInResult.Limited;
        }

        var secret = ReadSetupKey(admin, setupKey);
        var step = secret is null ? null : Totp.Match(secret, code, DateTimeOffset.UtcNow, null);
        var protectedSecret = secret is null ? null : TotpProtector.Protect(Totp.ToBase32(secret));
        if (step is null || await db.Admins
                .Where(a => a.Id == admin.Id && a.TotpSecretProtected == null)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(a => a.TotpSecretProtected, protectedSecret)
                    .SetProperty(a => a.LastTotpStep, step), http.RequestAborted) == 0)
        {
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"admin {admin.UserName}, wrong code while setting up two-factor");
            await db.SaveChangesAsync(http.RequestAborted);
            return SignInResult.Failed;
        }

        AuditLog.Add(db, http, $"admin {admin.UserName}", "admin.totp.setup");
        attempt.Succeeded();
        await CompleteAsync(http, pending);
        return SignInResult.SignedIn;
    }

    private async Task CompleteAsync(HttpContext http, Pending pending)
    {
        pending.Admin.LastSignInAt = DateTimeOffset.UtcNow;
        AuditLog.Add(db, http, $"admin {pending.Admin.UserName}", "admin.signin");
        await db.SaveChangesAsync(http.RequestAborted);
        await AdminSessions.StartAsync(db, pending.Admin, http);
        AuthCookies.Delete(http, AuthCookies.Pending);
    }

    // Changes when the password or two-factor is reset, which voids a half-finished sign-in.
    private static string Stamp(Admin admin) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(admin.PasswordHash + "\n" + admin.TotpSecretProtected)))[..22];
}
