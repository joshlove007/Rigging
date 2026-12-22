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
/// That state is bound to the admin's <see cref="Admin.CredentialStamp"/>, which every credential change replaces, and
/// carries a random nonce that ties the authenticator setup to this one sign-in. Nothing here logs or audits a password
/// or a code.
/// </summary>
internal sealed class SignInFlow(RiggingDb db, IDataProtectionProvider protection, SignInThrottle throttle)
{
    public const string Issuer = "Rigging";
    public const string TotpPurpose = "Rigging.Auth.TotpSecret";

    private static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan SetupLifetime = TimeSpan.FromMinutes(15);

    /// <summary>
    /// An admin who passed the password step, where to go after the code, the credential stamp the password was checked
    /// against, and this sign-in's nonce.
    /// </summary>
    public sealed record Pending(Admin Admin, string ReturnUrl, string Stamp, string Nonce)
    {
        // The nonce ties setup keys to this sign-in; it never goes in a log line.
        public override string ToString() => $"Pending {{ Admin = {Admin.UserName}, ReturnUrl = {ReturnUrl} }}";
    }

    private ITimeLimitedDataProtector PendingProtector =>
        protection.CreateProtector("Rigging.Auth.PendingSignIn").ToTimeLimitedDataProtector();

    private IDataProtector TotpProtector => protection.CreateProtector(TotpPurpose);

    // A setup key only opens for the same admin, credential stamp and sign-in (nonce) it was made for.
    private ITimeLimitedDataProtector SetupProtector(Pending pending) =>
        protection.CreateProtector(
                "Rigging.Auth.TotpSetup", pending.Admin.Id.ToString(CultureInfo.InvariantCulture), pending.Stamp, pending.Nonce)
            .ToTimeLimitedDataProtector();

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

        // Exactly one key derivation on every path, with a missing password treated as empty for known and unknown names.
        password ??= string.Empty;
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
        var nonce = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        var payload = string.Join('\n', admin.Id.ToString(CultureInfo.InvariantCulture), admin.CredentialStamp, nonce, SignInPaths.LocalOrHome(returnUrl));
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

        if (parts is not [var idText, var stamp, var nonce, var returnUrl] ||
            !int.TryParse(idText, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
            await db.Admins.FindAsync([id], http.RequestAborted) is not { Disabled: false } admin ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(admin.CredentialStamp), Encoding.UTF8.GetBytes(stamp)))
        {
            return null;
        }

        return new Pending(admin, SignInPaths.LocalOrHome(returnUrl), stamp, nonce);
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
        var stamp = pending.Stamp;
        // Claim the step in one statement, so the same code can't win twice even when two requests race, and only while
        // the admin is enabled and no credential changed since the password was checked.
        if (step is null || !await CompleteAsync(http, pending, null, ct => db.Admins
                .Where(a => a.Id == admin.Id && !a.Disabled && a.CredentialStamp == stamp &&
                            (a.LastTotpStep == null || a.LastTotpStep < step))
                .ExecuteUpdateAsync(s => s.SetProperty(a => a.LastTotpStep, step), ct)))
        {
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"admin {admin.UserName}, wrong code");
            await db.SaveChangesAsync(http.RequestAborted);
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        return SignInResult.SignedIn;
    }

    /// <summary>A new authenticator secret, and the encrypted form the setup page carries until a code confirms it.</summary>
    public string NewSetupKey(Pending pending, out byte[] secret)
    {
        secret = Totp.NewSecret();
        return SetupProtector(pending).Protect(Totp.ToBase32(secret), SetupLifetime);
    }

    /// <summary>
    /// The secret inside a setup key, or null when it's expired, tampered with, or made for another admin, another
    /// credential stamp or another sign-in (a stale tab).
    /// </summary>
    public byte[]? ReadSetupKey(Pending pending, string? setupKey)
    {
        if (string.IsNullOrEmpty(setupKey))
        {
            return null;
        }

        try
        {
            return Totp.FromBase32(SetupProtector(pending).Unprotect(setupKey));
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

        var secret = ReadSetupKey(pending, setupKey);
        var step = secret is null ? null : Totp.Match(secret, code, DateTimeOffset.UtcNow, null);
        var protectedSecret = secret is null ? null : TotpProtector.Protect(Totp.ToBase32(secret));
        var stamp = pending.Stamp;
        var newStamp = CredentialStamps.New();
        // Only while the admin is enabled, no credential changed since the password was checked (a disable or a reset
        // during setup wins, even a reset that found no authenticator), and there's still no authenticator. Setting one
        // up is a credential change itself.
        if (step is null || !await CompleteAsync(http, pending, "admin.totp.setup", ct => db.Admins
                .Where(a => a.Id == admin.Id && !a.Disabled && a.CredentialStamp == stamp && a.TotpSecretProtected == null)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(a => a.TotpSecretProtected, protectedSecret)
                    .SetProperty(a => a.LastTotpStep, step)
                    .SetProperty(a => a.CredentialStamp, newStamp), ct)))
        {
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"admin {admin.UserName}, wrong code while setting up two-factor");
            await db.SaveChangesAsync(http.RequestAborted);
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        return SignInResult.SignedIn;
    }

    /// <summary>
    /// In one transaction: <paramref name="claim"/> (a conditional update that re-checks the admin's state and returns how
    /// many rows it changed), the audit entries and the new session. Nothing is kept, and no cookie is sent, when the
    /// claim changes nothing. The cookie goes out only after the commit.
    /// </summary>
    private async Task<bool> CompleteAsync(HttpContext http, Pending pending, string? extraAction, Func<CancellationToken, Task<int>> claim)
    {
        var ct = http.RequestAborted;
        string token;
        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            if (await claim(ct) == 0)
            {
                return false;
            }

            var actor = $"admin {pending.Admin.UserName}";
            if (extraAction is not null)
            {
                AuditLog.Add(db, http, actor, extraAction);
            }

            pending.Admin.LastSignInAt = DateTimeOffset.UtcNow;
            AuditLog.Add(db, http, actor, "admin.signin");
            token = AdminSessions.Add(db, pending.Admin, http);
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }

        AdminSessions.WriteCookie(http, token);
        AuthCookies.Delete(http, AuthCookies.Pending);
        return true;
    }
}
