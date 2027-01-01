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

    /// <summary>The password was right and the admin has no authenticator yet; set one up (with an enrollment code).</summary>
    NeedsSetup,

    SignedIn,
}

/// <summary>The enrollment code step before an authenticator setup.</summary>
internal enum EnrollmentCheck
{
    Accepted,
    Failed,
    Limited,
}

/// <summary>
/// Signing in: the password, then a TOTP code (or, the first time, setting up the authenticator). Between the two steps
/// a short-lived encrypted cookie remembers who passed the password, so the password is never sent twice or stored.
/// That state is bound to the admin's <see cref="Admin.CredentialStamp"/>, which every credential change replaces, and
/// carries a random nonce that ties the authenticator setup to this one sign-in. A first setup needs the admin's
/// one-time enrollment code (<see cref="EnrollmentCodes"/>). The same code step finishes an external sign-in that needs
/// Rigging's TOTP (<see cref="ExternalSignIn"/>); then the pending state also carries the sign-in method, when the
/// attempt started and the SSO generation, which are checked again when the session is made. The local (break-glass)
/// admin signs in only from <c>LocalNetworks</c>. Nothing here logs or audits a password or a code.
/// </summary>
internal sealed class SignInFlow(
    RiggingDb db, IDataProtectionProvider protection, SignInThrottle throttle, SignInSettings settings, TimeProvider time,
    ProviderSessionStash providerSessions, LocalSignInStore local)
{
    public const string Issuer = "Rigging";
    public const string TotpPurpose = "Rigging.Auth.TotpSecret";

    // The audit detail of a sign-in with a password and Rigging's own code, noting whether single sign-on or the
    // directory was on at the time.
    public const string PasswordSignIn = "password";
    public const string PasswordBesideSignOn = "password, single sign-on is on";

    private static readonly TimeSpan PendingLifetime = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan SetupLifetime = TimeSpan.FromMinutes(15);

    /// <summary>
    /// An admin who passed the first step, where to go after the code, the credential stamp the first step was checked
    /// against, this sign-in's nonce, how it signed in (<see cref="SessionMethods"/>), and for an external sign-in when the
    /// attempt started, the SSO generation it started under, and the provider's sign-in policy then
    /// (<see cref="SignInSettings.PolicyFor"/>).
    /// </summary>
    public sealed record Pending(
        Admin Admin, string ReturnUrl, string Stamp, string Nonce, string Method = SessionMethods.Password,
        DateTimeOffset StartedAt = default, long Generation = 0, string Policy = "", bool? Remember = null)
    {
        // The nonce ties setup keys to this sign-in; it never goes in a log line.
        public override string ToString() => $"Pending {{ Admin = {Admin.UserName}, ReturnUrl = {ReturnUrl}, Method = {Method} }}";
    }

    /// <summary>An external sign-in's provider session, kept for the session made after the TOTP step.</summary>
    public sealed record ProviderSession(string Issuer, string? Sid, string? IdTokenProtected)
    {
        public override string ToString() => $"ProviderSession {{ Issuer = {Issuer} }}";
    }

    /// <summary>What a setup key carries: the new secret and the enrollment code it was opened with.</summary>
    public sealed record SetupKey(byte[] Secret, string CodeHash);

    private ITimeLimitedDataProtector PendingProtector =>
        protection.CreateProtector("Rigging.Auth.PendingSignIn").ToTimeLimitedDataProtector();

    private IDataProtector TotpProtector => protection.CreateProtector(TotpPurpose);

    // A setup key only opens for the same admin, credential stamp and sign-in (nonce) it was made for.
    private ITimeLimitedDataProtector SetupProtector(Pending pending) =>
        protection.CreateProtector(
                "Rigging.Auth.TotpSetup", pending.Admin.Id.ToString(CultureInfo.InvariantCulture), pending.Stamp, pending.Nonce)
            .ToTimeLimitedDataProtector();

    /// <param name="remember">A password sign-in's "remember me": false keeps the cookie only until the browser closes.</param>
    public async Task<SignInResult> CheckPasswordAsync(HttpContext http, string? userName, string? password, string? returnUrl, bool? remember = null)
    {
        // An empty password is refused before anything else, for every name: no lookup, no key derivation, no throttle.
        if (string.IsNullOrEmpty(password))
        {
            return SignInResult.Failed;
        }

        // Look the account up for every name, so the time taken doesn't depend on whether it exists; a name that isn't an
        // account still pays for a full (decoy) password check below. The throttle isn't told which it is.
        var name = AdminNames.Normalize(userName);
        var admin = name is null ? null : await db.Admins.FirstOrDefaultAsync(a => a.UserName == name, http.RequestAborted);
        if (throttle.StartPassword(http, name ?? userName ?? string.Empty) is not { } attempt)
        {
            return SignInResult.Limited;
        }

        // Exactly one key derivation on every path. Only a local admin has a password; from outside the local networks
        // its password isn't even checked (a decoy derivation instead), so nothing there can confirm it.
        var outside = admin?.PasswordHash is not null && !LocalAccess.Allows(http, settings);
        var passwordOk = admin is null || outside ? AdminPasswords.VerifyDecoy(password) : AdminPasswords.Verify(password, admin.PasswordHash);
        if (admin is null || outside || !passwordOk || admin.Disabled || admin.Status != AdminStatuses.Active)
        {
            // Only a known admin's name goes in the audit: a typed "name" could be someone's password.
            var details = admin is null ? "unknown user name"
                : outside ? $"admin {admin.UserName}, local account sign-in from outside the local networks"
                : $"admin {admin.UserName}, {(passwordOk ? "account disabled" : "wrong password")}";
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", details);
            await db.SaveChangesAsync(http.RequestAborted);
            return SignInResult.Failed;
        }

        attempt.Succeeded();
        return StartSecondFactor(http, admin, returnUrl, SessionMethods.Password, default, 0, string.Empty, remember: remember);
    }

    /// <summary>
    /// Remembers, in the short-lived pending cookie, that <paramref name="admin"/> passed the first step, and says which
    /// second step comes next: the code, or (with no authenticator yet) the setup.
    /// </summary>
    internal SignInResult StartSecondFactor(
        HttpContext http, Admin admin, string? returnUrl, string method, DateTimeOffset startedAt, long generation, string policy,
        ProviderSession? providerSession = null, bool? remember = null)
    {
        var nonce = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(16));
        if (providerSession is not null)
        {
            providerSessions.Put(nonce, providerSession);
        }

        var payload = string.Join('\n',
            admin.Id.ToString(CultureInfo.InvariantCulture), admin.CredentialStamp, nonce, SignInPaths.LocalOrHome(returnUrl), method,
            startedAt.UtcTicks.ToString(CultureInfo.InvariantCulture), generation.ToString(CultureInfo.InvariantCulture), policy,
            remember?.ToString() ?? string.Empty);
        AuthCookies.Write(http, AuthCookies.Pending, PendingProtector.Protect(payload, PendingLifetime), time.GetUtcNow() + PendingLifetime);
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

        if (parts is not [var idText, var stamp, var nonce, var returnUrl, var method, var startedText, var generationText, var policy, var rememberText] ||
            !int.TryParse(idText, NumberStyles.None, CultureInfo.InvariantCulture, out var id) ||
            !long.TryParse(startedText, NumberStyles.None, CultureInfo.InvariantCulture, out var startedTicks) ||
            !long.TryParse(generationText, NumberStyles.None, CultureInfo.InvariantCulture, out var generation) ||
            await db.Admins.FindAsync([id], http.RequestAborted) is not { Disabled: false, Status: AdminStatuses.Active } admin ||
            !CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(admin.CredentialStamp), Encoding.UTF8.GetBytes(stamp)) ||
            !MayContinueFrom(http, method))
        {
            return null;
        }

        return new Pending(
            admin, SignInPaths.LocalOrHome(returnUrl), stamp, nonce, method, new DateTimeOffset(startedTicks, TimeSpan.Zero), generation, policy,
            bool.TryParse(rememberText, out var remember) ? remember : null);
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
        var recovery = admin.RecoveryCodes;
        // Claim the step in one statement, so the same code can't win twice even when two requests race, and only while
        // the admin is enabled and no credential changed since the password was checked.
        if (step is null && Totp.UseRecoveryCode(recovery, code) is { } remaining)
        {
            // A recovery code works once, the same way.
            if (await CompleteAsync(http, pending, "admin.totp.recovery-code", ct => db.Admins
                    .Where(a => a.Id == admin.Id && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp && a.RecoveryCodes == recovery)
                    .ExecuteUpdateAsync(s => s.SetProperty(a => a.RecoveryCodes, remaining), ct)))
            {
                attempt.Succeeded();
                return SignInResult.SignedIn;
            }
        }

        if (step is null || !await CompleteAsync(http, pending, null, ct => db.Admins
                .Where(a => a.Id == admin.Id && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp &&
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

    // A break-glass (password) sign-in only goes on from the local networks, at every step, not just the password one.
    private bool MayContinueFrom(HttpContext http, string method) =>
        method != SessionMethods.Password || LocalAccess.Allows(http, settings);

    /// <summary>
    /// Checks the enrollment code typed before a first setup against the stored hash and expiry. A wrong code counts
    /// against the code budget. On success, returns the stored form for <see cref="NewSetupKey"/>; the code is only used
    /// up (cleared) when the setup finishes.
    /// </summary>
    public async Task<(EnrollmentCheck Result, string? CodeHash)> CheckEnrollmentCodeAsync(HttpContext http, Pending pending, string? typed)
    {
        var admin = pending.Admin;
        if (!MayContinueFrom(http, pending.Method))
        {
            return (EnrollmentCheck.Failed, null);
        }

        if (throttle.StartCode(admin.UserName) is not { } attempt)
        {
            return (EnrollmentCheck.Limited, null);
        }

        var hash = EnrollmentCodes.HashTyped(typed);
        var current = await db.Admins.AsNoTracking().Where(a => a.Id == admin.Id)
            .Select(a => new { a.EnrollmentCodeHash, a.EnrollmentCodeExpiresAt }).FirstOrDefaultAsync(http.RequestAborted);
        if (hash is null || current?.EnrollmentCodeHash is not { } stored || current.EnrollmentCodeExpiresAt <= time.GetUtcNow() ||
            !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(stored), Encoding.ASCII.GetBytes(hash)))
        {
            AuditLog.Add(db, http, "anonymous", "admin.signin.failed", $"admin {admin.UserName}, wrong or expired enrollment code");
            await db.SaveChangesAsync(http.RequestAborted);
            return (EnrollmentCheck.Failed, null);
        }

        attempt.Succeeded();
        return (EnrollmentCheck.Accepted, hash);
    }

    /// <summary>
    /// A new authenticator secret, and the encrypted form the setup page carries until a code confirms it, bound to the
    /// enrollment code that opened it.
    /// </summary>
    public string NewSetupKey(Pending pending, string codeHash, out byte[] secret)
    {
        secret = Totp.NewSecret();
        return SetupProtector(pending).Protect(Totp.ToBase32(secret) + "\n" + codeHash, SetupLifetime);
    }

    /// <summary>
    /// What's inside a setup key, or null when it's expired, tampered with, or made for another admin, another
    /// credential stamp or another sign-in (a stale tab).
    /// </summary>
    public SetupKey? ReadSetupKey(Pending pending, string? setupKey)
    {
        if (string.IsNullOrEmpty(setupKey))
        {
            return null;
        }

        try
        {
            return SetupProtector(pending).Unprotect(setupKey).Split('\n') is [var secret, var codeHash]
                ? new SetupKey(Totp.FromBase32(secret), codeHash)
                : null;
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

        var key = ReadSetupKey(pending, setupKey);
        var now = time.GetUtcNow();
        var step = key is null ? null : Totp.Match(key.Secret, code, now, null);
        var protectedSecret = key is null ? null : TotpProtector.Protect(Totp.ToBase32(key.Secret));
        var codeHash = key?.CodeHash;
        var stamp = pending.Stamp;
        var newStamp = CredentialStamps.New();
        // Only while the admin is enabled, no credential changed since the first step (a disable or a reset during setup
        // wins, even a reset that found no authenticator), there's still no authenticator, and the enrollment code that
        // opened this setup is still the admin's and unexpired: using it clears it, so it works once, and a code reissued
        // meanwhile stops this setup. Setting up an authenticator is a credential change itself.
        if (step is null || !await CompleteAsync(http, pending, "admin.totp.setup", ct => db.Admins
                .Where(a => a.Id == admin.Id && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp &&
                            a.TotpSecretProtected == null && a.EnrollmentCodeHash == codeHash && a.EnrollmentCodeExpiresAt > now)
                .ExecuteUpdateAsync(s => s
                    .SetProperty(a => a.TotpSecretProtected, protectedSecret)
                    .SetProperty(a => a.LastTotpStep, step)
                    .SetProperty(a => a.EnrollmentCodeHash, (string?)null)
                    .SetProperty(a => a.EnrollmentCodeExpiresAt, (DateTimeOffset?)null)
                    .SetProperty(a => a.CredentialStamp, newStamp)
                    .SetProperty(a => a.RecoveryCodes, (string?)null), ct)))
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
    /// many rows it changed), for an external sign-in the authorization checks and its new deadline
    /// (<see cref="ExternalSignIn.AuthorizeAsync"/>), the audit entries and the new session. Nothing is kept, and no cookie
    /// is sent, when the claim changes nothing or the authorization is refused. The cookie goes out only after the commit.
    /// </summary>
    private async Task<bool> CompleteAsync(HttpContext http, Pending pending, string? extraAction, Func<CancellationToken, Task<int>> claim)
    {
        var ct = http.RequestAborted;
        string token;
        if (!MayContinueFrom(http, pending.Method))
        {
            return false;
        }

        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            if (await claim(ct) == 0)
            {
                return false;
            }

            if (pending.Method != SessionMethods.Password &&
                !await ExternalSignIn.AuthorizeAsync(
                    db, settings, pending.Admin.Id, pending.StartedAt, pending.Generation, pending.Policy, time.GetUtcNow(), ct))
            {
                return false;
            }

            var actor = $"admin {pending.Admin.UserName}";
            if (extraAction is not null)
            {
                AuditLog.Add(db, http, actor, extraAction);
            }

            pending.Admin.LastSignInAt = time.GetUtcNow();
            AuditLog.Add(db, http, actor, "admin.signin", pending.Method != SessionMethods.Password ? $"{pending.Method}, Rigging's two-factor code"
                : settings.Ldap.Enabled || settings.Providers.Values.Any(p => p.Enabled) ? PasswordBesideSignOn : PasswordSignIn);
            int? days = pending.Remember == true ? local.Current.RememberMeDays : null;
            token = AdminSessions.Add(db, pending.Admin, http, pending.Method, SecondFactors.Totp, days);
            // A code was entered just now: that starts the "Confirm it's you" window.
            db.AdminSessions.Local.First(s => s.Id == AdminSessions.HashToken(token)).ConfirmedAt = time.GetUtcNow();
            if (pending.Method != SessionMethods.Password && providerSessions.Get(pending.Nonce) is { } provider)
            {
                var session = db.AdminSessions.Local.First(s => s.Id == AdminSessions.HashToken(token));
                session.ProviderIssuer = provider.Issuer;
                session.ProviderSid = provider.Sid;
                session.IdTokenProtected = provider.IdTokenProtected;
                session.CheckedAt = time.GetUtcNow();
            }

            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
        }

        providerSessions.Remove(pending.Nonce);
        AdminSessions.WriteCookie(http, token, pending.Remember == true ? local.Current.RememberMeDays : null, persistent: pending.Remember != false);
        AuthCookies.Delete(http, AuthCookies.Pending);
        return true;
    }
}
