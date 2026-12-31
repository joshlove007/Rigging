using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// What a provider (OIDC in R2, LDAP in R4) proved about a person, for <see cref="ExternalSignIn.CompleteAsync"/>.
/// <paramref name="Provider"/> is the provider's id, or <c>ldap</c>; (<paramref name="Issuer"/>, <paramref name="Subject"/>)
/// is the link key (Entra: the tenant issuer and the object id). <paramref name="StartedAt"/> and
/// <paramref name="Generation"/> are when the attempt started (its <c>state</c> was made) and the SSO generation then.
/// </summary>
internal sealed record ExternalIdentity(
    string Provider,
    string Issuer,
    string Subject,
    string? PreferredUserName,
    GroupList Groups,
    bool MfaProven,
    DateTimeOffset StartedAt,
    long Generation,
    string? ReturnUrl = null,
    string? ProviderSid = null,
    string? IdToken = null,
    Profiles.ProviderProfile? Profile = null,
    bool? Remember = null,
    DateTimeOffset? SecondFactorAt = null)
{
    // The ID token is only a hint for logout and renewal; it never goes in a log line.
    public override string ToString() => $"ExternalIdentity {{ Provider = {Provider}, Issuer = {Issuer}, Subject = {Subject} }}";
}

internal enum ExternalOutcome
{
    /// <summary>Signed in; the session cookie is set.</summary>
    SignedIn,

    /// <summary>Rigging's TOTP comes next (the pending cookie is set): the code, or a first setup with an enrollment code.</summary>
    NeedsCode,
    NeedsSetup,

    /// <summary>The account exists but waits for <c>admin approve</c>.</summary>
    AwaitingApproval,

    /// <summary>Refused; the reason is in the audit trail only.</summary>
    Refused,
}

/// <summary>
/// The end of every external sign-in, shared by OIDC and LDAP (docs/design-signin.md §3 to §5): find the linked admin or
/// make one just in time, decide the role and the second factor, and make the session, in one transaction with every
/// check that can take access away (SSO off and its generation, a revoked identity, a later deauthorization, a disabled
/// or pending account). A first sign-in without provider-proven MFA leaves the account pending until an admin approves
/// it; nothing is enrolled by the person alone.
/// </summary>
internal sealed class ExternalSignIn(
    RiggingDb db, IDataProtectionProvider protection, SignInSettings settings, SignInFlow flow, TimeProvider time,
    Profiles.ProfileSync profiles)
{
    public const string IdTokenPurpose = "Rigging.Auth.ProviderIdToken";

    public async Task<ExternalOutcome> CompleteAsync(HttpContext http, ExternalIdentity person)
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(person);
        var outcome = await SignInAsync(http, person);
        if (outcome != ExternalOutcome.Refused && person.Profile is { } profile)
        {
            await profiles.ApplyAsync(person.Provider, person.Issuer, person.Subject, profile, http.RequestAborted);
        }

        return outcome;
    }

    private async Task<ExternalOutcome> SignInAsync(HttpContext http, ExternalIdentity person)
    {
        var ct = http.RequestAborted;
        var isLdap = person.Provider == AdminOrigins.Ldap;
        var provider = isLdap ? null : settings.Provider(person.Provider);
        if (!settings.IsEnabled(person.Provider))
        {
            return await RefuseAsync(http, person, null, "provider not enabled", null);
        }

        var mapping = settings.MappingFor(person.Provider);
        var rule = isLdap ? TwoFactorRule.ProviderOrTotp : provider!.TwoFactor;
        var mfa = !isLdap && (person.MfaProven || rule == TwoFactorRule.TrustProvider);
        var method = isLdap ? SessionMethods.Ldap : SessionMethods.Oidc(person.Provider);
        var now = time.GetUtcNow();

        Admin admin;
        string? token = null;
        ExternalOutcome outcome;
        await using (var transaction = await db.Database.BeginTransactionAsync(ct))
        {
            if (await RefusalAsync(db, person.Provider, person.Issuer, person.Subject, person.StartedAt, person.Generation, ct) is { } refusal)
            {
                return await RefuseAsync(http, person, null, refusal, transaction);
            }

            // A provider that must prove MFA is refused without it, before any account is made or found.
            if (!mfa && rule == TwoFactorRule.Provider)
            {
                return await RefuseAsync(http, person, null, "the provider didn't prove MFA", transaction);
            }

            var link = await db.AdminLinks.FirstOrDefaultAsync(
                l => l.Provider == person.Provider && l.Issuer == person.Issuer && l.Subject == person.Subject, ct);
            var role = GroupMapping.Role(mapping, person.Groups);
            if (link is not null)
            {
                admin = await db.Admins.FirstAsync(a => a.Id == link.AdminId, ct);
                // With a mapping the groups decide for every link; without one only a link made with the CLI grants Admin.
                var granted = mapping.Count > 0 ? role is not null : link.Grant == LinkGrants.Cli;
                var problem = admin.Disabled ? "account disabled"
                    : admin.DeauthorizedAt > person.StartedAt ? "access taken away after this sign-in started"
                    : !granted ? person.Groups.Incomplete ? "group list incomplete" : "no mapped role"
                    : null;
                if (problem is not null)
                {
                    return await RefuseAsync(http, person, admin, problem, transaction);
                }

                if (admin.Status == AdminStatuses.Pending)
                {
                    await transaction.RollbackAsync(ct);
                    return await PendingAsync(http, admin, person);
                }
            }
            else
            {
                var problem = mapping.Count == 0 ? "not linked (no group mapping, so no new accounts)"
                    : role is null ? person.Groups.Incomplete ? "group list incomplete" : "no mapped role"
                    : null;
                var name = problem is null ? JitName(person.PreferredUserName) : null;
                Admin? existing = null;
                if (problem is null && name is null)
                {
                    problem = "no usable user name";
                }
                else if (problem is null && (existing = await db.Admins.FirstOrDefaultAsync(a => a.UserName == name, ct)) is not null)
                {
                    // HomePort's "link admins": off unless the provider says so, and only once the second step is proven.
                    problem = provider is not { LinkByUserName: true } ? $"user name {name} is taken"
                        // The token's own proof, even under trust-provider: this takes over a password-and-code account.
                        : !person.MfaProven ? $"user name {name} is taken; linking it here needs the provider's proof of MFA (or Link my account)"
                        : existing.Disabled || existing.Status != AdminStatuses.Active || existing.DeauthorizedAt > person.StartedAt ? $"admin {name} can't be linked now"
                        : await db.AdminLinks.AnyAsync(l => l.AdminId == existing.Id, ct) ? $"admin {name} already signs in through a provider"
                        : await AdminAccess.IsLastLocalAdminAsync(db, existing, ct) ? $"admin {name} is the last local admin, so it stays local"
                        : null;
                }
                else if (problem is null && !(isLdap ? settings.Ldap.AutoCreate : provider!.AutoCreate))
                {
                    problem = "not linked, and new accounts aren't created automatically";
                }

                if (problem is not null)
                {
                    return await RefuseAsync(http, person, null, problem, transaction);
                }

                if (existing is not null)
                {
                    admin = existing;
                    admin.PasswordHash = null;
                    admin.Origin = AdminOrigins.Oidc(person.Provider);
                    admin.CredentialStamp = CredentialStamps.New();
                    await AdminSessions.RevokeAllAsync(db, admin.Id, ct);
                    AuditLog.Add(db, http, AuditLog.System, "admin.linked", $"admin {admin.UserName} to {person.Provider} subject {person.Subject} at sign-in");
                }
                else
                {
                    // Active at once only when the provider proved MFA on this very sign-in; otherwise an admin approves.
                    admin = new Admin
                    {
                        UserName = name!,
                        PasswordHash = null,
                        Origin = isLdap ? AdminOrigins.Ldap : AdminOrigins.Oidc(person.Provider),
                        Status = mfa ? AdminStatuses.Active : AdminStatuses.Pending,
                        CreatedAt = now,
                        CredentialStamp = CredentialStamps.New(),
                    };
                    db.Admins.Add(admin);
                    await db.SaveChangesAsync(ct);
                    AuditLog.Add(db, http, AuditLog.System, "admin.jit-created",
                        $"admin {admin.UserName} from {person.Provider} ({admin.Status})");
                }

                link = new AdminLink
                {
                    AdminId = admin.Id,
                    Provider = person.Provider,
                    Issuer = person.Issuer,
                    Subject = person.Subject,
                    Grant = LinkGrants.Jit,
                    CreatedAt = now,
                };
                db.AdminLinks.Add(link);
                await db.SaveChangesAsync(ct);
                if (!mfa)
                {
                    await transaction.CommitAsync(ct);
                    return await PendingAsync(http, admin, person);
                }
            }

            link.LastUsedAt = now;
            if (!mfa)
            {
                // Rigging's TOTP comes next; the deadline is set only once that step finishes, after the same checks again.
                await db.SaveChangesAsync(ct);
                await transaction.CommitAsync(ct);
                var providerSession = new SignInFlow.ProviderSession(person.Issuer, person.ProviderSid, ProtectIdToken(person.IdToken));
                outcome = flow.StartSecondFactor(
                    http, admin, person.ReturnUrl, method, person.StartedAt, person.Generation, settings.PolicyFor(person.Provider), providerSession, person.Remember) == SignInResult.NeedsSetup
                    ? ExternalOutcome.NeedsSetup
                    : ExternalOutcome.NeedsCode;
                return outcome;
            }

            admin.AuthorizedUntil = now + settings.WindowFor(person.Provider);
            admin.GraceUsedAt = null;
            admin.LastSignInAt = now;
            token = AdminSessions.Add(db, admin, http, method, SecondFactors.Provider);
            var session = db.AdminSessions.Local.First(s => s.Id == AdminSessions.HashToken(token));
            session.ProviderIssuer = person.Issuer;
            session.ProviderSid = person.ProviderSid;
            session.IdTokenProtected = ProtectIdToken(person.IdToken);
            session.CheckedAt = now;
            // A second factor entered at the provider starts the "Confirm it's you" window, from when it was entered.
            session.ConfirmedAt = person.SecondFactorAt;
            AuditLog.Add(db, http, $"admin {admin.UserName}", "admin.signin", $"{method}, second factor from the provider");
            await db.SaveChangesAsync(ct);
            await transaction.CommitAsync(ct);
            outcome = ExternalOutcome.SignedIn;
        }

        AdminSessions.WriteCookie(http, token);
        AuthCookies.Delete(http, AuthCookies.Pending);
        return outcome;
    }

    /// <summary>
    /// Why an attempt that started at <paramref name="startedAt"/> under SSO generation <paramref name="generation"/> may
    /// not finish for this identity, or null when it may: SSO is off or was switched since, the identity was deprovisioned,
    /// or a back-channel logout for it came after the attempt started. Call it inside the transaction that makes the session.
    /// </summary>
    internal static async Task<string?> RefusalAsync(
        RiggingDb db, string provider, string issuer, string subject, DateTimeOffset startedAt, long generation, CancellationToken ct)
    {
        var sso = await SsoSwitch.ReadAsync(db, ct);
        if (sso.Off)
        {
            return "external sign-in is switched off";
        }

        if (sso.Generation != generation)
        {
            return "external sign-in was switched off and on since this sign-in started";
        }

        var revoked = await db.RevokedIdentities.AsNoTracking()
            .FirstOrDefaultAsync(r => r.Provider == provider && r.Issuer == issuer && r.Subject == subject, ct);
        return revoked switch
        {
            { Kind: RevocationKinds.Deprovisioned } => "this identity was deprovisioned; an admin must link it again",
            { } logout when logout.RevokedAt > startedAt => "signed out at the provider after this sign-in started",
            _ => null,
        };
    }

    /// <summary>
    /// For an external sign-in that finished with Rigging's TOTP: the same checks as <see cref="RefusalAsync"/> for each
    /// of the admin's links, the provider still on with the same sign-in policy (mapping and MFA rule) as when the attempt
    /// started (the pending cookie survives a restart that changes them), and no deauthorization since; then the new
    /// deadline, written only if all of that still holds. Runs inside the caller's transaction. False when refused.
    /// </summary>
    internal static async Task<bool> AuthorizeAsync(
        RiggingDb db, SignInSettings settings, int adminId, DateTimeOffset startedAt, long generation, string policy, DateTimeOffset now,
        CancellationToken ct)
    {
        var links = await db.AdminLinks.AsNoTracking().Where(l => l.AdminId == adminId).ToListAsync(ct);
        if (links.Count == 0)
        {
            return false;
        }

        foreach (var link in links)
        {
            // The provider may have been switched off in the settings since the first step (the pending cookie survives a restart).
            // So may its mapping: without one, only a link made with the CLI grants anything.
            if (!settings.IsEnabled(link.Provider) || !Grants(settings, link) || settings.PolicyFor(link.Provider) != policy ||
                await RefusalAsync(db, link.Provider, link.Issuer, link.Subject, startedAt, generation, ct) is not null)
            {
                return false;
            }
        }

        var until = now + settings.WindowFor(links[0].Provider);
        return await db.Admins
            .Where(a => a.Id == adminId && !a.Disabled && a.Status == AdminStatuses.Active &&
                        (a.DeauthorizedAt == null || a.DeauthorizedAt <= startedAt))
            .ExecuteUpdateAsync(s => s
                .SetProperty(a => a.AuthorizedUntil, until)
                .SetProperty(a => a.GraceUsedAt, (DateTimeOffset?)null), ct) == 1;
    }

    /// <summary>Whether a link can grant access under today's settings: with no mapping, only a <c>cli</c> link can.</summary>
    internal static bool Grants(SignInSettings settings, AdminLink link) =>
        settings.MappingFor(link.Provider).Count > 0 || link.Grant == LinkGrants.Cli;

    private string? ProtectIdToken(string? idToken) => idToken is null ? null : protection.CreateProtector(IdTokenPurpose).Protect(idToken);

    /// <summary>A user name from <c>preferred_username</c> (the part before any <c>@</c>), lower-cased and made valid, or null.</summary>
    internal static string? JitName(string? preferred)
    {
        if (string.IsNullOrWhiteSpace(preferred))
        {
            return null;
        }

        var local = preferred.Split('@')[0].Trim().ToLowerInvariant();
        var cleaned = new string([.. local.Select(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '.' or '_' or '-' ? c : '-')]);
        cleaned = cleaned.Trim('-', '.', '_');
        return AdminNames.Normalize(cleaned.Length > AdminNames.MaxLength ? cleaned[..AdminNames.MaxLength] : cleaned);
    }

    private async Task<ExternalOutcome> PendingAsync(HttpContext http, Admin admin, ExternalIdentity person)
    {
        db.ChangeTracker.Clear();
        AuditLog.Add(db, http, "anonymous", "admin.signin.refused", $"admin {admin.UserName} from {person.Provider}: waiting for approval");
        await db.SaveChangesAsync(http.RequestAborted);
        return ExternalOutcome.AwaitingApproval;
    }

    private async Task<ExternalOutcome> RefuseAsync(
        HttpContext http, ExternalIdentity person, Admin? admin, string reason, Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction? transaction)
    {
        if (transaction is not null)
        {
            await transaction.RollbackAsync(http.RequestAborted);
        }

        // Only ids and names Rigging already knows go in the audit; never a token or a claim's free text.
        var who = admin is null ? $"{person.Provider} subject {person.Subject}" : $"admin {admin.UserName} from {person.Provider}";
        db.ChangeTracker.Clear();
        AuditLog.Add(db, http, "anonymous", "admin.signin.refused", $"{who}: {reason}");
        await db.SaveChangesAsync(http.RequestAborted);
        return ExternalOutcome.Refused;
    }
}
