using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>The four results of asking a provider about an admin again (docs/design-signin.md §4; profile 1.1 §2.7).</summary>
internal enum RenewalResult
{
    /// <summary>Same person, still allowed, second factor proven: the deadline moves forward.</summary>
    Renewed,

    /// <summary>Not a "no": this session ends and an interactive sign-in decides. Nothing else changes.</summary>
    SignInAgain,

    /// <summary>The provider couldn't answer: the deadline may be extended once, by the outage grace.</summary>
    Outage,

    /// <summary>A definite "no": every session and API token of the admin ends.</summary>
    EndAccess,
}

/// <summary>A renewal result and why, plus what a renewed OIDC session takes over from the new token.</summary>
internal sealed record RenewalAnswer(
    RenewalResult Result, string Reason, string? ProviderIssuer = null, string? ProviderSid = null, string? IdToken = null)
{
    public override string ToString() => $"RenewalAnswer {{ Result = {Result}, Reason = {Reason} }}";
}

/// <summary>
/// An account check that needs no browser: the LDAP background recheck (R3/R4) and the optional Entra Graph check (R3).
/// It reads the person's state itself, so a state it can't read is <see cref="RenewalResult.SignInAgain"/>, never a "no"
/// and never an outage; only a provider it can't reach is <see cref="RenewalResult.Outage"/>.
/// </summary>
internal interface IAccountCheck
{
    /// <summary>The provider id it answers for (<c>ldap</c>, or an OIDC provider's id).</summary>
    string Provider { get; }

    Task<RenewalAnswer> CheckAsync(AdminLink link, CancellationToken ct);
}

/// <summary>
/// One renewal attempt, as it was when it started: whose deadline, which session (null for a background check), when it
/// started, the deadline and credential stamp it saw, the SSO generation then, and the linked identity it asked about.
/// Applying it later checks that none of that moved.
/// </summary>
internal sealed record RenewalAttempt(
    int AdminId, string? SessionId, DateTimeOffset StartedAt, DateTimeOffset? AuthorizedUntilSeen, string StampSeen, long Generation,
    string Provider, string Issuer, string Subject);

/// <summary>
/// Applies a renewal result (docs/design-signin.md §4). A renewal and the outage extension are compare-and-set writes in
/// one transaction that refuse anything stale: SSO switched, an identity revoked, access taken away after the attempt
/// started, a changed credential stamp, an ended session, or (for the extension) a deadline that moved or a grace
/// already used. End-access always applies.
/// </summary>
internal static class AuthorizationRenewal
{
    public static async Task<bool> ApplyAsync(
        RiggingDb db, SignInSettings settings, IDataProtectionProvider protection, RenewalAttempt attempt, RenewalAnswer answer,
        DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(protection);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(attempt);
        ArgumentNullException.ThrowIfNull(answer);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var admin = await db.Admins.AsNoTracking().FirstOrDefaultAsync(a => a.Id == attempt.AdminId, ct);
        // An answer about an identity no longer linked to this admin (moved with link --replace, or unlinked) applies to
        // nothing, not even a "no": it's about someone else's access now.
        if (admin is null || !await db.AdminLinks.AnyAsync(
                l => l.AdminId == attempt.AdminId && l.Provider == attempt.Provider && l.Issuer == attempt.Issuer && l.Subject == attempt.Subject, ct))
        {
            return false;
        }

        var applied = answer.Result switch
        {
            RenewalResult.Renewed => await RenewAsync(db, settings, protection, attempt, answer, now, ct),
            RenewalResult.Outage => await ExtendAsync(db, settings, attempt, now, ct),
            RenewalResult.SignInAgain => await EndSessionAsync(db, attempt, now, ct),
            _ => await EndAccessAsync(db, attempt.AdminId, now, ct),
        };
        var action = answer.Result switch
        {
            RenewalResult.Renewed => applied ? null : "admin.authorization.expired",
            RenewalResult.Outage => applied ? "admin.authorization.grace" : "admin.authorization.expired",
            RenewalResult.SignInAgain => "admin.authorization.expired",
            _ => "admin.recheck.ended",
        };
        if (action is not null)
        {
            AuditLog.Add(db, AuditLog.System, action, $"admin {admin.UserName}: {answer.Reason}");
            await db.SaveChangesAsync(ct);
        }

        await transaction.CommitAsync(ct);
        return applied;
    }

    private static async Task<bool> StillCurrentAsync(
        RiggingDb db, SignInSettings settings, RenewalAttempt attempt, DateTimeOffset now, CancellationToken ct)
    {
        var links = await db.AdminLinks.AsNoTracking().Where(l => l.AdminId == attempt.AdminId).ToListAsync(ct);
        foreach (var link in links)
        {
            if (!settings.IsEnabled(link.Provider) || !ExternalSignIn.Grants(settings, link) ||
                await ExternalSignIn.RefusalAsync(db, link.Provider, link.Issuer, link.Subject, attempt.StartedAt, attempt.Generation, ct) is not null)
            {
                return false;
            }
        }

        return links.Count > 0 &&
               (attempt.SessionId is null || await db.AdminSessions.AnyAsync(
                   s => s.Id == attempt.SessionId && s.AdminId == attempt.AdminId && s.RevokedAt == null && s.ExpiresAt > now, ct));
    }

    private static async Task<bool> RenewAsync(
        RiggingDb db, SignInSettings settings, IDataProtectionProvider protection, RenewalAttempt attempt, RenewalAnswer answer,
        DateTimeOffset now, CancellationToken ct)
    {
        if (!await StillCurrentAsync(db, settings, attempt, now, ct))
        {
            return false;
        }

        var provider = await db.AdminLinks.Where(l => l.AdminId == attempt.AdminId).Select(l => l.Provider).FirstAsync(ct);
        var until = now + settings.WindowFor(provider);
        var stamp = attempt.StampSeen;
        // The new deadline is one window from when the answer is applied, replacing a grace deadline too, so the time since
        // the last successful check never exceeds one window plus one grace. The other sessions of the same admin, which
        // renew at the same moment, all apply.
        var updated = await db.Admins
            .Where(a => a.Id == attempt.AdminId && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp &&
                        (a.DeauthorizedAt == null || a.DeauthorizedAt <= attempt.StartedAt))
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.AuthorizedUntil, until).SetProperty(a => a.GraceUsedAt, (DateTimeOffset?)null), ct);
        if (updated == 1 && attempt.SessionId is { } sessionId)
        {
            // The new token's session id, issuer and ID token replace the old ones, so the next hint and a back-channel
            // logout match the provider's current session.
            var idToken = answer.IdToken is null ? null : protection.CreateProtector(ExternalSignIn.IdTokenPurpose).Protect(answer.IdToken);
            await db.AdminSessions.Where(s => s.Id == sessionId).ExecuteUpdateAsync(s => s
                .SetProperty(x => x.CheckedAt, now)
                .SetProperty(x => x.ProviderSid, x => answer.ProviderSid ?? x.ProviderSid)
                .SetProperty(x => x.ProviderIssuer, x => answer.ProviderIssuer ?? x.ProviderIssuer)
                .SetProperty(x => x.IdTokenProtected, x => idToken ?? x.IdTokenProtected), ct);
        }

        return updated == 1;
    }

    private static async Task<bool> ExtendAsync(RiggingDb db, SignInSettings settings, RenewalAttempt attempt, DateTimeOffset now, CancellationToken ct)
    {
        // Once, from the old deadline (never from now), only while that's still ahead, and only for an admin still
        // authorized: an end-access, a logout, SSO off or a disable cleared the deadline, so none of them is extended.
        if (attempt.AuthorizedUntilSeen is not { } seen || now >= seen + settings.OutageGrace || !await StillCurrentAsync(db, settings, attempt, now, ct))
        {
            return false;
        }

        var until = seen + settings.OutageGrace;
        var stamp = attempt.StampSeen;
        return await db.Admins
            .Where(a => a.Id == attempt.AdminId && !a.Disabled && a.Status == AdminStatuses.Active && a.CredentialStamp == stamp &&
                        a.AuthorizedUntil == seen && a.GraceUsedAt == null &&
                        (a.DeauthorizedAt == null || a.DeauthorizedAt <= attempt.StartedAt))
            .ExecuteUpdateAsync(s => s.SetProperty(a => a.AuthorizedUntil, until).SetProperty(a => a.GraceUsedAt, now), ct) == 1;
    }

    // The deadline isn't touched: it lapses, and the admin's tokens pause until an interactive sign-in renews it.
    private static async Task<bool> EndSessionAsync(RiggingDb db, RenewalAttempt attempt, DateTimeOffset now, CancellationToken ct) =>
        attempt.SessionId is { } sessionId &&
        await db.AdminSessions.Where(s => s.Id == sessionId && s.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), ct) == 1;

    /// <summary>
    /// The definite "no": every session ends, every API token is revoked (re-enabling the account later never brings
    /// them back), the deadline is cleared and the moment recorded, and the stamp replaced. The caller audits and saves.
    /// </summary>
    internal static async Task<bool> EndAccessAsync(RiggingDb db, int adminId, DateTimeOffset now, CancellationToken ct)
    {
        var stamp = CredentialStamps.New();
        await db.Admins.Where(a => a.Id == adminId).ExecuteUpdateAsync(s => s
            .SetProperty(a => a.AuthorizedUntil, (DateTimeOffset?)null)
            .SetProperty(a => a.DeauthorizedAt, now)
            .SetProperty(a => a.CredentialStamp, stamp), ct);
        await AdminSessions.RevokeAllAsync(db, adminId, ct);
        await db.ApiTokens.Where(t => t.CreatedByAdminId == adminId && t.RevokedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(t => t.RevokedAt, now), ct);
        return true;
    }
}
