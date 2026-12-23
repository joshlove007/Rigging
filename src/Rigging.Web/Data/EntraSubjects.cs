using Microsoft.EntityFrameworkCore;
using Rigging.Web.Auth;

namespace Rigging.Web.Data;

/// <summary>
/// Finishes what the NormalizeEntraSubjects migration starts. The migration brings the object id spellings SQL can read
/// (dashed, without dashes, in braces or parentheses) into sign-in's form; any other spelling .NET reads as a GUID (the
/// <c>{0x...}</c> form, say), which R1's <c>admin link</c> also stored as typed, is brought into it here, as is a tenant
/// in the issuer typed without dashes or in braces, with the same rules: one row per identity, a link already in
/// sign-in's form wins, the strongest and latest revocation stays, and an admin left without a link is shut out. Runs at
/// every start; with nothing left to do it only reads two small tables.
/// </summary>
internal static class EntraSubjects
{
    private const string EntraIssuers = "https://login.microsoftonline.com/";

    public static async Task FinishAsync(RiggingDb db, DateTimeOffset now, CancellationToken ct = default)
    {
        var links = (await db.AdminLinks.ToListAsync(ct)).Where(l => IsEntra(l.Issuer)).ToList();
        var revocations = (await db.RevokedIdentities.ToListAsync(ct)).Where(r => IsEntra(r.Issuer)).ToList();
        var unlinked = new HashSet<int>();

        // First, with every link still in its original spelling: a revocation older than a link made by hand (admin link,
        // the one way back) to the same identity in another spelling goes, as that relink would have cleared it had the
        // spellings matched. A link sign-in made never clears one.
        foreach (var revocation in revocations.Where(r => Canonical(r.Issuer, r.Subject) is { } c &&
                     links.Any(l => l.Provider == r.Provider && l.Grant == LinkGrants.Cli && Canonical(l.Issuer, l.Subject) == c &&
                                    (l.Issuer, l.Subject) != (r.Issuer, r.Subject) && l.CreatedAt >= r.RevokedAt)).ToList())
        {
            db.RevokedIdentities.Remove(revocation);
            revocations.Remove(revocation);
        }

        foreach (var link in links.Where(l => Canonical(l.Issuer, l.Subject) is { } c && c != (l.Issuer, l.Subject)).ToList())
        {
            var (issuer, subject) = Canonical(link.Issuer, link.Subject)!.Value;
            if (links.Any(o => o != link && o.Provider == link.Provider && o.Issuer == issuer && o.Subject == subject))
            {
                db.AdminLinks.Remove(link);
                links.Remove(link);
                unlinked.Add(link.AdminId);
            }
            else
            {
                (link.Issuer, link.Subject) = (issuer, subject);
            }
        }

        foreach (var revocation in revocations.Where(r => Canonical(r.Issuer, r.Subject) is { } c && c != (r.Issuer, r.Subject)).ToList())
        {
            var (issuer, subject) = Canonical(revocation.Issuer, revocation.Subject)!.Value;
            var other = revocations.FirstOrDefault(o => o != revocation && o.Provider == revocation.Provider && o.Issuer == issuer && o.Subject == subject);
            if (other is not null && Strength(other).CompareTo(Strength(revocation)) >= 0)
            {
                db.RevokedIdentities.Remove(revocation);
                revocations.Remove(revocation);
                continue;
            }

            if (other is not null)
            {
                db.RevokedIdentities.Remove(other);
                revocations.Remove(other);
            }

            (revocation.Issuer, revocation.Subject) = (issuer, subject);
        }

        if (!db.ChangeTracker.HasChanges())
        {
            return;
        }

        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        await db.SaveChangesAsync(ct);
        foreach (var adminId in unlinked)
        {
            if (await db.AdminLinks.AnyAsync(l => l.AdminId == adminId, ct))
            {
                continue;
            }

            await db.Admins.Where(a => a.Id == adminId).ExecuteUpdateAsync(a => a.SetProperty(x => x.Disabled, true).SetProperty(x => x.AuthorizedUntil, (DateTimeOffset?)null), ct);
            await db.AdminSessions.Where(s => s.AdminId == adminId && s.RevokedAt == null).ExecuteUpdateAsync(s => s.SetProperty(x => x.RevokedAt, now), ct);
            await db.ApiTokens.Where(t => t.CreatedByAdminId == adminId && t.RevokedAt == null).ExecuteUpdateAsync(t => t.SetProperty(x => x.RevokedAt, now), ct);
        }

        await transaction.CommitAsync(ct);
    }

    private static bool IsEntra(string issuer) => issuer.StartsWith(EntraIssuers, StringComparison.OrdinalIgnoreCase);

    /// <summary>Sign-in's form of an object-id row, or null when the subject isn't a GUID (a provider matching Entra's sub).</summary>
    private static (string Issuer, string Subject)? Canonical(string issuer, string subject) =>
        Guid.TryParse(subject, out var objectId) ? (SignInSettings.CanonicalIssuer("entra", issuer), objectId.ToString("D")) : null;

    private static (int, DateTimeOffset) Strength(RevokedIdentity revocation) =>
        (revocation.Kind == RevocationKinds.Deprovisioned ? 1 : 0, revocation.RevokedAt);
}
