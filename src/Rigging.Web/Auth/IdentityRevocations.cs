using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// Records a <see cref="RevokedIdentity"/>: a back-channel <c>logout</c> (R5) or a <c>deprovisioned</c> identity (the
/// last link removed). One row per identity; deprovisioned stays deprovisioned, and the time only moves forward.
/// </summary>
internal static class IdentityRevocations
{
    public static async Task RecordAsync(
        RiggingDb db, string provider, string issuer, string subject, string kind, DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var row = await db.RevokedIdentities.FirstOrDefaultAsync(r => r.Provider == provider && r.Issuer == issuer && r.Subject == subject, ct);
        if (row is null)
        {
            db.RevokedIdentities.Add(new RevokedIdentity { Provider = provider, Issuer = issuer, Subject = subject, Kind = kind, RevokedAt = now });
            return;
        }

        if (now > row.RevokedAt)
        {
            row.RevokedAt = now;
        }

        if (kind == RevocationKinds.Deprovisioned)
        {
            row.Kind = kind;
        }
    }
}
