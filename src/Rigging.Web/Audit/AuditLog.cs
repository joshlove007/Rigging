using Rigging.Web.Data;

namespace Rigging.Web.Audit;

/// <summary>Adds entries to the audit trail. Details never hold secret values; the caller saves the changes.</summary>
internal static class AuditLog
{
    public const string System = "system";

    public static void Add(RiggingDb db, string actor, string action, string? details = null, string? address = null) =>
        db.Audit.Add(new AuditEntry
        {
            At = DateTimeOffset.UtcNow,
            Actor = actor,
            Action = action,
            Details = details,
            Address = address,
        });

    public static void Add(RiggingDb db, HttpContext http, string actor, string action, string? details = null) =>
        Add(db, actor, action, details, http.Connection.RemoteIpAddress?.ToString());
}
