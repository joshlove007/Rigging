using Rigging.Web.Data;

namespace Rigging.Web.Agents;

internal static class AgentAudit
{
    public static void Add(RiggingDb db, TimeProvider time, string actor, string action, string? details, string? address) =>
        db.Audit.Add(new AuditEntry
        {
            At = time.GetUtcNow(),
            Actor = actor,
            Action = action,
            Details = details,
            Address = address,
        });

    public static string Agent(string hostName, string hostId) => $"agent {hostName} ({hostId})";
}
