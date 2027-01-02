using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Disk;

/// <summary>Asks a host's agent to remove unused images or build cache through Arcane, and follows it. Audited.</summary>
public sealed class DiskActions(IServiceScopeFactory scopes, AgentConnections agents, TimeProvider time)
{
    public const string CleanupAction = "disk.cleanup";

    internal TimeSpan PollEvery { get; set; } = TimeSpan.FromSeconds(1.5);

    /// <param name="what">One of <see cref="DiskCleanups"/>.</param>
    public async Task<ServiceResult> CleanUpAsync(string hostId, string hostName, string what, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var where = $"{Words(what)} on {AgentAudit.Agent(hostName, hostId)}";
        await AuditAsync(actor, CleanupAction, where);

        JobResult result;
        try
        {
            result = await agents.AskAsync<JobResult>(hostId, AgentOps.DiskCleanup, new DiskCleanupArgs(what), ct);
        }
        catch (AgentCallException e)
        {
            result = new(null, JobStates.Failed, e.Code == ChannelErrors.OpNotAllowed
                ? "This host's agent is too old to clean up. Update it."
                : AgentMessages.Describe(e.Code));
        }

        var deadline = time.GetUtcNow() + TimeSpan.FromMinutes(16);
        while (result is { State: JobStates.Running, Id: { } id } && time.GetUtcNow() < deadline)
        {
            await Task.Delay(PollEvery, ct);
            try
            {
                result = await agents.AskAsync<JobResult>(hostId, AgentOps.JobStatus, new JobArgs(id), ct);
            }
            catch (AgentCallException)
            {
                // A dropped connection: ask again.
            }
        }

        var message = result.Message ?? "It's still running. Measure again in a while.";
        await AuditAsync(actor, $"{CleanupAction}.result", $"{where}: {result.State}. {message}");
        return new(result.State == JobStates.Succeeded, message);
    }

    private static string Words(string what) => what switch
    {
        DiskCleanups.UnusedImages => "every unused image",
        DiskCleanups.BuildCache => "the build cache",
        _ => "leftover images",
    };

    private async Task AuditAsync(Actor actor, string action, string details)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        AgentAudit.Add(db, time, actor.Name, action, details, actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }
}
