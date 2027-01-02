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

    /// <summary>In the audit when Rigging can't tell how a clean-up ended: something may have been removed.</summary>
    public const string NotConfirmed = "not confirmed";

    private const string Unseen = "Rigging couldn't confirm how it ended. Measure again in a while to see what's left.";

    internal TimeSpan PollEvery { get; set; } = TimeSpan.FromSeconds(1.5);

    /// <summary>How long it's followed, a little over what the agent gives it.</summary>
    internal TimeSpan Limit { get; set; } = TimeSpan.FromMinutes(16);

    /// <param name="what">One of <see cref="DiskCleanups"/>.</param>
    public async Task<ServiceResult> CleanUpAsync(string hostId, string hostName, string what, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        // Before the first entry: a refused click leaves none.
        Framing.FramedSubmit.Demand();
        var where = $"{Words(what)} on {AgentAudit.Agent(hostName, hostId)}";
        await AuditAsync(actor, CleanupAction, where);

        var (state, message) = (NotConfirmed, Unseen);
        try
        {
            (state, message) = await FollowAsync(hostId, what, ct);
        }
        finally
        {
            await AuditAsync(actor, $"{CleanupAction}.result", $"{where}: {state}. {message}");
        }

        return new(state == JobStates.Succeeded, message);
    }

    private async Task<(string State, string Message)> FollowAsync(string hostId, string what, CancellationToken ct)
    {
        JobResult result;
        try
        {
            result = await agents.AskAsync<JobResult>(hostId, AgentOps.DiskCleanup, new DiskCleanupArgs(what), ct);
        }
        catch (AgentCallException e)
        {
            // Failed only when the agent can't have started; without its answer, what happened isn't known.
            return CannotHaveStarted(e.Code)
                ? (JobStates.Failed, e.Code == ChannelErrors.OpNotAllowed
                    ? "This host's agent is too old to clean up. Update it."
                    : AgentMessages.Describe(e.Code))
                : (NotConfirmed, Unseen);
        }

        var deadline = time.GetUtcNow() + Limit;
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

        // Still running, or a job the agent no longer knows: not a failure, and not known to have worked.
        return result.State is JobStates.Succeeded or JobStates.Failed
            ? (result.State, result.Message ?? "")
            : (NotConfirmed, Unseen);
    }

    internal static bool CannotHaveStarted(string code) =>
        code is ChannelErrors.NotConnected or ChannelErrors.OpNotAllowed or ChannelErrors.BadArgs or ChannelErrors.Busy;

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
