using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.Apps;

/// <summary>What Adopt all did for one project.</summary>
public sealed record AdoptAllResult(string Project, bool Ok, string Message);

/// <summary>
/// The agent's own project registry (docs/design-host-control.md, stage 1): what each host's agent would adopt, adopt
/// and un-adopt one project, start, stop, restart and remove an adopted one (each a plan the agent made, approved by
/// the admin's click; remove asks to confirm it's you), Adopt all (asks too), and the agent's container settings (the writes switch, allowed folders and
/// protected images; a widening change asks to confirm it's you and the agent waits 15 minutes). The agent decides everything from
/// its own state; this only asks and audits.
/// </summary>
internal sealed class StacksService(
    IServiceScopeFactory scopes, AgentConnections agents, IConfirmCheck confirm, InventoryRefresh inventory, StatusService status, TimeProvider time)
{
    public const string ConfirmFirst = "Confirm it's you first.";
    private const string UpdateAgent = "Update this host's agent to let Rigging adopt and change its projects.";

    internal TimeSpan PollEvery { get; set; } = TimeSpan.FromSeconds(1.5);

    public async Task<(StackStatus? Status, string? Problem)> StatusAsync(string hostId, CancellationToken ct)
    {
        try
        {
            return (await agents.AskAsync<StackStatus>(hostId, AgentOps.StackStatus, null, ct, TimeSpan.FromSeconds(60)), null);
        }
        catch (AgentCallException e)
        {
            return (null, Describe(e));
        }
    }

    /// <summary>The agent's plan for adopting or un-adopting <paramref name="project"/>; nothing changes.</summary>
    public Task<StackReply> PlanAsync(string hostId, string project, bool adopt, CancellationToken ct) =>
        AskAsync(hostId, adopt ? AgentOps.StackAdopt : AgentOps.StackRelease, new StackArgs(project), ct);

    /// <summary>Does the plan the admin was shown, if the agent still makes the same one.</summary>
    public async Task<StackReply> RunAsync(string hostId, string project, bool adopt, string plan, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var op = adopt ? AgentOps.StackAdopt : AgentOps.StackRelease;
        var reply = await AskAsync(hostId, op, new StackArgs(project, plan), ct);
        await AuditAsync(hostId, actor, op, $"{project}, plan {Short(plan)}: {(reply.Ok ? "done" : reply.Code ?? "refused")}");
        return reply;
    }

    /// <summary>The agent's plan to start, stop, restart or remove an adopted project; nothing changes.</summary>
    /// <param name="op"><see cref="AgentOps.StackStart"/>, <see cref="AgentOps.StackStop"/>, <see cref="AgentOps.StackRestart"/> or <see cref="AgentOps.StackRemove"/>.</param>
    public Task<StackReply> PlanActionAsync(string hostId, string op, string project, CancellationToken ct) =>
        AskAsync(hostId, Lifecycle(op), new StackArgs(project), ct);

    /// <summary>Does the plan the admin was shown and follows it until it ends. Remove asks to confirm it's you.</summary>
    public async Task<StackReply> RunActionAsync(
        string hostId, string op, string project, string plan, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (op == AgentOps.StackRemove && !await confirm.AllowsAsync(sessionId, ConfirmGroup.HostControl, ct))
        {
            return new(false, ConfirmFirst);
        }

        var by = actor.Name.Length > 100 ? actor.Name[..100] : actor.Name;
        var reply = await AskAsync(hostId, Lifecycle(op), new StackArgs(project, plan, By: by), ct);
        await AuditAsync(hostId, actor, op, $"{project}, plan {Short(plan)}: {(reply.Job is not null ? "started" : reply.Ok ? "nothing to do" : reply.Code ?? "refused")}");
        if (reply.Job is not { } id)
        {
            return reply;
        }

        var job = new JobResult(id, JobStates.Running);
        var deadline = time.GetUtcNow() + TimeSpan.FromMinutes(35);
        while (job.State == JobStates.Running && time.GetUtcNow() < deadline)
        {
            await Task.Delay(PollEvery, ct);
            try
            {
                job = await agents.AskAsync<JobResult>(hostId, AgentOps.JobStatus, new JobArgs(id), ct);
            }
            catch (AgentCallException)
            {
                // A dropped connection: ask again.
            }
        }

        var message = job.Message ?? "It's still running. Check again in a while.";
        await AuditAsync(hostId, actor, $"{op}.result", $"{project}, plan {Short(plan)}: {job.State}. {message}");
        await inventory.RefreshNowAsync(hostId, CancellationToken.None);
        status.MarkStale();
        return new(job.State == JobStates.Succeeded, message, Job: id);
    }

    /// <summary>Adopts every project the agent can adopt, each by its own plan. Asks to confirm it's you, once.</summary>
    public async Task<(IReadOnlyList<AdoptAllResult> Results, string? Problem)> AdoptAllAsync(
        string hostId, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!await confirm.AllowsAsync(sessionId, ConfirmGroup.Adopt, ct))
        {
            return ([], ConfirmFirst);
        }

        var (status, problem) = await StatusAsync(hostId, ct);
        if (status is null)
        {
            return ([], problem);
        }

        var results = new List<AdoptAllResult>();
        foreach (var project in status.Projects.Where(p => !p.Adopted && p.Problems.Count == 0))
        {
            var plan = await PlanAsync(hostId, project.Project, adopt: true, ct);
            var reply = plan is { Ok: true, Plan: { } made } ? await RunAsync(hostId, project.Project, adopt: true, made.Hash, actor, ct) : plan;
            results.Add(new(project.Project, reply.Ok, reply.Message));
        }

        await AuditAsync(hostId, actor, "stack.adopt-all", $"{results.Count(r => r.Ok)} of {results.Count} adopted");
        return (results, null);
    }

    /// <summary>One change to the agent's container settings. Widening ones ask to confirm it's you.</summary>
    public async Task<StackReply> SettingsAsync(string hostId, StackSettingsArgs args, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(actor);
        if (StackSettingKinds.IsWidening(args.Kind) && !args.Cancel && !await confirm.AllowsAsync(sessionId, ConfirmGroup.HostControl, ct))
        {
            return new(false, ConfirmFirst);
        }

        Task Audit(string outcome) =>
            AuditAsync(hostId, actor, AgentOps.StackSettings, $"{(args.Cancel ? "cancel " : "")}{args.Kind} {args.Value}: {outcome}");

        StackReply reply;
        string outcome;
        try
        {
            reply = await agents.AskAsync<StackReply>(hostId, AgentOps.StackSettings, args, ct, TimeSpan.FromSeconds(60));
            outcome = reply.Ok ? "done" : "refused";
        }
        catch (AgentCallException e)
        {
            // Refused only when the agent can't have acted; without its answer, what happened isn't known.
            reply = new(false, Describe(e));
            outcome = e.Code is ChannelErrors.NotConnected or ChannelErrors.OpNotAllowed or ChannelErrors.BadArgs or ChannelErrors.Busy
                ? "refused" : "not confirmed";
        }
        catch (OperationCanceledException)
        {
            await Audit("not confirmed");
            throw;
        }

        await Audit(outcome);
        return reply;
    }

    private async Task<StackReply> AskAsync(string hostId, string op, object args, CancellationToken ct)
    {
        try
        {
            return await agents.AskAsync<StackReply>(hostId, op, args, ct, TimeSpan.FromSeconds(60));
        }
        catch (AgentCallException e)
        {
            return new(false, Describe(e));
        }
    }

    private async Task AuditAsync(string hostId, Actor actor, string action, string details)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId).Select(h => new { h.Id, h.Name }).FirstOrDefaultAsync(CancellationToken.None);
        AgentAudit.Add(db, time, actor.Name, action, $"{AgentAudit.Agent(host?.Name ?? hostId, hostId)}: {details}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }

    private static string Lifecycle(string op) => op is AgentOps.StackStart or AgentOps.StackStop or AgentOps.StackRestart or AgentOps.StackRemove
        ? op
        : throw new ArgumentOutOfRangeException(nameof(op));

    private static string Describe(AgentCallException e) => e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code);

    private static string Short(string plan) => plan.Length > 8 ? plan[..8] : plan;
}
