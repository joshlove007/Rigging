using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Apps;

/// <summary>What Adopt all did for one project.</summary>
public sealed record AdoptAllResult(string Project, bool Ok, string Message);

/// <summary>
/// The agent's own project registry (docs/design-host-control.md, stage 1): what each host's agent would adopt, adopt
/// and un-adopt one project (each a plan the agent made, approved by the admin's click), Adopt all (step-up), and the
/// agent's container settings (allowed folders and protected images; a widening change needs step-up and the agent
/// waits 15 minutes). The agent decides everything from its own state; this only asks and audits.
/// </summary>
internal sealed class StacksService(IServiceScopeFactory scopes, AgentConnections agents, StepUp stepUp, TimeProvider time)
{
    public const string ConfirmFirst = "Confirm it's you first: this needs your second factor.";
    private const string UpdateAgent = "Update this host's agent to let Rigging adopt its projects.";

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

    /// <summary>Adopts every project the agent can adopt, each by its own plan. Needs a fresh step-up.</summary>
    public async Task<(IReadOnlyList<AdoptAllResult> Results, string? Problem)> AdoptAllAsync(
        string hostId, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        if (!stepUp.IsFresh(sessionId))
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

    /// <summary>One change to the agent's container settings. Widening ones need a fresh step-up.</summary>
    public async Task<StackReply> SettingsAsync(string hostId, StackSettingsArgs args, Actor actor, string? sessionId, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(actor);
        if (StackSettingKinds.IsWidening(args.Kind) && !args.Cancel && !stepUp.IsFresh(sessionId))
        {
            return new(false, ConfirmFirst);
        }

        var reply = await AskAsync(hostId, AgentOps.StackSettings, args, ct);
        await AuditAsync(hostId, actor, AgentOps.StackSettings, $"{args.Kind} {args.Value}{(args.Cancel ? " (cancel)" : "")}: {(reply.Ok ? "done" : "refused")}");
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

    private static string Describe(AgentCallException e) => e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code);

    private static string Short(string plan) => plan.Length > 8 ? plan[..8] : plan;
}
