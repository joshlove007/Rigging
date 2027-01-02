using System.Text.Json;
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
    private const string OpenPrefix = "audit.open.";
    private const string NotConfirmed = "not confirmed";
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
        return await ChangeAsync(
            hostId, op, new StackArgs(project, plan), actor, $"{project}, plan {Short(plan)}",
            r => r.Ok ? "done" : r.Code ?? "refused", ct);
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
        var reply = await ChangeAsync(
            hostId, Lifecycle(op), new StackArgs(project, plan, By: by), actor, $"{project}, plan {Short(plan)}",
            r => r.Job is not null ? "started" : r.Ok ? "nothing to do" : r.Code ?? "refused", ct);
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

        return await ChangeAsync(
            hostId, AgentOps.StackSettings, args, actor, $"{(args.Cancel ? "cancel " : "")}{args.Kind} {args.Value}",
            r => r.Ok ? "done" : "refused", ct);
    }

    /// <summary>
    /// At startup: a change Rigging was still waiting on when it stopped gets its audit entry now, as not confirmed.
    /// </summary>
    public async Task SettleOpenChangesAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var open = await db.Settings.Where(s => s.Key.StartsWith(OpenPrefix)).OrderBy(s => s.UpdatedAt).ToListAsync(ct);
        foreach (var row in open)
        {
            if (JsonSerializer.Deserialize<OpenChange>(row.Value ?? "null") is { } change)
            {
                AgentAudit.Add(db, time, change.Actor, change.Action, $"{change.Details}: {NotConfirmed}", change.Address);
            }

            db.Settings.Remove(row);
        }

        await db.SaveChangesAsync(ct);
    }

    // A change asked of an agent. Its audit entry says how it ended, so it's written afterwards; a note kept meanwhile
    // makes sure there is one even when Rigging stops before the answer.
    private async Task<StackReply> ChangeAsync(
        string hostId, string op, object args, Actor actor, string what, Func<StackReply, string> outcomeOf, CancellationToken ct)
    {
        var note = await OpenAsync(hostId, actor, op, what);
        var outcome = NotConfirmed;
        try
        {
            var reply = await agents.AskAsync<StackReply>(hostId, op, args, ct, TimeSpan.FromSeconds(60));
            outcome = outcomeOf(reply);
            return reply;
        }
        catch (AgentCallException e)
        {
            // Refused only when the agent can't have acted; without its answer, what happened isn't known.
            if (e.Code is ChannelErrors.NotConnected or ChannelErrors.OpNotAllowed or ChannelErrors.BadArgs or ChannelErrors.Busy)
            {
                outcome = "refused";
            }

            return new(false, Describe(e));
        }
        finally
        {
            await CloseAsync(note, outcome);
        }
    }

    private async Task<string> OpenAsync(string hostId, Actor actor, string action, string what)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var key = OpenPrefix + Guid.NewGuid().ToString("N");
        var change = new OpenChange(actor.Name, actor.Address, action, await DetailsAsync(db, hostId, what));
        db.Settings.Add(new Setting { Key = key, Value = JsonSerializer.Serialize(change), UpdatedAt = time.GetUtcNow() });
        await db.SaveChangesAsync(CancellationToken.None);
        return key;
    }

    // The entry is written and the note goes in one save.
    private async Task CloseAsync(string note, string outcome)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var row = await db.Settings.FirstOrDefaultAsync(s => s.Key == note, CancellationToken.None);
        if (row is null || JsonSerializer.Deserialize<OpenChange>(row.Value ?? "null") is not { } change)
        {
            return;
        }

        AgentAudit.Add(db, time, change.Actor, change.Action, $"{change.Details}: {outcome}", change.Address);
        db.Settings.Remove(row);
        await db.SaveChangesAsync(CancellationToken.None);
    }

    private static async Task<string> DetailsAsync(RiggingDb db, string hostId, string what)
    {
        var name = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId).Select(h => h.Name).FirstOrDefaultAsync(CancellationToken.None);
        return $"{AgentAudit.Agent(name ?? hostId, hostId)}: {what}";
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
        AgentAudit.Add(db, time, actor.Name, action, await DetailsAsync(db, hostId, details), actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }

    private static string Lifecycle(string op) => op is AgentOps.StackStart or AgentOps.StackStop or AgentOps.StackRestart or AgentOps.StackRemove
        ? op
        : throw new ArgumentOutOfRangeException(nameof(op));

    private static string Describe(AgentCallException e) => e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code);

    private static string Short(string plan) => plan.Length > 8 ? plan[..8] : plan;

    private sealed record OpenChange(string Actor, string? Address, string Action, string Details);
}
