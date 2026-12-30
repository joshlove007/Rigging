using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Web.Apps;

public sealed record AppContainer(
    string Id,
    string Name,
    string Image,
    ContainerState State,
    HealthState Health,
    IReadOnlyList<PortBinding> Ports,
    IReadOnlyList<ExposedPort> ExposedPorts,
    IReadOnlyList<NetworkAttachment> Networks);

/// <summary>One app on a host, with its containers, its Arcane project and what can be done with it.</summary>
/// <param name="Actions">Empty when nothing can be done; <see cref="ActionsProblem"/> says why.</param>
public sealed record AppDetails(
    string HostId,
    string HostName,
    string AppId,
    string Name,
    AppKind Kind,
    Uri? Icon,
    IReadOnlyList<AppContainer> Containers,
    ArcaneProject? ArcaneProject,
    AppStatus Status,
    IReadOnlyList<AppAction> Actions,
    string? ActionsProblem);

/// <summary>One thing done to the app, from the audit.</summary>
public sealed record AppEvent(DateTimeOffset At, string Actor, string Action, string? Details);

/// <summary>A container's page in Arcane.</summary>
public sealed record ContainerLink(string Name, string Url);

/// <summary>What the app page shows beyond <see cref="AppDetails"/>.</summary>
/// <param name="Compose">The compose file and <paramref name="Env"/> with secret-looking values masked on the host.</param>
/// <param name="History">Newest first, at most 100.</param>
public sealed record AppExtras(
    string? Problem, string? ProjectUrl, IReadOnlyList<ContainerLink> ContainerUrls, string? ComposeFileName,
    string? Compose, string? Env, IReadOnlyList<AppEvent> History);

public sealed record AppList(IReadOnlyList<AppDetails> Apps, IReadOnlyList<string> Notes);

/// <summary>
/// The apps on every host and start, stop, restart and redeploy through each host's Arcane, audited.
/// </summary>
public sealed class AppsService(
    IServiceScopeFactory scopes, AgentConnections agents, StatusService status, InventoryRefresh inventory, TimeProvider time)
{
    /// <summary>What the Arcane API key needs for everything Rigging does. A missing one is named when it's used.</summary>
    public static readonly IReadOnlyList<string> ArcanePermissions =
    [
        "projects:list", "projects:read", "projects:create", "projects:deploy",
        "containers:start", "containers:stop", "containers:restart", "containers:redeploy",
    ];

    private static readonly IReadOnlyList<AppAction> AllActions =
        [AppAction.Start, AppAction.Stop, AppAction.Restart, AppAction.Redeploy];

    internal TimeSpan PollEvery { get; set; } = TimeSpan.FromSeconds(1.5);

    public async Task<AppList> ListAsync(CancellationToken ct)
    {
        var report = await status.GetAsync(ct);
        var projects = await ProjectsAsync(report.Apps.Select(a => a.Status.HostId).Distinct(), ct);
        return new([.. report.Apps.Select(row => Details(row, projects[row.Status.HostId]))], report.Notes);
    }

    public async Task<AppDetails?> GetAsync(string hostId, string appId, CancellationToken ct)
    {
        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(a => a.Status.HostId == hostId && a.Status.AppId == appId) is not { } row)
        {
            return null;
        }

        return Details(row, (await ProjectsAsync([hostId], ct))[hostId]);
    }

    /// <summary>Runs the action and follows it until it succeeds or fails.</summary>
    public async Task<JobResult> RunAsync(
        string hostId, string appId, AppAction action, Actor actor, Action<JobResult>? progress, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(a => a.Status.HostId == hostId && a.Status.AppId == appId) is not { } row)
        {
            return new(null, JobStates.Failed, "There's no such app.");
        }

        var args = row.Status.Kind == AppKind.Compose
            ? new AppActionArgs(action, Project: appId["compose:".Length..])
            : new AppActionArgs(action, Container: appId["container:".Length..]);
        var verb = action.ToString().ToLowerInvariant();
        var what = $"{row.Status.Name} on {AgentAudit.Agent(row.HostName, hostId)}";
        await AuditAsync(actor, $"app.{verb}", what);

        JobResult result;
        try
        {
            result = await agents.AskAsync<JobResult>(hostId, AgentOps.ArcaneAction, args, ct);
        }
        catch (AgentCallException e)
        {
            result = new(null, JobStates.Failed, AgentMessages.Describe(e.Code));
        }

        progress?.Invoke(result);
        var deadline = time.GetUtcNow() + TimeSpan.FromMinutes(20);
        while (result is { State: JobStates.Running, Id: { } id } && time.GetUtcNow() < deadline)
        {
            await Task.Delay(PollEvery, ct);
            try
            {
                result = await agents.AskAsync<JobResult>(hostId, AgentOps.JobStatus, new JobArgs(id), ct);
                progress?.Invoke(result);
            }
            catch (AgentCallException)
            {
                // A redeploy of the agent, or a dropped connection: ask again.
            }
        }

        await AuditAsync(actor, $"app.{verb}.result", $"{what}: {result.State}. {result.Message}");
        await inventory.RefreshNowAsync(hostId, CancellationToken.None);
        status.MarkStale();
        return result;
    }

    /// <summary>Arcane links, the masked compose file and what has been done to the app.</summary>
    public async Task<AppExtras?> GetExtrasAsync(string hostId, string appId, CancellationToken ct)
    {
        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(a => a.Status.HostId == hostId && a.Status.AppId == appId) is not { } row)
        {
            return null;
        }

        var args = row.Status.Kind == AppKind.Compose
            ? new ArcaneAppArgs(Project: appId["compose:".Length..])
            : new ArcaneAppArgs(Container: appId["container:".Length..]);
        ArcaneAppInfo info;
        try
        {
            info = await agents.AskAsync<ArcaneAppInfo>(hostId, AgentOps.ArcaneApp, args, ct, TimeSpan.FromSeconds(45));
        }
        catch (AgentCallException e)
        {
            info = new(false, e.Code == ChannelErrors.OpNotAllowed ? "Update this host's agent." : AgentMessages.Describe(e.Code));
        }

        var links = info.WebUrl is { } web
            ? row.Containers.Select(c => new ContainerLink(c.Name.TrimStart('/'), $"{web}/containers/{c.Id}")).ToList()
            : [];
        return new(info.Problem, info.ProjectUrl, links, info.ComposeFileName, info.Compose, info.Env,
            await HistoryAsync(hostId, appId, row, ct));
    }

    // App actions name the app and its agent; wiring changes name its stored key or address.
    private async Task<IReadOnlyList<AppEvent>> HistoryAsync(string hostId, string appId, AppRow row, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var action = $"{row.Status.Name} on {AgentAudit.Agent(row.HostName, hostId)}";
        var withMessage = action + ":";
        var key = WiringStore.Key(hostId, appId);
        var address = (await WiringStore.GetAsync(db, key, ct))?.Address;
        var named = address is null ? null : $"{row.Status.Name} at {address} ";
        var events = await db.Audit.AsNoTracking()
            .Where(a => (a.Action.StartsWith("app.") && (a.Details == action || a.Details!.StartsWith(withMessage)))
                || (a.Action.StartsWith("wiring.") && (a.Details == key || (named != null && a.Details!.StartsWith(named)))))
            .OrderByDescending(a => a.Id)
            .Take(100)
            .ToListAsync(ct);
        return [.. events.Select(a => new AppEvent(a.At, a.Actor, a.Action, a.Details))];
    }

    private async Task<Dictionary<string, ArcaneProjects>> ProjectsAsync(IEnumerable<string> hostIds, CancellationToken ct)
    {
        var answers = await Task.WhenAll(hostIds.Select(async hostId =>
        {
            try
            {
                return (hostId, Projects: await agents.AskAsync<ArcaneProjects>(hostId, AgentOps.ArcaneProjects, null, ct));
            }
            catch (AgentCallException e)
            {
                return (hostId, Projects: new ArcaneProjects(false, [], AgentMessages.Describe(e.Code)));
            }
        }));
        return answers.ToDictionary(a => a.hostId, a => a.Projects, StringComparer.Ordinal);
    }

    private static AppDetails Details(AppRow row, ArcaneProjects arcane)
    {
        var s = row.Status;
        var project = s.Kind == AppKind.Compose ? arcane.Projects.FirstOrDefault(p => p.Is(s.AppId["compose:".Length..])) : null;
        return new(
            s.HostId, row.HostName, s.AppId, s.Name, s.Kind, StatusChips.IconUrl(s),
            [.. row.Containers.Select(c => new AppContainer(
                c.Id, c.Name.TrimStart('/'), c.Image.Reference, c.State, c.Health, c.Ports, c.ExposedPorts, c.Networks))],
            project, s,
            arcane.Configured ? AllActions : [],
            arcane.Problem);
    }

    private async Task AuditAsync(Actor actor, string action, string details)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        AgentAudit.Add(db, time, actor.Name, action, details, actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }
}
