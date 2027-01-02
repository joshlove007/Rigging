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

/// <param name="Report">Null when the agent couldn't be asked; <see cref="Problem"/> says why.</param>
/// <param name="Unsupported">The agent is older than the check, so it won't check before a redeploy either.</param>
/// <param name="TimedOut">The agent didn't finish the check in time, so its own check before a redeploy wouldn't help.</param>
public sealed record WritableCheck(
    WritableReport? Report, string? Problem = null, bool Unsupported = false, bool TimedOut = false);

public sealed record AppList(IReadOnlyList<AppDetails> Apps, IReadOnlyList<string> Notes);

/// <summary>
/// The apps on every host and start, stop, restart and redeploy through each host's Arcane, audited.
/// </summary>
public sealed partial class AppsService(
    IServiceScopeFactory scopes, AgentConnections agents, StatusService status, InventoryRefresh inventory,
    BackupCoverage backups, TimeProvider time, ILogger<AppsService> log)
{
    /// <summary>What the Arcane API key needs for everything Rigging does. A missing one is named when it's used.</summary>
    public static readonly IReadOnlyList<string> ArcanePermissions =
    [
        "projects:list", "projects:read", "projects:create", "projects:deploy",
        "containers:start", "containers:stop", "containers:restart", "containers:redeploy",
        "projects:down", "projects:backup", "volumes:read", "volumes:backup",
        "containers:read", "images:prune", "system:prune",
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

    /// <summary>Whether Arcane does the changes on this host: then every app's page already has its buttons.</summary>
    public async Task<ArcaneProjects> ArcaneAsync(string hostId, CancellationToken ct) =>
        (await ProjectsAsync([hostId], ct))[hostId];

    /// <summary>Runs the action and follows it until it succeeds or fails.</summary>
    /// <param name="discardWritable">Redeploy even though a container keeps data in its writable layer.</param>
    public async Task<JobResult> RunAsync(
        string hostId, string appId, AppAction action, Actor actor, Action<JobResult>? progress, CancellationToken ct,
        bool discardWritable = false)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(a => a.Status.HostId == hostId && a.Status.AppId == appId) is not { } row)
        {
            return new(null, JobStates.Failed, "There's no such app.");
        }

        discardWritable &= action == AppAction.Redeploy;
        // An agent older than the check would recreate without it, so it needs the admin's explicit go-ahead.
        if (action == AppAction.Redeploy && !discardWritable && (await WritableAsync(hostId, appId, ct)).Unsupported)
        {
            return new(null, JobStates.Failed, UnsupportedText);
        }

        var args = row.Status.Kind == AppKind.Compose
            ? new AppActionArgs(action, Project: appId["compose:".Length..], DiscardWritable: discardWritable)
            : new AppActionArgs(action, Container: appId["container:".Length..], DiscardWritable: discardWritable);
        var verb = action.ToString().ToLowerInvariant();
        var what = $"{row.Status.Name} on {AgentAudit.Agent(row.HostName, hostId)}{(discardWritable ? ", discarding its writable layer" : "")}";
        await AuditAsync(actor, $"app.{verb}", $"{what} {Tag(hostId, appId)}");

        var result = await FollowAsync(hostId, AgentOps.ArcaneAction, args, TimeSpan.FromMinutes(20), progress, ct);

        await AuditAsync(actor, $"app.{verb}.result", $"{what}: {result.State}. {result.Message} {Tag(hostId, appId)}");
        await inventory.RefreshNowAsync(hostId, CancellationToken.None);
        status.MarkStale();
        return result;
    }

    /// <summary>Asks Arcane to back the app up now, follows it until it's done and reads the coverage again.</summary>
    public async Task<JobResult> BackUpAsync(
        string hostId, string appId, Actor actor, Action<JobResult>? progress, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var report = await status.GetAsync(ct);
        if (report.Apps.FirstOrDefault(a => a.Status.HostId == hostId && a.Status.AppId == appId) is not { } row)
        {
            return new(null, JobStates.Failed, "There's no such app.");
        }

        var args = row.Status.Kind == AppKind.Compose
            ? new BackupNowArgs(Project: appId["compose:".Length..])
            : new BackupNowArgs(Container: appId["container:".Length..]);
        var what = $"{row.Status.Name} on {AgentAudit.Agent(row.HostName, hostId)}";
        await AuditAsync(actor, "app.backup", $"{what} {Tag(hostId, appId)}");

        var result = await FollowAsync(hostId, AgentOps.ArcaneBackup, args, TimeSpan.FromHours(2), progress, ct);

        await AuditAsync(actor, "app.backup.result", $"{what}: {result.State}. {result.Message} {Tag(hostId, appId)}");
        await backups.CheckNowAsync(hostId, CancellationToken.None);
        status.MarkStale();
        return result;
    }

    // Starts a job on the agent and asks after it until it ends or the time is up.
    private async Task<JobResult> FollowAsync(
        string hostId, string op, object args, TimeSpan limit, Action<JobResult>? progress, CancellationToken ct)
    {
        JobResult result;
        try
        {
            result = await agents.AskAsync<JobResult>(hostId, op, args, ct);
        }
        catch (AgentCallException e)
        {
            result = new(null, JobStates.Failed,
                op == AgentOps.ArcaneBackup && e.Code == ChannelErrors.OpNotAllowed
                    ? "This host's agent is too old to back up apps. Update the agent first."
                    : AgentMessages.Describe(e.Code));
        }

        progress?.Invoke(result);
        var deadline = time.GetUtcNow() + limit;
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

        return result;
    }

    /// <summary>What the app's containers keep in their writable layers, which a redeploy can lose. Never throws.</summary>
    public async Task<WritableCheck> WritableAsync(string hostId, string appId, CancellationToken ct)
    {
        try
        {
            var report = await status.GetAsync(ct);
            if (report.Apps.FirstOrDefault(a => a.Status.HostId == hostId && a.Status.AppId == appId) is not { } row)
            {
                return new(null, "There's no such app.");
            }

            var args = row.Status.Kind == AppKind.Compose
                ? new WritableArgs(Project: appId["compose:".Length..])
                : new WritableArgs(Container: appId["container:".Length..]);
            return new(await agents.AskAsync<WritableReport>(hostId, AgentOps.InventoryWritable, args, ct, TimeSpan.FromSeconds(60)));
        }
        catch (AgentCallException e)
        {
            return e.Code switch
            {
                ChannelErrors.OpNotAllowed => new(null, "this host's agent is too old to check", Unsupported: true),
                // The agent's own check takes as long, so a plain Redeploy would only be refused: only going ahead works.
                ChannelErrors.Timeout => new(null, "the check took too long", TimedOut: true),
                _ => new(null, AgentMessages.Describe(e.Code)),
            };
        }
#pragma warning disable CA1031 // The confirmation must still open; the agent checks again before it redeploys.
        catch (Exception e) when (e is not OperationCanceledException || !ct.IsCancellationRequested)
#pragma warning restore CA1031
        {
            LogCheckFailed(e);
            return new(null, "something went wrong; see Rigging's log");
        }
    }

    /// <summary>The confirmation for a redeploy: what would be lost, and the button that goes ahead.</summary>
    /// <returns>
    /// <c>Discard</c> when the button redeploys anyway, discarding what the writable layers keep. A check that couldn't
    /// run discards nothing: the agent checks again just before, and refuses if anything would be lost.
    /// </returns>
    public static (string Message, string Yes, bool Discard) RedeployPrompt(WritableCheck check)
    {
        ArgumentNullException.ThrowIfNull(check);
        const string Plain = "Pulls newer images and recreates the containers. It's unavailable while that runs.";
        const string Loses = "A redeploy can recreate the containers, which loses what's kept there.";
        if (check.Unsupported)
        {
            return (UnsupportedText, "Redeploy anyway", true);
        }

        if (check.TimedOut)
        {
            return ("Rigging holds this back: checking what the containers keep outside their volumes took too long, so "
                + $"it can't tell. {Loses} Redeploy anyway only if nothing there matters.", "Redeploy anyway", true);
        }

        if (check.Report is not { } layers)
        {
            return ($"{Plain} Rigging couldn't check what the containers keep outside their volumes ({check.Problem}), so the "
                + "agent checks just before and stops if anything would be lost.", "Redeploy", false);
        }

        var unknown = layers.Problem is { } problem ? $" {problem}" : "";
        if (layers.Kept.Count > 0)
        {
            return ($"Rigging holds this back: {layers.Describe()}.{unknown} {Loses} Move it to a volume first, or redeploy anyway.",
                "Redeploy anyway", true);
        }

        return layers.Problem is not null
            ? ($"Rigging holds this back:{unknown} {Loses} Redeploy anyway only if nothing there matters.", "Redeploy anyway", true)
            : ($"{Plain} The containers keep nothing outside their volumes that this would lose.", "Redeploy", false);
    }

    private const string UnsupportedText = "This host's agent is too old to check what the containers keep outside their "
        + "volumes, so a redeploy could lose data there without warning. Update the agent first, or choose Redeploy anyway.";

    [LoggerMessage(LogLevel.Warning, "Checking an app's writable layers failed")]
    private partial void LogCheckFailed(Exception e);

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
            ? row.Containers.Select(c => new ContainerLink(c.Name.TrimStart('/'),
                $"{web}/containers/{c.Id}?env={Uri.EscapeDataString(info.Environment ?? "0")}")).ToList()
            : [];
        return new(info.Problem, info.ProjectUrl, links, info.ComposeFileName, info.Compose, info.Env,
            await HistoryAsync(hostId, appId, ct));
    }

    // App and wiring changes both carry the app's key, so two apps with one display name stay apart, and a wiring's
    // history outlives its record.
    private async Task<IReadOnlyList<AppEvent>> HistoryAsync(string hostId, string appId, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var key = WiringStore.Key(hostId, appId);
        var tagged = Tag(hostId, appId);
        var events = await db.Audit.AsNoTracking()
            .Where(a => (a.Action.StartsWith("app.") && a.Details!.Contains(tagged))
                || (a.Action.StartsWith("wiring.") && (a.Details == key || a.Details!.EndsWith(tagged))))
            .OrderByDescending(a => a.Id)
            .Take(100)
            .ToListAsync(ct);
        return [.. events.Select(a => new AppEvent(a.At, a.Actor, a.Action, a.Details))];
    }

    private static string Tag(string hostId, string appId) => $"[{WiringStore.Key(hostId, appId)}]";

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
