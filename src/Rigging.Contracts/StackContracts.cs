namespace Rigging.Contracts;

// The agent's own container writes (docs/design-host-control.md, part A): the project registry, adopt and release,
// start, stop and restart of adopted projects, the write-call probe, and the agent-side container settings (the writes
// switch, allowed folders, protected images). Projects are named by their compose project; the agent finds the
// containers itself.

/// <summary>The refusal codes a stack op answers with, in <see cref="StackReply.Code"/>.</summary>
public static class StackCodes
{
    /// <summary>Something the plan was made from changed since: make a new plan.</summary>
    public const string BasisMoved = "stack.basis-moved";

    /// <summary>Arcane lists this project, so Arcane does its writes.</summary>
    public const string ExecutorIsArcane = "stack.executor-is-arcane";

    public const string Protected = "stack.protected";
    public const string NotAdopted = "stack.not-adopted";
    public const string NotAllowed = "stack.not-allowed";
    public const string RateLimited = "stack.rate-limited";
    public const string WritesOff = "stack.writes-off";
    public const string RegistryDamaged = "stack.registry-damaged";
    public const string Expired = "stack.plan-expired";
}

public static class StackSources
{
    public const string Created = "created";
    public const string Adopted = "adopted";
}

public static class StackExecutors
{
    public const string Agent = "agent";
    public const string Arcane = "arcane";

    /// <summary>Arcane listed an adopted project: the agent leaves it alone until it's accepted again.</summary>
    public const string NeedsALook = "needs-a-look";
}

/// <summary>
/// <c>stack.adopt</c>, <c>stack.release</c>, <c>stack.start</c>, <c>stack.stop</c>, <c>stack.restart</c>,
/// <c>stack.remove</c>, <c>stack.apply</c> and <c>stack.rollback</c>. Without <see cref="Plan"/> the agent answers with
/// the plan (what it would do, in words, and its hash) and changes nothing; with the hash it was shown, it does it, if
/// nothing moved. The control plane never says which image: the agent asks the registry what the compose file's tag
/// points at, or takes the version it kept from before.
/// </summary>
/// <param name="Service">For start, stop, restart, apply and rollback: only this service; null for the whole project.</param>
/// <param name="By">Who approved it, for the host's alert; the control plane's word, so it decides nothing.</param>
/// <param name="Anyway">For apply and rollback: update although a container keeps files outside its volumes.</param>
/// <param name="KeepOnFailure">
/// For apply: the new version changes the app's data, so don't go back by itself if it doesn't come up.
/// </param>
public sealed record StackArgs(
    string Project, string? Plan = null, string? Service = null, string? By = null, bool Anyway = false, bool KeepOnFailure = false);

/// <summary>A plan, as the agent made it: words for people and a hash the admin's click approves.</summary>
/// <param name="Hash">Lower-case hex SHA-256 of the plan's canonical JSON.</param>
/// <param name="ExpiresAt">When the agent stops accepting it, on its own clock; null for adopt and release.</param>
/// <param name="Diffs">For accepting changes: what differs in the project's files since they were kept, values blanked.</param>
/// <param name="NeedsAnyway">
/// For apply and rollback: files would be lost, so it's only done when approved with <see cref="StackArgs.Anyway"/>.
/// </param>
public sealed record StackPlan(
    string Op, string Project, string Hash, IReadOnlyList<string> Steps, DateTimeOffset MadeAt, DateTimeOffset? ExpiresAt = null,
    IReadOnlyList<StackFileDiff>? Diffs = null, bool NeedsAnyway = false);

/// <summary>
/// One changed file. <see cref="Lines"/> start with "+ " (added), "- " (gone), "~ " (a variable's new value) or two
/// spaces, and "…" stands for lines left out. Values are never in it.
/// </summary>
public sealed record StackFileDiff(string Path, IReadOnlyList<string> Lines, string? Note);

/// <summary>The answer to a stack op. <see cref="Code"/> is one of <see cref="StackCodes"/> when it refused.</summary>
/// <param name="Job">The job doing an approved start, stop or restart, to follow with <c>job.status</c>.</param>
public sealed record StackReply(bool Ok, string Message, string? Code = null, StackPlan? Plan = null, string? Job = null);

/// <summary>One compose project on the host, as the agent sees it for adoption.</summary>
/// <param name="Adopted">It's in the agent's registry.</param>
/// <param name="Problems">Why it can't be adopted (empty when it can, or is).</param>
/// <param name="Services">Its service names.</param>
/// <param name="Changes">
/// For an adopted project, what differs from the adoption, so the agent won't change it until it's accepted.
/// </param>
public sealed record StackProject(
    string Project,
    bool Adopted,
    string? Executor,
    string? Source,
    DateTimeOffset? AdoptedAt,
    IReadOnlyList<string> Services,
    IReadOnlyList<string> Problems,
    IReadOnlyList<string>? Changes = null);

/// <summary>One write call Docker could be asked for, and whether the agent's Docker path lets it through.</summary>
/// <param name="Call">For example <c>POST /containers/{id}/start</c>.</param>
/// <param name="State">One of <see cref="ProbeStates"/>.</param>
public sealed record WriteCall(string Call, string State);

public static class ProbeStates
{
    /// <summary>Docker itself answered (404 for the name that can't exist): the proxy let it through.</summary>
    public const string Allowed = "allowed";

    /// <summary>The proxy refused it (403).</summary>
    public const string Blocked = "blocked";

    /// <summary>Docker couldn't be asked, or answered something else.</summary>
    public const string Unknown = "unknown";
}

/// <summary>A widening change to the container settings that waits its 15 minutes on the agent's clock.</summary>
/// <param name="Kind">One of <see cref="StackSettingKinds"/>.</param>
/// <param name="Warning">
/// How its warning to the alert target went, one of <see cref="AgentAlertWarnings"/>. It takes effect only once that's
/// delivered; after a failed one, cancel it or ask again.
/// </param>
public sealed record StackPendingChange(
    string Kind, string Value, DateTimeOffset RequestedAt, DateTimeOffset EffectiveAt, string? Warning = null);

public static class StackSettingKinds
{
    public const string AddFolder = "add-folder";
    public const string RemoveFolder = "remove-folder";
    public const string AddProtected = "add-protected";
    public const string RemoveProtected = "remove-protected";
    public const string WritesOn = "writes-on";
    public const string WritesOff = "writes-off";

    /// <summary>Lets Rigging recreate adopted apps' containers on new images (updates). Needs writes on too.</summary>
    public const string UpdatesOn = "updates-on";
    public const string UpdatesOff = "updates-off";

    /// <summary>Changes that give Rigging more power, so they wait 15 minutes and warn the alert target.</summary>
    public static bool IsWidening(string kind) => kind is AddFolder or RemoveProtected or WritesOn or UpdatesOn;
}

/// <summary><c>stack.settings</c>: one change to the agent's container settings, or cancelling a waiting one.</summary>
public sealed record StackSettingsArgs(string Kind, string Value = "", bool Cancel = false);

/// <summary><c>stack.status</c>: what the agent allows and could do on this host.</summary>
/// <param name="WritesAvailable">The proxy lets through every write call stage 2 needs.</param>
/// <param name="ProxyLines">The exact lines to add to the socket proxy's <c>command:</c> to allow them.</param>
/// <param name="DefaultProtected">The built-in protected images, which can't be removed.</param>
/// <param name="Protected">The ones an admin added.</param>
/// <param name="AlertsWorking">The agent's alert target works (writes need it).</param>
/// <param name="Now">The agent's clock, for counting down a cool-down.</param>
public sealed record StackStatus(
    IReadOnlyList<StackProject> Projects,
    IReadOnlyList<WriteCall> WriteCalls,
    bool WritesAvailable,
    IReadOnlyList<string> ProxyLines,
    IReadOnlyList<string> AllowedFolders,
    IReadOnlyList<string> DefaultProtected,
    IReadOnlyList<string> Protected,
    IReadOnlyList<StackPendingChange> Pending,
    bool AlertsWorking,
    DateTimeOffset Now,
    string? RegistryProblem = null,
    bool WritesOn = false,
    bool UpdatesOn = false);

/// <summary>What the disaster recovery export leaves where a value was.</summary>
public static class ComposeExport
{
    /// <summary>A required variable that isn't set, so Compose refuses to start until the value is filled in.</summary>
    public const string Blank = "${RIGGING_BLANKED:?left out of Rigging's export, fill it in}";
}

/// <summary>One compose file, blanked; <see cref="Text"/> is null when it isn't included, and <see cref="Note"/> says why.</summary>
/// <param name="Name">Where it is on the host, or its name in Arcane.</param>
public sealed record StackExportFile(string Name, string? Text, string? Note = null);

/// <summary><c>stack.export</c>: one project's compose files and the variable names of its <c>.env</c>, never a value.</summary>
/// <param name="Source">"adopted" or "arcane", or null when the agent has no compose file for it.</param>
public sealed record StackExportReply(
    string Project, string? Source, IReadOnlyList<StackExportFile> Files, IReadOnlyList<string> EnvNames, string? Problem = null);
