namespace Rigging.Contracts;

// The agent's own container writes (docs/design-host-control.md, part A). Stage 1: the project registry, adopt and
// release (no Docker writes), the write-call probe, and the agent-side container settings (allowed folders, protected
// images). Projects are named by their compose project; the agent finds the containers itself.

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
}

/// <summary>
/// <c>stack.adopt</c> and <c>stack.release</c>. Without <see cref="Plan"/> the agent answers with the plan (what it
/// would do, in words, and its hash) and changes nothing; with the hash it was shown, it does it, if nothing moved.
/// </summary>
public sealed record StackArgs(string Project, string? Plan = null);

/// <summary>A plan, as the agent made it: words for people and a hash the admin's click approves.</summary>
/// <param name="Hash">Lower-case hex SHA-256 of the plan's canonical JSON.</param>
public sealed record StackPlan(string Op, string Project, string Hash, IReadOnlyList<string> Steps, DateTimeOffset MadeAt);

/// <summary>The answer to a stack op. <see cref="Code"/> is one of <see cref="StackCodes"/> when it refused.</summary>
public sealed record StackReply(bool Ok, string Message, string? Code = null, StackPlan? Plan = null);

/// <summary>One compose project on the host, as the agent sees it for adoption.</summary>
/// <param name="Adopted">It's in the agent's registry.</param>
/// <param name="Problems">Why it can't be adopted (empty when it can, or is).</param>
/// <param name="Services">Its service names.</param>
public sealed record StackProject(
    string Project,
    bool Adopted,
    string? Executor,
    string? Source,
    DateTimeOffset? AdoptedAt,
    IReadOnlyList<string> Services,
    IReadOnlyList<string> Problems);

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

    /// <summary>Changes that give Rigging more power, so they wait 15 minutes and warn the alert target.</summary>
    public static bool IsWidening(string kind) => kind is AddFolder or RemoveProtected or WritesOn;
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
    bool WritesOn = false);
