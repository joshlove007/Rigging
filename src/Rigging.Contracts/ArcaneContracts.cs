namespace Rigging.Contracts;

/// <summary>A project as Arcane lists it.</summary>
/// <param name="ComposeName">The compose project name, from Arcane versions that say it.</param>
public sealed record ArcaneProject(
    string Id, string Name, string Status, int ServiceCount, int RunningCount, string? DirName = null,
    string? ComposeName = null)
{
    /// <summary>Whether this is the Arcane project of a compose project.</summary>
    public bool Is(string composeProject) =>
        ComposeName is { Length: > 0 } compose
            ? string.Equals(compose, composeProject, StringComparison.OrdinalIgnoreCase)
            : string.Equals(Name, composeProject, StringComparison.OrdinalIgnoreCase)
                || string.Equals(DirName, composeProject, StringComparison.OrdinalIgnoreCase);
}

/// <summary><c>arcane.projects</c>. <see cref="Problem"/> says why they couldn't be listed.</summary>
public sealed record ArcaneProjects(bool Configured, IReadOnlyList<ArcaneProject> Projects, string? Problem = null);

public enum AppAction { Start, Stop, Restart, Redeploy }

/// <summary>
/// <c>arcane.action</c> on one app: a compose project, or a standalone container by name. The agent finds its
/// containers itself.
/// </summary>
/// <param name="DiscardWritable">
/// Redeploy even though a container keeps data in its writable layer, which a recreate loses. Without it the agent
/// refuses such a redeploy, and one it can't check.
/// </param>
public sealed record AppActionArgs(AppAction Action, string? Project = null, string? Container = null, bool DiscardWritable = false);

/// <summary><c>arcane.app</c>: what Arcane knows about one app.</summary>
public sealed record ArcaneAppArgs(string? Project = null, string? Container = null);

/// <param name="WebUrl">Where Arcane is opened.</param>
/// <param name="Environment">Arcane's pages need it: <c>{WebUrl}/containers/{id}?env={Environment}</c>.</param>
/// <param name="Compose">The project's compose file, with secret-looking values masked.</param>
/// <param name="Env">The project's <c>.env</c>, masked the same way.</param>
public sealed record ArcaneAppInfo(
    bool Configured, string? Problem = null, string? WebUrl = null, string? ProjectUrl = null,
    string? ComposeFileName = null, string? Compose = null, string? Env = null, string? Environment = null);
