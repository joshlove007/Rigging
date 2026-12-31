namespace Rigging.Agent.Docker;

/// <summary>A change to one container or network: the only ones the agent can make.</summary>
internal enum ContainerWrite { Start, Stop, Restart, Remove, RemoveNetwork }

/// <summary>How Docker answered a change.</summary>
internal enum WriteOutcome
{
    Done,

    /// <summary>It was already started or stopped.</summary>
    Already,

    /// <summary>There's no such container any more.</summary>
    Gone,

    /// <summary>The Docker socket proxy doesn't let this call through.</summary>
    Blocked,

    /// <summary>Docker refused or failed, or didn't answer.</summary>
    Failed,
}

/// <param name="Detail">Docker's own words, for the agent's log only.</param>
internal sealed record WriteAnswer(WriteOutcome Outcome, string? Detail = null);

/// <summary>What changes containers. <see cref="DockerWriteClient"/> is the only real one; tests swap in their own.</summary>
internal interface IContainerWrites
{
    /// <param name="id">The full 64-character id of the container, or of the network for <see cref="ContainerWrite.RemoveNetwork"/>.</param>
    Task<WriteAnswer> WriteAsync(ContainerWrite write, string id, CancellationToken ct);
}
