namespace Rigging.Contracts;

/// <summary>A change the agent is making or made. Long ones are followed with <c>job.status</c>.</summary>
/// <param name="Id">Null when nothing was started.</param>
/// <param name="State">One of <see cref="JobStates"/>.</param>
/// <param name="Message">A sentence that's safe to show.</param>
public sealed record JobResult(string? Id, string State, string? Message = null);

public sealed record JobArgs(string Id);

public static class JobStates
{
    public const string Running = "running";
    public const string Succeeded = "succeeded";
    public const string Failed = "failed";

    /// <summary>The agent doesn't know the job (it restarted since).</summary>
    public const string Unknown = "unknown";
}
