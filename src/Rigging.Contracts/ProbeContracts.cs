namespace Rigging.Contracts;

// probe.http (contract C25, docs/contract-health.md): whether an app answers HTTP on a port it publishes, for apps
// HomePort doesn't check. A target names a container and one of its published ports, never an address or a URL: the
// agent supplies the host's own LAN address itself. An answer is a status code and a time, never anything the app sent.

/// <param name="Container">The container's id or name, as the inventory has it.</param>
/// <param name="Port">A TCP port the host publishes for it.</param>
/// <param name="Path">The path asked for (<see cref="HealthPaths.IsValid"/>).</param>
public sealed record HttpProbeTarget(string Container, int Port, string Path);

public sealed record ProbeHttpArgs(IReadOnlyList<HttpProbeTarget> Targets)
{
    /// <summary>The most targets one request may name.</summary>
    public const int MaxTargets = 64;
}

public enum HttpProbeOutcome
{
    /// <summary>The app answered with an HTTP status.</summary>
    Answered,

    /// <summary>Something accepted the connection and no HTTP answer came in time.</summary>
    NoAnswer,

    /// <summary>The connection was refused.</summary>
    Refused,

    /// <summary>The agent couldn't connect at all, which says nothing about the app (a firewall, say).</summary>
    Unreachable,

    /// <summary>The agent doesn't know the host's LAN address, so it asked nothing.</summary>
    NoAddress,

    /// <summary>The container isn't running or doesn't publish that port on the LAN address, so it asked nothing.</summary>
    NotPublished,
}

public sealed record HttpProbeAnswer(HttpProbeTarget Target, HttpProbeOutcome Outcome, int? StatusCode = null, int? Milliseconds = null);

/// <summary>The answers that were ready in time; a target without one wasn't checked.</summary>
public sealed record HttpProbeReport(IReadOnlyList<HttpProbeAnswer> Answers);

public static class HealthPaths
{
    public const int MaxLength = 200;

    /// <summary>A path on the app itself: no other host, fragment, backslash, space or control character.</summary>
    public static bool IsValid(string? path) =>
        path is { Length: > 0 and <= MaxLength } && path[0] == '/' && !path.StartsWith("//", StringComparison.Ordinal)
        && !path.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c is '\\' or '#');
}
