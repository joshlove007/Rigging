namespace Rigging.Contracts;

/// <summary>
/// <c>compose.check</c> and <c>compose.deploy</c>: an admin's own compose file. The file and its <c>.env</c> travel
/// together, sealed to the agent's key (<see cref="ComposeSource"/>), so nothing in the middle can read a secret in
/// either. The agent checks it itself and deploys only what it built from it.
/// </summary>
/// <param name="Sealed">A <see cref="ComposeSource"/> as JSON, sealed for <see cref="Context"/>.</param>
/// <param name="Plan">For <c>compose.deploy</c>: <see cref="ComposeCheck.Plan"/> of the check the admin looked at.</param>
public sealed record ComposeArgs(string Project, string Sealed, string? Plan = null)
{
    /// <summary>The longest compose file and <c>.env</c>, in characters.</summary>
    public const int MaxText = 24_000;

    /// <summary>The most the file's JSON form, aliases written out, may be.</summary>
    public const int MaxDocument = 200_000;

    /// <summary>What the sealed source for a host is bound to.</summary>
    public static string Context(string hostId) => $"{hostId}|compose";
}

/// <summary>The compose file as a JSON document (the control plane reads the YAML), and the <c>.env</c> text.</summary>
public sealed record ComposeSource(string Document, string Env)
{
    // A record would print the .env; never let it reach a log line.
    public override string ToString() => "ComposeSource";
}

/// <summary>Something about a compose file, in plain words. A refused one stops the deploy; others are warnings.</summary>
public sealed record ComposeFinding(bool Refused, string Text, string? Service = null);

/// <summary>A service as the person wrote it (unresolved, so no <c>.env</c> value is in it).</summary>
public sealed record ComposeServiceInfo(string Name, string Image, IReadOnlyList<string> Ports, IReadOnlyList<string> Volumes);

/// <param name="OpensWayIn">
/// An image in it is a tunnel or remote-access client, so installing it needs step-up like the Cloudflare Tunnel does.
/// Matched by the image's name.
/// </param>
/// <summary>The answer to <c>compose.check</c>.</summary>
/// <param name="Configured">Whether this agent has an Arcane address and a readable API key.</param>
/// <param name="Plan">The hash of what would be deployed; null when something is refused.</param>
/// <param name="Message">Why nothing could be checked.</param>
public sealed record ComposeCheck(
    bool Configured, IReadOnlyList<ComposeFinding> Findings, IReadOnlyList<ComposeServiceInfo> Services,
    string? Plan = null, string? Message = null, bool OpensWayIn = false);
