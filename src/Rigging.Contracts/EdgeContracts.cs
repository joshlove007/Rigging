namespace Rigging.Contracts;

/// <summary>
/// Rigging's own Caddy on a host (docs/design-library.md §6.2): one Compose project the agent deploys through Arcane
/// when an admin asks, with its routes written by the agent alone. Its routes are reverse proxy rules under the
/// connection <see cref="ConnectionId"/>, saved and removed with <c>proxy.save</c> and <c>proxy.delete</c>.
/// </summary>
public static class EdgeNames
{
    public const string Project = "rigging-edge";
    public const string ConnectionId = ProviderCatalog.CaddyEdge;
}

public static class EdgeStates
{
    /// <summary>Not set up on this host.</summary>
    public const string None = "none";

    public const string Deploying = "deploying";
    public const string Running = "running";

    /// <summary>Set up, but its container isn't running.</summary>
    public const string Stopped = "stopped";

    /// <summary>The last try to set it up didn't work.</summary>
    public const string Failed = "failed";

    public const string Removing = "removing";
}

/// <summary>One name Caddy serves.</summary>
/// <param name="Destination">Where it sends the name, as entered: <c>http://192.168.1.10:2283</c>.</param>
/// <param name="Front">A reverse proxy on this host (DSM) also sends the name to Caddy, so it needs no port number.</param>
/// <param name="CertificateNotAfter">When its certificate runs out; null when it has none yet.</param>
/// <param name="CertificateProblem">Why the last try for a certificate failed.</param>
public sealed record EdgeRoute(
    string Name, string Destination, bool Front, DateTimeOffset? CertificateNotAfter, string? CertificateProblem, bool Issuing);

/// <summary><c>edge.status</c>.</summary>
/// <param name="State">One of <see cref="EdgeStates"/>.</param>
/// <param name="Message">How the last change to it went, or why it can't run.</param>
/// <param name="HttpsPort">The port it listens on, or would if set up now.</param>
/// <param name="BackPort">The plain HTTP port on this computer only, for a proxy in front; null on port 443.</param>
/// <param name="PortNote">Why it isn't port 443.</param>
/// <param name="OtherProxies">What on this host looks like a reverse proxy already.</param>
/// <param name="CanFront">A reverse proxy connection on this host can send a name on to Caddy.</param>
/// <param name="Problem">Why it can't be set up here, or why the last change to it didn't work.</param>
public sealed record EdgeStatus(
    string State, string? Message, int HttpsPort, int? HttpPort, int? BackPort, string? PortNote,
    IReadOnlyList<string> OtherProxies, bool CanFront, IReadOnlyList<EdgeRoute> Routes, string? Problem = null,
    bool UpdateAvailable = false);
