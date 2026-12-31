namespace Rigging.Agent.Edge;

/// <summary>
/// What the agent knows about its Caddy (<c>edge/edge.json</c> in the state folder). Caddy's whole configuration is
/// rendered from this, so nothing about it is read back from Caddy.
/// </summary>
/// <param name="HttpPort">Published for the redirect to HTTPS; only with port 443.</param>
/// <param name="BackPort">Published on this computer only, for a proxy in front; only without port 443.</param>
/// <param name="Image">The image it was last seen running.</param>
/// <param name="ProjectId">The Arcane project the agent made, the only one it ever removes.</param>
/// <param name="Deployed">It was seen running after a deploy.</param>
/// <param name="PullProjectId">The Arcane project made to download an update's image, until it's removed again.</param>
internal sealed record EdgeRecord(
    int HttpsPort, int? HttpPort, int? BackPort, string Image, string? ProjectId, bool Deployed, List<EdgeRouteRecord> Routes,
    string? PullProjectId = null);

/// <param name="Front">The reverse proxy on this host also sends this name to Caddy.</param>
/// <param name="CertificateFile">The certificate's file name, without <c>.crt</c> or <c>.key</c>.</param>
/// <param name="Problem">Why the last try for a certificate failed.</param>
/// <param name="AlertedAt">When the agent last said this certificate is about to run out.</param>
internal sealed record EdgeRouteRecord(
    string Name, string Scheme, string Host, int Port, string Description, bool Front, string? CertificateFile = null,
    DateTimeOffset? NotBefore = null, DateTimeOffset? NotAfter = null, string? Problem = null, DateTimeOffset? AlertedAt = null);
