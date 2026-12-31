using Rigging.Contracts;

namespace Rigging.Web.Recovery;

// What records.json in the export holds. No passwords, keys or tokens: each field is picked out here by hand, so
// nothing secret that a later version adds to Rigging's own records gets in by itself.
internal sealed record RecoveryRecords(
    string Format,
    DateTimeOffset MadeAt,
    IReadOnlyList<RecoveryHost> Hosts,
    IReadOnlyList<RecoveryZone> Dns,
    IReadOnlyList<RecoveryProxyRule> ReverseProxy,
    IReadOnlyList<RecoveryPortal> HomePort,
    IReadOnlyList<RecoveryRouter> Routers,
    IReadOnlyList<RecoveryWiring> Wirings,
    IReadOnlyList<string> Missing);

internal sealed record RecoveryHost(
    string Name, DateTimeOffset? InventoryAt, string? OperatingSystem, string? DockerVersion, string? ComposeVersion,
    IReadOnlyList<string> Addresses, IReadOnlyList<RecoveryApp> Apps);

internal sealed record RecoveryApp(
    string Name, string Kind, IReadOnlyList<RecoveryContainer> Containers, string? ComposeFrom,
    IReadOnlyList<RecoveryComposeFile> ComposeFiles, IReadOnlyList<string> EnvNames);

/// <param name="File">Where it is in the export, or null when it isn't there.</param>
/// <param name="HostPath">Where it was on the host (or its name in Arcane).</param>
internal sealed record RecoveryComposeFile(string? File, string HostPath, string? Note);

/// <param name="Pinned">The image with its digest, which gets exactly this version again.</param>
internal sealed record RecoveryContainer(
    string Name, string? Service, string Image, string Pinned, string RestartPolicy,
    IReadOnlyList<PortBinding> Ports, IReadOnlyList<RecoveryMount> Mounts, IReadOnlyList<string> Networks);

internal sealed record RecoveryMount(string Kind, string Destination, string? Folder, string? Volume, bool ReadOnly);

internal sealed record RecoveryZone(string Zone, IReadOnlyList<RecoveryDnsRecord> Records, IReadOnlyList<string> FollowsPublicAddress);

internal sealed record RecoveryDnsRecord(string Name, string Type, IReadOnlyList<string> Values, long Ttl, string MadeBy);

internal sealed record RecoveryProxyRule(
    string Host, string Proxy, string Description, string Source, string Destination, bool MadeByRigging);

internal sealed record RecoveryPortal(string Name, string? Address, IReadOnlyList<RecoveryRoute> Routes, IReadOnlyList<RecoveryTab> Tabs);

internal sealed record RecoveryRoute(
    string Host, string? PathPrefix, string Upstream, string? Mode, string? WhoGetsIn, bool Enabled, bool Maintenance);

internal sealed record RecoveryTab(string Name, string Address, string? Category, bool Enabled, string? WhoSees);

internal sealed record RecoveryRouter(string Host, string Name, IReadOnlyList<PortForwardSpec> PortForwards);

/// <summary>What "Wire" made for an app: its address, DNS record and place in HomePort.</summary>
internal sealed record RecoveryWiring(
    string Host, string App, string Address, string? DnsName, string? DnsType, bool ReverseProxyRule, bool ThroughHomePortGate);
