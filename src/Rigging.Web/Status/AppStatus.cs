using System.Net;
using System.Text.Json.Serialization;
using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status.Catalog;

namespace Rigging.Web.Status;

// The wired status of one app (docs/design.md §6.2). Every column is structured data plus a short sentence (Text) for
// people. Container names, HomePort's rule summaries and tab names inside these are untrusted text: show them as text.

/// <summary>One host's inventory as input to <see cref="AppStatusEngine.Compute"/>.</summary>
/// <param name="Addresses">The host's own addresses (LAN IPs, host names) a gate upstream may use to reach it.</param>
/// <param name="EdgeOnThisHost">
/// HomePort's edge runs on this host. Only then can container names and aliases, <c>localhost</c> and
/// <c>host.docker.internal</c> upstreams match exactly, and only with the edge container known (below).
/// </param>
/// <param name="EdgeContainer">
/// The edge container's id or name on this host (implies <paramref name="EdgeOnThisHost"/>). When null on an edge
/// host, the single container the index recognises as HomePort is used; with none or several it's unknown.
/// </param>
public sealed record HostInventory(
    string HostId,
    InventorySnapshot Snapshot,
    IReadOnlyList<string> Addresses,
    bool EdgeOnThisHost = false,
    string? EdgeContainer = null)
{
    public bool IsEdgeHost => EdgeOnThisHost || EdgeContainer is not null;
}

public sealed record StatusOptions(DateTimeOffset Now)
{
    /// <summary>The public IPs app addresses should resolve to; empty means DNS isn't compared, only resolved.</summary>
    public IReadOnlyList<IPAddress> ExpectedPublicAddresses { get; init; } = [];

    public KnownAppIndex Index { get; init; } = KnownAppIndex.Default;
}

public sealed record AppStatus(
    [property: JsonPropertyOrder(-2)] string HostId,
    string AppId,
    string Name,
    AppKind Kind,
    IReadOnlyList<string> Containers,
    IReadOnlyList<KnownApp> Recognized,
    AddressStatus Address,
    IReadOnlyList<DnsCheck> Dns,
    IReadOnlyList<CertificateCheck> Certificates,
    RouteStatus Route,
    TabStatus Tab,
    SignInStatus SignIn,
    HealthStatus Health,
    BackupStatus Backups,
    IReadOnlyList<ExposureWarning> Exposure)
{
    /// <summary>The paired host's name, next to <see cref="HostId"/> for people reading the API; set by the status service.</summary>
    [JsonPropertyOrder(-1)]
    public string? HostName { get; init; }

    /// <summary>
    /// Every container stopped the way a stop leaves it, and nothing on the web leads here: it isn't listed as a problem.
    /// </summary>
    [JsonIgnore]
    public bool StoppedOnPurpose { get; init; }

    /// <summary>An admin said not to list it while it's down (<see cref="QuietApps"/>).</summary>
    [JsonIgnore]
    public bool Quiet { get; init; }

    /// <summary>The index entry when exactly one was recognised; it only ever suggests a name, icon and address.</summary>
    [JsonIgnore]
    public KnownApp? Known => Recognized.Count == 1 ? Recognized[0] : null;
}

public enum AddressState { None, Known, Unknown }

/// <summary>
/// The app's public host names, from HomePort gate routes that point at exactly this app. When
/// <see cref="State"/> is <see cref="AddressState.Unknown"/>, <see cref="Hosts"/> holds only the matches that were
/// certain (often none) and <see cref="AddressStatus.Text"/> says why.
/// </summary>
/// <param name="EdgeUnknown">Some route can't be matched because HomePort's edge container on this host isn't known.</param>
/// <param name="Maybe">Gate routes that may lead here but can't be confirmed. Only for the pages; not in the API.</param>
public sealed record AddressStatus(
    AddressState State, IReadOnlyList<string> Hosts, string Text,
    [property: JsonIgnore] bool EdgeUnknown = false,
    [property: JsonIgnore] IReadOnlyList<GateApp>? Maybe = null);

public enum DnsState { NotChecked, Resolves, WrongIp, DoesNotResolve }

public sealed record DnsCheck(string Host, DnsState State, IReadOnlyList<string> Addresses, string Text);

public enum CertificateState { NotChecked, Valid, Expiring, Invalid, NameMismatch, Unreachable }

public sealed record CertificateCheck(string Host, CertificateState State, int? DaysLeft, string? Issuer, string Text);

/// <summary>
/// <see cref="Routed"/>: at least one enabled route is served by the running gate. <see cref="Maintenance"/>: its served
/// routes all show HomePort's maintenance page. <see cref="NotServed"/>: routes are set up and enabled in HomePort, but
/// the running gate doesn't serve them (the gate proxy is off, there's no public URL, or they aren't loaded yet).
/// <see cref="Disabled"/>: HomePort has routes for it, but all are turned off.
/// </summary>
public enum RouteState { None, Routed, Maintenance, NotServed, Disabled, Unknown }

/// <summary>The gate routes that point at exactly this app, with HomePort's mode and rule summary.</summary>
public sealed record RouteStatus(RouteState State, IReadOnlyList<GateApp> Routes, string Text);

/// <summary>
/// <see cref="Found"/>: at least one enabled tab points at the app. <see cref="Disabled"/>: only tabs that are turned
/// off (hidden from everyone) do.
/// </summary>
public enum TabState { None, Found, Disabled, Unknown }

public sealed record TabStatus(TabState State, IReadOnlyList<Tab> Tabs, string Text);

/// <summary>v0 can't see inside an app, so what's configured is always unknown (v1 learns it from wiring records).</summary>
public enum SignInConfigured { Unknown }

public sealed record SignInStatus(SignInSupport Supports, SignInConfigured Configured, string? Notes, string Text);

/// <summary>
/// What Docker says about the app's containers. <see cref="NotRunning"/>: none is running. <see cref="PartlyRunning"/>:
/// some are and some aren't. Docker's health checks only count for running containers: a stopped container keeps its
/// last health status, which is stale, so the other values all mean every container is running. <see cref="Unknown"/>:
/// a running container couldn't be inspected, so whether it's healthy isn't known. Finished one-shot steps
/// (<see cref="HealthStatus.Finished"/>) aren't counted at all.
/// </summary>
public enum ContainerHealth { NoCheck, AllHealthy, Starting, SomeUnhealthy, NotRunning, PartlyRunning, Unknown }

/// <summary>
/// The app's health from all the evidence: Docker's health checks of its running containers and, for an app behind the
/// gate, the gate's check of its upstream. An app HomePort doesn't check is asked over HTTP by Rigging's own agent
/// instead (<see cref="AppChecks"/>). An app with a container that isn't running is <see cref="NotRunning"/> or
/// <see cref="PartlyRunning"/>, never <see cref="Unhealthy"/>. <see cref="Unknown"/>: nothing says how it is, because
/// the gate has routes but hasn't checked yet, or a container's health is unknown. An app whose containers have all
/// stopped is <see cref="NotRunning"/>, however they stopped.
/// </summary>
public enum HealthVerdict { NoCheck, Healthy, Starting, Unhealthy, NotRunning, Unknown, PartlyRunning }

/// <param name="Overall">The verdict from containers and the gate's or Rigging's own check together.</param>
/// <param name="Running">Containers running, out of <paramref name="Total"/>.</param>
/// <param name="Total">Containers meant to keep running: <paramref name="Finished"/> ones aren't counted.</param>
/// <param name="Finished">
/// One-shot steps of a running compose app that ran to completion (exit 0, restart policy <c>no</c> or
/// <c>on-failure</c>, no published port, no gate route to them), by name.
/// </param>
/// <param name="Gate">HomePort's health for the app's routes the gate serves, or null when it serves none.</param>
/// <param name="Check">Rigging's own check, for an app the gate doesn't list; null when it made none.</param>
/// <param name="GateStatusCode">
/// The HTTP status the app answered the gate's check with (a 5xx makes <paramref name="Gate"/> unhealthy); null when
/// the gate couldn't reach it or hasn't checked.
/// </param>
public sealed record HealthStatus(
    HealthVerdict Overall,
    ContainerHealth Containers,
    GateHealth? Gate,
    int? GateStatusCode,
    int Running,
    int Total,
    string Text,
    IReadOnlyList<string>? Finished = null,
    AppCheck? Check = null);

/// <summary>
/// What Arcane has backed up of the app's volumes and folders. <see cref="Unknown"/>: it couldn't be checked.
/// <see cref="NothingToBackUp"/>: the app keeps no data. <see cref="Partly"/>: some of it has no backup.
/// <see cref="None"/>: none of it has one.
/// </summary>
public enum BackupState { Unknown, NothingToBackUp, BackedUp, Partly, None }

/// <param name="LastBackup">The oldest of the newest backups of its volumes and folders that have one.</param>
/// <param name="Failed">The newest backup of something in it failed.</param>
public sealed record BackupStatus(BackupState State, string Text, DateTimeOffset? LastBackup = null, bool Failed = false);

/// <summary><see cref="NotInspected"/>: Docker couldn't inspect the container, so its exposure isn't known at all.</summary>
/// <summary>
/// What makes a container reachable or powerful. <see cref="RiggingAgentSocket"/> isn't a warning: Rigging's own agent with
/// the socket mounted read-only, as documented (it still names the socket). <see cref="PublicSubnet"/>: the container is
/// on a Docker network whose subnet is public address space.
/// </summary>
public enum ExposureKind { PublishedPort, DefaultBridge, Privileged, HostNetwork, HostPid, DockerSocket, Devices, CapAdd, NotInspected, RiggingAgentSocket, PublicSubnet }

/// <param name="HostIp">For published ports: the address it's bound to.</param>
/// <param name="BypassesGate">For published ports: the app also has a gate route, so this is a way around it.</param>
/// <param name="Network">For public subnets: the Docker network.</param>
/// <param name="Subnet">For public subnets: the network's subnet in public address space.</param>
/// <param name="SuggestedSubnet">For public subnets: a free private range to use instead, when Rigging found one.</param>
public sealed record ExposureWarning(
    ExposureKind Kind,
    string Container,
    string Text,
    string? HostIp = null,
    int? HostPort = null,
    bool BypassesGate = false,
    string? Network = null,
    string? Subnet = null,
    string? SuggestedSubnet = null);
