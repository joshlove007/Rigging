using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Certificates;
using Rigging.Agent.Docker;
using Rigging.Agent.Network;
using Rigging.Contracts;

namespace Rigging.Agent.Inventory;

/// <summary>
/// The agent's read operations (docs/design.md §4.3): host facts, the container inventory and certificate probes.
/// Everything goes through the GET-only <see cref="DockerClient"/>.
/// </summary>
internal sealed partial class AgentOperations(DockerClient docker, TimeProvider time) : IAgentOperations, IDisposable
{
    // Bind mounts of these paths, or of a folder above them, hand a container the Docker socket.
    private readonly IReadOnlyList<string> daemonSockets = ContainerMapper.DaemonSockets(Environment.GetEnvironmentVariable("DOCKER_HOST"));

    /// <summary>Operations on the Docker daemon named by <c>DOCKER_HOST</c>, or the platform default.</summary>
    public static AgentOperations FromEnvironment() => new(DockerClient.FromEnvironment(), TimeProvider.System);

    public static string AgentVersion { get; } = typeof(AgentOperations).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>Where Docker is, for messages.</summary>
    public string DockerEndpoint => docker.Endpoint;

    public async Task<HostFacts> HostFactsAsync(CancellationToken ct)
    {
        var version = await docker.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, ct);
        // The host's OS and architecture as the daemon reports them: the agent's own are its container image's.
        var info = await docker.GetJsonAsync("/info", DockerJson.Default.DockerSystemInfo, ct);
        return new HostFacts(
            AgentVersion,
            NullIfBlank(info?.OperatingSystem) ?? "unknown",
            NullIfBlank(info?.Architecture) ?? "unknown",
            version?.Version ?? "unknown",
            ComposeVersion: null,
            DiskFreeBytes(),
            time.GetUtcNow(),
            Health.Read(info, await OwnMountsAsync(ct)) with { UnusedImageBytes = measured?.Images.UnusedBytes },
            Addresses.Read());
    }

    public async Task<FirewallReport> FirewallPlanAsync(CancellationToken ct)
    {
        var version = await docker.GetJsonAsync("/version", DockerJson.Default.DockerVersionInfo, ct);
        var networks = await docker.GetJsonAsync("/networks", DockerJson.Default.IReadOnlyListDockerNetwork, ct) ?? [];
        var mounts = await OwnMountsAsync(ct);
        return FirewallPlanner.Report(version?.Version, networks, Evidence.Read(), mounts.GetValueOrDefault(Evidence.Folder), time.GetUtcNow());
    }

    /// <summary>Reads the host's firewall report; a test swaps in its own folder.</summary>
    internal FirewallEvidence Evidence { get; init; } = FirewallEvidence.Live;

    /// <summary>Reads host health; a test swaps in its own files.</summary>
    internal HostHealthReader Health { get; init; } = HostHealthReader.Live;

    /// <summary>Reads the host's own addresses; a test swaps in its own interfaces.</summary>
    internal HostAddressReader Addresses { get; init; } = HostAddressReader.Live;

    // Where the agent's own mounts come from on the host, from its own container's inspect (the hostname Docker gives
    // a container is its short id). Only labels for the disks, so any problem just leaves them out.
    public async Task<IReadOnlyDictionary<string, string>> OwnMountsAsync(CancellationToken ct)
    {
        try
        {
            if (await OwnContainerAsync(ct) is not { } container)
                return new Dictionary<string, string>();
            return (container.Mounts ?? []).Where(m => m is { Type: "bind" or "volume", Source.Length: > 0 })
                .GroupBy(m => m.Destination, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.First().Source!, StringComparer.Ordinal);
        }
        catch (Exception e) when (IsItemFailure(e))
        {
            return new Dictionary<string, string>();
        }
    }

    // The agent's own container, when it runs in one Docker knows. The hostname Docker gives a container is its short id;
    // with host networking it's the host's, which could name some other container, so only a container whose id starts
    // with it is taken.
    private async Task<DockerContainer?> OwnContainerAsync(CancellationToken ct)
    {
        var self = OwnHostName();
        if (string.IsNullOrEmpty(self) || !ContainerId().IsMatch(self))
            return null;
        var container = await docker.GetJsonAsync($"/containers/{Uri.EscapeDataString(self)}/json", DockerJson.Default.DockerContainer, ct);
        return container is not null && container.Id.StartsWith(self, StringComparison.Ordinal) ? container : null;
    }

    /// <summary>The name this process's machine or container has (a test sets it).</summary>
    internal Func<string?> OwnHostName { get; init; } = () => Environment.GetEnvironmentVariable("HOSTNAME");

    /// <summary>The gateways this process routes through (a test sets them).</summary>
    internal Func<IReadOnlyList<string>> DefaultGateways { get; init; } = Edge.EdgeOperations.DefaultGateways;

    // The container's gateway on the network, only when it's the bridge's own address as the network records it.
    private static string? BridgeAddress(DockerNetwork network, string? gateway) =>
        IPAddress.TryParse(gateway, out var address)
        && (network.IPAM?.Config ?? []).Any(c => IPAddress.TryParse(c?.Gateway?.Split('/')[0], out var own) && own.Equals(address))
            ? gateway
            : null;

    // With inhibit_ipv4 Docker gives the bridge no address, so the "gateway" is whatever else has it. Docker reads the
    // option as a boolean.
    private static bool HostHasAddress(DockerNetwork network) =>
        network.Options?.GetValueOrDefault("com.docker.network.bridge.inhibit_ipv4") is null or "0" or "f" or "F" or "false" or "FALSE" or "False";

    /// <summary>
    /// The Docker host's own address on a bridge network the agent's container is on: the way to the host's published
    /// ports when its LAN address isn't known. Only what Docker says about this container and that network; null when
    /// the agent isn't in such a container, or Docker can't say.
    /// </summary>
    public async Task<string?> HostGatewayAsync(CancellationToken ct)
    {
        try
        {
            if ((await OwnContainerAsync(ct))?.NetworkSettings?.Networks is not { } attached)
                return null;
            var networks = await docker.GetJsonAsync("/networks", DockerJson.Default.IReadOnlyListDockerNetwork, ct) ?? [];
            var routed = DefaultGateways();
            // Only a bridge's own address is the host: on macvlan and ipvlan the gateway is the router, so it can be on a
            // bridge told to give the host no address, and Docker can be told to send a bridge's containers elsewhere
            // (default-gateway). An internal network can't reach what other networks publish.
            return networks
                .Where(n => n is { Driver: "bridge", Internal: false, Name: not null } && attached.ContainsKey(n.Name) && HostHasAddress(n))
                .Select(n => BridgeAddress(n, attached[n.Name!]?.Gateway))
                .Where(g => IPAddress.TryParse(g, out var address) && LanAddresses.IsLan(address))
                .OrderByDescending(g => routed.Contains(g!, StringComparer.Ordinal))
                .ThenBy(g => g, StringComparer.Ordinal)
                .FirstOrDefault();
        }
        catch (Exception e) when (IsItemFailure(e) || e is HttpRequestException)
        {
            return null;
        }
    }

    public async Task<InventorySnapshot> InventoryListAsync(CancellationToken ct)
    {
        var at = time.GetUtcNow();
        var started = time.GetTimestamp();
        var summaries = await docker.GetJsonAsync("/containers/json?all=1", DockerJson.Default.IReadOnlyListDockerContainerSummary, ct) ?? [];
        var lookups = new Lookups(docker);
        var containers = new List<ContainerInfo>();
        foreach (var summary in summaries.Where(s => ContainerId().IsMatch(s.Id)))
        {
            // One odd container never fails the list: if it can't be inspected it's reported from the list entry
            // alone. A container removed between the list and the inspect is just left out.
            try
            {
                if (await InspectAsync(summary.Id, lookups, ct) is { } container)
                    containers.Add(container);
            }
            catch (Exception e) when (IsItemFailure(e))
            {
                containers.Add(ContainerMapper.FromSummary(summary));
            }
        }

        var budget = InventoryDeadline - time.GetElapsedTime(started);
        var networks = await NetworksAsync(budget < NetworksTimeout ? budget : NetworksTimeout, ct);
        return new InventorySnapshot(at, [.. containers.OrderBy(c => c.Name, StringComparer.Ordinal)], networks);
    }

    /// <summary>
    /// How long a whole inventory may take before the optional parts are skipped. The control plane gives up on the
    /// call after 30 seconds by default, so this leaves room to send the containers already read.
    /// </summary>
    internal TimeSpan InventoryDeadline { get; init; } = TimeSpan.FromSeconds(25);

    /// <summary>The most the optional network list may take, whatever is left of <see cref="InventoryDeadline"/>.</summary>
    internal TimeSpan NetworksTimeout { get; init; } = TimeSpan.FromSeconds(5);

    // The networks never fail the inventory either: if Docker won't list them in time, answers oddly or drops the
    // connection, they're just not known (null). Only the caller's cancellation ends the inventory here.
    private async Task<IReadOnlyList<NetworkInfo>?> NetworksAsync(TimeSpan timeout, CancellationToken ct)
    {
        if (timeout <= TimeSpan.Zero)
            return null;

        using var local = new CancellationTokenSource(timeout, time);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, local.Token);
        try
        {
            return ContainerMapper.MapHostNetworks(await docker.GetJsonAsync("/networks", DockerJson.Default.IReadOnlyListDockerNetwork, linked.Token));
        }
        catch (Exception e) when (IsItemFailure(e) || e is HttpRequestException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<ProjectNetwork>> ProjectNetworksAsync(string project, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(project);
        var networks = await docker.GetJsonAsync("/networks", DockerJson.Default.IReadOnlyListDockerNetwork, ct) ?? [];
        return [.. networks
            .Where(n => n is { Id.Length: > 0, Name.Length: > 0 } && n.Labels?.GetValueOrDefault("com.docker.compose.project") == project)
            .Select(n => new ProjectNetwork(n.Id!, n.Name!))
            .OrderBy(n => n.Name, StringComparer.Ordinal)];
    }

    public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(idOrName);
        var name = idOrName.TrimStart('/');
        return ContainerIdOrName().IsMatch(name) ? InspectAsync(name, new Lookups(docker), ct) : Task.FromResult<ContainerInfo?>(null);
    }

    /// <summary>
    /// <c>docker diff</c>, summed up without the noise. The inspect first tells a missing container from one with no
    /// changes, which Docker may answer with <c>null</c>. Not <c>?size=true</c>: Docker sums the layer for that, which
    /// is slow on a big one, and the size counts the noise too.
    /// </summary>
    public async Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(idOrName);
        var name = idOrName.TrimStart('/');
        if (!ContainerIdOrName().IsMatch(name))
            return null;
        var escaped = Uri.EscapeDataString(name);
        var container = await docker.GetJsonAsync($"/containers/{escaped}/json", DockerJson.Default.DockerContainer, ct);
        if (container is null)
            return null;
        var changes = await docker.GetJsonAsync($"/containers/{escaped}/changes", DockerJson.Default.IReadOnlyListDockerChange, ct) ?? [];
        return WritableLayers.Summarize(container.Name.TrimStart('/'), changes.Select(c => (c.Path, c.Kind)),
            container.Mounts?.Select(m => m.Destination) ?? []);
    }

    public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) =>
        CertificateProbe.ProbeAsync(host, port, ct);

    public void Dispose() => docker.Dispose();

    private async Task<ContainerInfo?> InspectAsync(string idOrName, Lookups lookups, CancellationToken ct)
    {
        var container = await lookups.Docker.GetJsonAsync($"/containers/{Uri.EscapeDataString(idOrName)}/json", DockerJson.Default.DockerContainer, ct);
        if (container is null)
            return null;

        var volumes = new Dictionary<string, DockerVolume>(StringComparer.Ordinal);
        foreach (var mount in container.Mounts ?? [])
        {
            if (mount is not { Type: "volume", Driver: "local", Name: { } volumeName })
                continue;

            // A local volume can be a bind mount of a host folder, so without its options the risk can't be told.
            if (await lookups.VolumeAsync(volumeName, ct) is not { } volume)
                return ContainerMapper.Uninspected(container);
            volumes[volumeName] = volume;
        }

        var reference = container.Config?.Image ?? "";
        var needsDigest = ImageDigests.FromReference(reference) is null;
        // The image is asked only when the reference pins no digest or the container lists no exposed ports of its own.
        var image = container.Image is { } imageId && (needsDigest || container.Config?.ExposedPorts is not { Count: > 0 })
            ? await lookups.ImageAsync(imageId, ct)
            : null;
        var digest = needsDigest ? ImageDigests.FromRepoDigests(reference, image?.RepoDigests) : null;
        // With cgroup 1 every container shares the host's cgroup namespace by default, so it says nothing there.
        var cgroupDefault = container.HostConfig?.CgroupnsMode == "host" && await lookups.CgroupVersionAsync(ct) == "1";
        return ContainerMapper.Map(container, volumes, digest, daemonSockets, image?.Config?.ExposedPorts, cgroupDefault);
    }

    // Docker answered, but not usefully for this one item (an error status, a hang, an oversized or malformed body).
    // Connection failures and the caller's cancellation still end the whole operation.
    private static bool IsItemFailure(Exception e) =>
        e is JsonException or InvalidDataException or TimeoutException or HttpRequestException { StatusCode: not null };

    private static string? NullIfBlank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    // The root of the host when it's mounted at /host (as the agent's compose file does), else the agent's own root.
    private static long? DiskFreeBytes()
    {
        try
        {
            var root = Directory.Exists("/host") ? "/host" : Path.GetPathRoot(Environment.CurrentDirectory) ?? "/";
            return new DriveInfo(root).AvailableFreeSpace;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    // Volumes and images are shared between containers, so each is fetched once per inventory.
    private sealed class Lookups(DockerClient docker)
    {
        private readonly Dictionary<string, DockerVolume?> volumes = new(StringComparer.Ordinal);
        private readonly Dictionary<string, DockerImage?> images = new(StringComparer.Ordinal);

        public DockerClient Docker => docker;

        private Task<string?>? cgroupVersion;

        // Asked once per inventory, and only when a container shares the host's cgroup namespace.
        public Task<string?> CgroupVersionAsync(CancellationToken ct) => cgroupVersion ??= ReadCgroupVersionAsync(ct);

        private async Task<string?> ReadCgroupVersionAsync(CancellationToken ct)
        {
            try
            {
                return (await docker.GetJsonAsync("/info", DockerJson.Default.DockerSystemInfo, ct))?.CgroupVersion;
            }
            catch (Exception e) when (IsItemFailure(e))
            {
                return null; // then sharing the host's cgroups is flagged
            }
        }

        public async Task<DockerVolume?> VolumeAsync(string name, CancellationToken ct)
        {
            if (volumes.TryGetValue(name, out var volume))
                return volume;
            try
            {
                volume = await docker.GetJsonAsync($"/volumes/{Uri.EscapeDataString(name)}", DockerJson.Default.DockerVolume, ct);
            }
            catch (Exception e) when (IsItemFailure(e))
            {
                volume = null; // the container is then reported as not inspected
            }

            return volumes[name] = volume;
        }

        public async Task<DockerImage?> ImageAsync(string imageId, CancellationToken ct)
        {
            if (!ImageId().IsMatch(imageId))
                return null;
            if (images.TryGetValue(imageId, out var image))
                return image;
            try
            {
                image = await docker.GetJsonAsync($"/images/{imageId}/json", DockerJson.Default.DockerImage, ct);
            }
            catch (Exception e) when (IsItemFailure(e))
            {
                image = null; // reported without a digest, and without the image's exposed ports
            }

            return images[imageId] = image;
        }
    }

    [GeneratedRegex(@"^[0-9a-f]{12,64}\z")]
    private static partial Regex ContainerId();

    // Docker's own rule for container names, which also covers ids.
    [GeneratedRegex(@"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}\z")]
    private static partial Regex ContainerIdOrName();

    [GeneratedRegex(@"^sha256:[0-9a-f]{64}\z")]
    private static partial Regex ImageId();
}
