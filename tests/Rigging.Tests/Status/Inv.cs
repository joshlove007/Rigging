using Rigging.Contracts;
using Rigging.Web.HomePort;
using Rigging.Web.Status;

namespace Rigging.Tests.Status;

/// <summary>Small builders for inventories and HomePort answers.</summary>
internal static class Inv
{
    public static readonly DateTimeOffset Now = new(2026, 12, 22, 8, 0, 0, TimeSpan.Zero);

    public static StatusOptions Options => new(Now);

    public static ContainerInfo Container(
        string name,
        string image = "example/app:1",
        string? project = null,
        string? service = null,
        PortBinding[]? ports = null,
        NetworkAttachment[]? networks = null,
        HealthState health = HealthState.None,
        ContainerState state = ContainerState.Running,
        RiskFlags? risk = null,
        string restartPolicy = "unless-stopped",
        long? exitCode = null,
        Dictionary<string, string>? labels = null,
        ExposedPort[]? exposed = null) =>
        new(
            $"id-{name}",
            name,
            state,
            health,
            restartPolicy,
            Now,
            new ImageInfo(image, null),
            project is null ? null : new ComposeInfo(project, service ?? name, null, [], null),
            ports ?? [],
            networks ?? [],
            [],
            labels is null ? [] : [.. labels.Keys],
            labels ?? new Dictionary<string, string>(),
            risk ?? NoRisk,
            exitCode,
            ExposedPorts: exposed);

    public static readonly RiskFlags NoRisk = new(false, false, false, false, false, []);

    public static PortBinding Port(string hostIp, int hostPort, int containerPort, string protocol = "tcp") =>
        new(hostIp, hostPort, containerPort, protocol);

    public static NetworkAttachment Net(string name, params string[] aliases) => new(name, "172.20.0.2", aliases);

    public static InventorySnapshot Snapshot(params ContainerInfo[] containers) => new(Now, containers);

    public static HostInventory Host(
        string id, InventorySnapshot snapshot, string[]? addresses = null, bool edge = false, string? edgeContainer = null) =>
        new(id, snapshot, addresses ?? [], edge, edgeContainer);

    /// <summary>HomePort's edge container, recognised by its image, on these networks.</summary>
    public static ContainerInfo Edge(params string[] networks) =>
        Container("homeport", "joshlove007/homeport:1", networks: [.. networks.Select(n => Net(n))]);

    /// <summary>HomePort's edge container on the host network.</summary>
    public static ContainerInfo EdgeOnHostNetwork() =>
        Container("homeport", "joshlove007/homeport:1", networks: [Net("host")], risk: NoRisk with { HostNetwork = true });

    public static GateApp Gate(string host, string upstream, string? summary = null, GateHealth health = GateHealth.Unknown) =>
        new(host, upstream, "signed-in", summary, health);

    public static HomePortSnapshot HomePort(params GateApp[] gates) => new(gates, [], Now, null);

    public static IReadOnlyList<AppStatus> Compute(HomePortSnapshot? homePort, params HostInventory[] hosts) =>
        AppStatusEngine.Compute(
            hosts, homePort, new Dictionary<string, IReadOnlyList<System.Net.IPAddress>>(),
            new Dictionary<string, CertificateStatus>(), Options);

    public static AppStatus App(this IReadOnlyList<AppStatus> statuses, string appId, string hostId = "h1") =>
        statuses.Single(s => s.AppId == appId && s.HostId == hostId);
}
