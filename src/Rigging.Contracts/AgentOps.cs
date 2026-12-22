namespace Rigging.Contracts;

/// <summary>
/// The agent's named operations (docs/design.md §4.3). v0 has read operations only; the agent's Docker client can't
/// send anything but GET requests.
/// </summary>
public static class AgentOps
{
    public const string HostFacts = "host.facts";
    public const string InventoryList = "inventory.list";
    public const string InventoryGet = "inventory.get";
    public const string CertStatus = "cert.status";

    public static readonly IReadOnlySet<string> ReadOnly = new HashSet<string>(StringComparer.Ordinal)
    {
        HostFacts, InventoryList, InventoryGet, CertStatus,
    };
}

/// <summary>
/// What the agent can do, independent of how requests reach it. The channel dispatches to this; the inventory code
/// implements it.
/// </summary>
public interface IAgentOperations
{
    Task<HostFacts> HostFactsAsync(CancellationToken ct);

    Task<InventorySnapshot> InventoryListAsync(CancellationToken ct);

    /// <summary>One container by id or name, or null when there's no such container.</summary>
    Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct);

    Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct);
}
