namespace Rigging.Contracts;

/// <summary>
/// The agent's named operations (docs/design.md §4.3). The control plane can read, and can ask for a change that
/// then waits for approval on the host; no operation changes anything by being called. The agent's Docker client
/// can't send anything but GET requests.
/// </summary>
public static class AgentOps
{
    public const string HostFacts = "host.facts";
    public const string InventoryList = "inventory.list";
    public const string InventoryGet = "inventory.get";
    public const string CertStatus = "cert.status";
    public const string DnsStatus = "dns.status";
    public const string DnsUpsert = "dns.upsert";

    /// <summary>
    /// Asks for a Library install plan, or how one is doing. Only the host's <c>plans approve</c> deploys.
    /// </summary>
    public const string LibraryDeploy = "library.deploy";

    public static readonly IReadOnlySet<string> ReadOnly = new HashSet<string>(StringComparer.Ordinal)
    {
        HostFacts, InventoryList, InventoryGet, CertStatus, DnsStatus,
    };

    /// <summary>Operations that only record a plan for <c>rigging-agent plans approve</c> on the host.</summary>
    public static readonly IReadOnlySet<string> Requests = new HashSet<string>(StringComparer.Ordinal)
    {
        DnsUpsert, LibraryDeploy,
    };

    public static bool IsCallable(string op) => ReadOnly.Contains(op) || Requests.Contains(op);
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
