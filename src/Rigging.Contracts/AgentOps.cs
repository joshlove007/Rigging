namespace Rigging.Contracts;

/// <summary>
/// The agent's named operations (docs/design.md §4.3). There's nothing else: no shell, no Docker passthrough, and the
/// agent's inventory client can't send anything but GET requests. The changes go through Azure DNS (the configured zone,
/// and only Rigging's own records), Arcane (bundled recipes, checked compose files and lifecycle actions) and, where an admin turned it on,
/// the agent's own start, stop, restart and remove of adopted projects (docs/design-host-control.md).
/// </summary>
public static class AgentOps
{
    public const string HostFacts = "host.facts";
    public const string InventoryList = "inventory.list";
    public const string InventoryGet = "inventory.get";

    /// <summary>What an app's containers keep in their writable layers: lost when they're recreated or removed.</summary>
    public const string InventoryWritable = "inventory.writable";

    /// <summary>CPU and memory of one app's running containers, as Docker counts them. Read only.</summary>
    public const string AppStats = "stats.app";

    /// <summary>What Docker's images, volumes and build cache take on the host. Read only.</summary>
    public const string DiskUsage = "disk.usage";

    /// <summary>Asks Arcane to remove unused images or build cache. Never volumes.</summary>
    public const string DiskCleanup = "disk.cleanup";

    public const string CertStatus = "cert.status";

    /// <summary>
    /// A plain GET of a port a container publishes, at the host's own LAN address; only the status comes back (contract C25).
    /// </summary>
    public const string ProbeHttp = "probe.http";

    /// <summary>Gets a certificate for a signing request through ACME DNS-01 (contract C26). The key never comes near it.</summary>
    public const string CertIssue = "cert.issue";

    /// <summary>
    /// The same at Let's Encrypt's staging service. Its own operation, so an agent that can't test refuses rather than
    /// order a real certificate.
    /// </summary>
    public const string CertIssueTest = "cert.issue.test";

    public const string DnsList = "dns.list";
    public const string DnsUpsert = "dns.upsert";
    public const string DnsDelete = "dns.delete";
    public const string DnsTxt = "dns.txt";

    /// <summary>Moves one A record (any owner, the apex and wildcards included) from one address to another, only while it is exactly the first (dynamic DNS).</summary>
    public const string DnsFollow = "dns.follow";

    /// <summary>Adds a record Rigging didn't make to, or takes it off, the agent's own dynamic DNS list.</summary>
    public const string DnsKeep = "dns.keep";

    /// <summary>Reads the agent's dynamic DNS list and the keeps still waiting.</summary>
    public const string DnsFollowList = "dns.follow.list";
    public const string SettingsGet = "settings.get";
    public const string SettingsSet = "settings.set";
    public const string SettingsTest = "settings.test";
    public const string JobStatus = "job.status";

    /// <summary>Installs a bundled recipe through Arcane, or says how an install is doing.</summary>
    public const string LibraryDeploy = "library.deploy";

    /// <summary>Checks an admin's own compose file and says what it would do. Changes nothing.</summary>
    public const string ComposeCheck = "compose.check";

    /// <summary>Deploys an admin's own compose file through Arcane, after the agent's own checks.</summary>
    public const string ComposeDeploy = "compose.deploy";

    /// <summary>Installs a Cloudflare Tunnel connector with a sealed token.</summary>
    public const string TunnelDeploy = "tunnel.deploy";

    public const string ArcaneProjects = "arcane.projects";

    /// <summary>Starts, stops, restarts or redeploys one app through Arcane.</summary>
    public const string ArcaneAction = "arcane.action";

    /// <summary>One app's Arcane project, links and masked compose file.</summary>
    public const string ArcaneApp = "arcane.app";

    /// <summary>What Arcane has backed up of each app's volumes and folders.</summary>
    public const string ArcaneBackups = "arcane.backups";

    /// <summary>Asks Arcane to back one app up now.</summary>
    public const string ArcaneBackup = "arcane.backup";

    /// <summary>The connections this agent holds, without their secrets.</summary>
    public const string ConnectionsList = "connections.list";

    public const string ConnectionsTest = "connections.test";
    public const string ConnectionsSave = "connections.save";
    public const string ConnectionsDelete = "connections.delete";

    /// <summary>Azure sign-in with a device code, kept in the agent's memory.</summary>
    public const string AzureSignIn = "azure.signin";

    public const string AzureStatus = "azure.status";
    public const string AzureCancel = "azure.cancel";

    /// <summary>Makes an app registration with a role on the chosen DNS zones and saves it.</summary>
    public const string AzureCreate = "azure.create";

    /// <summary>The rules of the reverse proxies this agent holds.</summary>
    public const string ProxyRules = "proxy.rules";

    public const string ProxySave = "proxy.save";
    public const string ProxyDelete = "proxy.delete";

    /// <summary>Whether Rigging's own Caddy is set up on this host, what it serves, and what setting it up would do.</summary>
    public const string EdgeStatus = "edge.status";

    /// <summary>Sets up Rigging's own Caddy as a Compose project through Arcane, or updates it.</summary>
    public const string EdgeDeploy = "edge.deploy";

    /// <summary>Removes Rigging's own Caddy and the certificates it kept.</summary>
    public const string EdgeRemove = "edge.remove";

    /// <summary>The router's status, devices and port forwards.</summary>
    public const string RouterOverview = "router.overview";

    public const string RouterForwardSave = "router.forward.save";
    public const string RouterForwardDelete = "router.forward.delete";

    /// <summary>
    /// Hands over the secret store's waiting recovery key, sealed, forgets it once it's saved, or unlocks the store with it.
    /// </summary>
    public const string StoreRecovery = "store.recovery";

    /// <summary>The agent's own alert target, without its secrets, and its latest deliveries.</summary>
    public const string AlertsGet = "alerts.get";

    /// <summary>Saves a new alert target as a pending change (test first, and 15 minutes when one already works).</summary>
    public const string AlertsSave = "alerts.save";

    /// <summary>Sends a test alert with a code to the pending target, or to the one in effect.</summary>
    public const string AlertsTest = "alerts.test";

    /// <summary>Takes the test alert's code, which makes the target count as working.</summary>
    public const string AlertsConfirm = "alerts.confirm";

    /// <summary>Asks to remove the alert target, which takes 15 minutes, with a warning to it.</summary>
    public const string AlertsRemove = "alerts.remove";

    /// <summary>Drops a pending change to the alert target, at once.</summary>
    public const string AlertsCancel = "alerts.cancel";

    /// <summary>The compose projects, what's adopted, which write calls the Docker path allows, and the container settings.</summary>
    public const string StackStatus = "stack.status";

    /// <summary>Records an existing compose project in the agent's registry. No Docker writes.</summary>
    public const string StackAdopt = "stack.adopt";

    /// <summary>Forgets an adopted project. No Docker writes.</summary>
    public const string StackRelease = "stack.release";

    /// <summary>Starts an adopted project's stopped containers, by a plan.</summary>
    public const string StackStart = "stack.start";

    /// <summary>Stops an adopted project's containers, by a plan.</summary>
    public const string StackStop = "stack.stop";

    /// <summary>Restarts an adopted project's containers, by a plan.</summary>
    public const string StackRestart = "stack.restart";

    /// <summary>Stops and deletes an adopted project's containers and networks, by a plan. Volumes stay.</summary>
    public const string StackRemove = "stack.remove";

    /// <summary>Changes the agent's container settings: allowed folders and protected images.</summary>
    public const string StackSettings = "stack.settings";

    /// <summary>
    /// One compose project's files for the disaster recovery export, their values blanked on the host, and the variable
    /// names in its <c>.env</c>.
    /// </summary>
    public const string StackExport = "stack.export";

    /// <summary>
    /// Asks each of the host's images' registries, read only and without signing in, which digest its tag points at now.
    /// </summary>
    public const string ImageUpdates = "images.updates";

    /// <summary>
    /// What each gluetun container's control server says about its tunnel, and the address this network goes out from.
    /// Read only: it sends GET requests, and reads no container's environment or logs.
    /// </summary>
    public const string VpnStatus = "vpn.status";

    /// <summary>Restarts a VPN container through Arcane, then the apps using its network.</summary>
    public const string VpnRestart = "vpn.restart";

    /// <summary>
    /// The host firewall rule this host needs, as scripts for the owner to apply, and whether the host's own report shows
    /// it in force. Read only: the agent never changes a firewall.
    /// </summary>
    public const string FirewallPlan = "firewall.plan";

    public static readonly IReadOnlySet<string> ReadOnly = new HashSet<string>(StringComparer.Ordinal)
    {
        HostFacts, InventoryList, InventoryGet, InventoryWritable, CertStatus, DnsList, SettingsGet, SettingsTest, JobStatus, ArcaneProjects,
        ConnectionsList, ConnectionsTest, AzureSignIn, AzureStatus, AzureCancel, ProxyRules, RouterOverview, ArcaneApp, ImageUpdates,
        AlertsGet, DnsFollowList, StackStatus, StackExport, ArcaneBackups, ComposeCheck, EdgeStatus, VpnStatus, ProbeHttp, AppStats, DiskUsage,
        FirewallPlan,
    };

    /// <summary>Operations that change something. The control plane audits each one.</summary>
    public static readonly IReadOnlySet<string> Changes = new HashSet<string>(StringComparer.Ordinal)
    {
        DnsUpsert, DnsDelete, DnsTxt, CertIssue, CertIssueTest, DnsFollow, DnsKeep, SettingsSet, LibraryDeploy, ComposeDeploy, TunnelDeploy, ArcaneAction, ArcaneBackup, ConnectionsSave, ConnectionsDelete, AzureCreate,
        ProxySave, ProxyDelete, RouterForwardSave, RouterForwardDelete, StoreRecovery,
        AlertsSave, AlertsTest, AlertsConfirm, AlertsRemove, AlertsCancel, StackAdopt, StackRelease, StackSettings,
        StackStart, StackStop, StackRestart, StackRemove, EdgeDeploy, EdgeRemove, VpnRestart, DiskCleanup,
    };

    public static bool IsCallable(string op) => ReadOnly.Contains(op) || Changes.Contains(op);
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

    /// <summary>One container's writable layer by id or name, or null when there's no such container.</summary>
    Task<WritableLayer?> WritableLayerAsync(string idOrName, CancellationToken ct);

    /// <summary>CPU and memory of the app's running containers.</summary>
    Task<AppStatsReport> AppStatsAsync(AppStatsArgs args, CancellationToken ct) => throw new NotSupportedException();

    /// <summary>What Docker uses on disk; without <paramref name="force"/> a measurement from the last day does.</summary>
    Task<DiskUsageReport> DiskUsageAsync(bool force, CancellationToken ct) => throw new NotSupportedException();

    /// <summary>
    /// Drops the kept measurement, after something was removed; <paramref name="stillClearing"/> when the removing may go
    /// on after this.
    /// </summary>
    void ForgetDiskUsage(bool stillClearing = false)
    {
    }

    /// <summary>Measures disk use now and then, for as long as the agent runs.</summary>
    Task KeepDiskUsageAsync(CancellationToken ct) => Task.CompletedTask;

    Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct);

    /// <summary>The host firewall rule for this host and whether it's in force (docs/design-isolation.md §4).</summary>
    Task<FirewallReport> FirewallPlanAsync(CancellationToken ct) =>
        throw new NotSupportedException();

    /// <summary>
    /// Where the agent's own mounts come from on the host, by their path inside the agent. Empty when it isn't known.
    /// </summary>
    Task<IReadOnlyDictionary<string, string>> OwnMountsAsync(CancellationToken ct) =>
        Task.FromResult<IReadOnlyDictionary<string, string>>(new Dictionary<string, string>());

    /// <summary>The networks Compose made for a project (they carry its label), so removing it can delete them.</summary>
    Task<IReadOnlyList<ProjectNetwork>> ProjectNetworksAsync(string project, CancellationToken ct) =>
        throw new NotSupportedException();
}

/// <summary>A network a compose project made: its full id and name.</summary>
public sealed record ProjectNetwork(string Id, string Name);
