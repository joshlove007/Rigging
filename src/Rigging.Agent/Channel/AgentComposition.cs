using System.Runtime.InteropServices;
using Rigging.Contracts;

namespace Rigging.Agent.Channel;

/// <summary>Where the agent's operations come from. The one place to swap in the real inventory implementation.</summary>
internal static class AgentComposition
{
    public static IAgentOperations CreateOperations() => new StubAgentOperations();
}

/// <summary>Placeholder operations until the Docker inventory is wired in: real host facts, no containers.</summary>
internal sealed class StubAgentOperations : IAgentOperations
{
    public Task<HostFacts> HostFactsAsync(CancellationToken ct) => Task.FromResult(new HostFacts(
        AgentVersion.Current,
        RuntimeInformation.OSDescription,
        RuntimeInformation.OSArchitecture.ToString().ToLowerInvariant(),
        "unknown",
        null,
        null,
        DateTimeOffset.UtcNow));

    public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct) =>
        Task.FromResult(new InventorySnapshot(DateTimeOffset.UtcNow, []));

    public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct) =>
        Task.FromResult<ContainerInfo?>(null);

    public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) =>
        Task.FromResult(new CertificateStatus(host, port, false, null, [], null, false, "not available yet"));
}
