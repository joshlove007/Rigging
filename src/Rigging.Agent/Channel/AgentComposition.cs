using Rigging.Agent.Inventory;
using Rigging.Contracts;

namespace Rigging.Agent.Channel;

/// <summary>Where the agent's operations come from: the read-only Docker inventory.</summary>
internal static class AgentComposition
{
    /// <exception cref="NotSupportedException">The Docker endpoint in the environment isn't one the agent supports.</exception>
    public static IAgentOperations CreateOperations() => AgentOperations.FromEnvironment();
}
