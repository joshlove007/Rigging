using Rigging.Web.Agents;
using Rigging.Web.Status;

namespace Rigging.Web;

/// <summary>
/// The app status for the Apps page, the API and MCP: <c>builder.AddStatus()</c> in Program.cs, after <c>AddAgents()</c>
/// and before <c>AddRiggingApi()</c>.
/// </summary>
public static class StatusSetup
{
    public static void AddStatus(this WebApplicationBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.AddSingleton(sp => StatusProbes.For(sp.GetRequiredService<AgentConnections>()));
        builder.Services.AddSingleton(sp =>
        {
            var status = ActivatorUtilities.CreateInstance<StatusService>(sp);
            // A paired, connected or removed host, or its first inventory, shows on the Apps page at once.
            sp.GetRequiredService<HostChanges>().Changed += status.MarkStale;
            return status;
        });
        builder.Services.AddSingleton<IAppStatusSource>(sp => sp.GetRequiredService<StatusService>());
        builder.Services.AddHostedService(sp => sp.GetRequiredService<StatusService>());
    }
}
