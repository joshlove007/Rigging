using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.Vpn;

/// <summary>What the VPN page asks of a host's agent: restart a VPN with its apps, or read its status again.</summary>
public sealed class VpnActions(
    IServiceScopeFactory scopes, AgentConnections agents, InventoryRefresh inventory, StatusService status, VpnWatch watch, TimeProvider time)
{
    public const string RestartAction = "vpn.restart";

    internal TimeSpan PollEvery { get; set; } = TimeSpan.FromSeconds(1.5);

    /// <summary>
    /// Restarts <paramref name="container"/>, then the apps using its network, and follows the agent's job until it ends.
    /// Audited. The agent does the order and the waiting, so closing the page doesn't leave it half done.
    /// </summary>
    public async Task<ServiceResult> RestartAsync(string hostId, string hostName, string container, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        var what = $"{VpnWatch.Clean(container)} on {AgentAudit.Agent(hostName, hostId)}";
        await AuditAsync(actor, RestartAction, what);

        JobResult result;
        try
        {
            var by = actor.Name.Length > 100 ? actor.Name[..100] : actor.Name;
            result = await agents.AskAsync<JobResult>(hostId, AgentOps.VpnRestart, new VpnRestartArgs(container, by), ct);
        }
        catch (AgentCallException e)
        {
            result = new(null, JobStates.Failed, e.Code == ChannelErrors.OpNotAllowed
                ? "This host's agent is too old to restart a VPN. Update it."
                : AgentMessages.Describe(e.Code));
        }

        var deadline = time.GetUtcNow() + TimeSpan.FromMinutes(25);
        while (result is { State: JobStates.Running, Id: { } id } && time.GetUtcNow() < deadline)
        {
            await Task.Delay(PollEvery, ct);
            try
            {
                result = await agents.AskAsync<JobResult>(hostId, AgentOps.JobStatus, new JobArgs(id), ct);
            }
            catch (AgentCallException)
            {
                // The agent's own connection may ride the VPN, or just dropped: ask again.
            }
        }

        var message = result.Message ?? "It's still running. Check again in a while.";
        await AuditAsync(actor, $"{RestartAction}.result", $"{what}: {result.State}. {message}");
        await CheckAsync(hostId, CancellationToken.None);
        status.MarkStale();
        return new(result.State == JobStates.Succeeded, message);
    }

    /// <summary>Reads the host's containers and VPN status now.</summary>
    public async Task CheckAsync(string hostId, CancellationToken ct)
    {
        await watch.ForgetReadingAsync(hostId, ct);
        await inventory.RefreshNowAsync(hostId, ct);
        await watch.SettledAsync(hostId).WaitAsync(ct);
    }

    private async Task AuditAsync(Actor actor, string action, string details)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        AgentAudit.Add(db, time, actor.Name, action, details, actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
    }
}
