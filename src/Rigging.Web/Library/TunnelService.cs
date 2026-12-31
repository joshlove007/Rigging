using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Data;
using Rigging.Web.Engine;

namespace Rigging.Web.Library;

/// <summary>
/// Installs a Cloudflare Tunnel connector through a host's Arcane. It can open a way in from the internet, so it asks to
/// confirm it's you, is audited, and alerts. The token is sealed to the host's agent and never kept, logged or audited
/// here.
/// </summary>
internal sealed class TunnelService(
    IServiceScopeFactory scopes, AgentConnections agents, LibraryService library, IConfirmCheck confirm, TimeProvider time)
{
    public const string Action = "library.tunnel";

    public async Task<LibraryDeployResult> InstallAsync(
        string hostId, string project, string pasted, Actor actor, string? sessionId, Action<LibraryDeployResult>? progress,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        LibraryDeployResult Refused(string message) => new(true, LibraryStates.Refused, Message: message);
        if (!await confirm.AllowsAsync(sessionId, ConfirmGroup.Installs, ct))
        {
            return Refused("Confirm it's you first.");
        }

        if (!LibraryRules.IsProjectName(project))
        {
            return Refused("Use a lowercase project name.");
        }

        if (TunnelRules.ReadToken(pasted) is not { } token)
        {
            return Refused("That isn't a tunnel token. Copy the token, or the whole command, from the tunnel's page in Cloudflare.");
        }

        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var host = await db.Hosts.AsNoTracking().Where(h => h.Id == hostId && !h.Removed)
            .Select(h => new { h.Id, h.Name, h.AgentSealingKey }).FirstOrDefaultAsync(ct);
        const string CantSeal = "This host's agent can't receive secrets. Update it and pair the host again.";
        if (host?.AgentSealingKey is not { } key || !SealedSecrets.IsSupported)
        {
            return Refused(CantSeal);
        }

        string box;
        try
        {
            box = SealedSecrets.Seal(key, token, TunnelArgs.Context(hostId));
        }
        catch (Exception e) when (e is CryptographicException or FormatException or ArgumentException)
        {
            return Refused(CantSeal);
        }

        var what = $"{project}, {AgentAudit.Agent(host.Name, host.Id)}";
        AgentAudit.Add(db, time, actor.Name, Action, what, actor.Address);
        await db.SaveChangesAsync(ct);

        LibraryDeployResult result;
        try
        {
            result = await agents.AskAsync<LibraryDeployResult>(hostId, AgentOps.TunnelDeploy, new TunnelArgs(project, box), ct);
        }
        catch (AgentCallException e)
        {
            result = Refused(AgentMessages.Describe(e.Code));
        }

        result = await library.FollowAsync(hostId, result, progress, ct);
        AgentAudit.Add(db, time, actor.Name, $"{Action}.result", $"{what}: {result.State}. {result.Message}", actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        return result;
    }
}
