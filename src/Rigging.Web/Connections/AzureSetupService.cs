using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Engine;
using Rigging.Web.Status;

namespace Rigging.Web.Connections;

/// <summary>
/// "Sign in with Azure" for Azure DNS, run by a host's agent: the account's tokens stay on the agent and Rigging only
/// sees the code to type, the zones, and the result.
/// </summary>
public sealed class AzureSetupService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, StatusService status, TimeProvider time)
{
    private const string UpdateAgent = "Update this host's agent to sign in with Azure.";
    private static readonly TimeSpan CreateTimeout = TimeSpan.FromMinutes(4);

    /// <param name="tenant">A tenant id or domain; null for the account's own.</param>
    /// <param name="clientId">The public client to sign in with; null for the default (the Azure CLI's).</param>
    public async Task<AzureSignIn> StartSignInAsync(
        string hostId, string? tenant, string? clientId, Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        AzureSignIn Problem(string message) => new(null, null, null, time.GetUtcNow(), 0, message);
        if (await AuditAsync(hostId, actor, "azure.signin", "", ct) is not { } problem)
        {
            try
            {
                return await agents.AskAsync<AzureSignIn>(
                    hostId, AgentOps.AzureSignIn, new AzureSignInArgs(tenant, clientId), ct, TimeSpan.FromSeconds(45));
            }
            catch (AgentCallException e)
            {
                return Problem(Describe(e));
            }
        }

        return Problem(problem);
    }

    /// <summary>Call every <see cref="AzureSignIn.IntervalSeconds"/> until it isn't <see cref="AzureSignInStates.Pending"/>.</summary>
    public async Task<AzureSignInStatus> GetSignInAsync(string hostId, string sessionId, CancellationToken ct)
    {
        try
        {
            // Listing zones across many subscriptions takes a while.
            return await agents.AskAsync<AzureSignInStatus>(
                hostId, AgentOps.AzureStatus, new AzureSessionArgs(sessionId), ct, TimeSpan.FromSeconds(90));
        }
        catch (AgentCallException e)
        {
            return new(AzureSignInStates.Failed, Describe(e), []);
        }
    }

    public async Task CancelAsync(string hostId, string sessionId, CancellationToken ct)
    {
        try
        {
            await agents.AskAsync<ConnectionReply>(hostId, AgentOps.AzureCancel, new AzureSessionArgs(sessionId), ct);
        }
        catch (AgentCallException)
        {
            // The agent drops the sign-in by itself after a while.
        }
    }

    /// <summary>
    /// Creates the app registration with DNS Zone Contributor on <paramref name="zones"/> only, saves it to the agent and
    /// tests it. The reply's <see cref="ConnectionReply.Id"/> is the connection's key.
    /// </summary>
    /// <param name="zones"><see cref="AzureZone.Line"/> of each chosen zone.</param>
    /// <param name="connectionKey">An existing Azure DNS connection on this host to replace; null adds one.</param>
    public async Task<ConnectionReply> CreateAsync(
        string hostId, string sessionId, string name, IReadOnlyList<string> zones, string? connectionKey, int? ttl,
        Actor actor, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(zones);
        string? id = null;
        if (connectionKey is not null)
        {
            if (!connectionKey.StartsWith(hostId + "/", StringComparison.Ordinal))
            {
                return new(false, "That connection is kept by another host.");
            }

            id = connectionKey[(hostId.Length + 1)..];
        }

        var chosen = string.Join(", ", zones.Select(z => z.Split('/')[^1]));
        if (await AuditAsync(hostId, actor, "azure.create", $"DNS zones {Short(chosen)}", ct) is { } problem)
        {
            return new(false, problem);
        }

        ConnectionReply reply;
        try
        {
            reply = await agents.AskAsync<ConnectionReply>(hostId, AgentOps.AzureCreate,
                new AzureCreateArgs(sessionId, name, zones, id, ttl), ct, CreateTimeout);
        }
        catch (AgentCallException e)
        {
            reply = new(false, e.Code is ChannelErrors.Timeout ? "The agent is still working; check the connections in a minute." : Describe(e));
        }

        await AuditAsync(hostId, actor, reply.Ok ? "azure.create.result" : "azure.create.failed", Short(reply.Message),
            CancellationToken.None);
        status.MarkStale();
        return reply with { Id = reply.Id is { } made ? $"{hostId}/{made}" : null };
    }

    // Recorded before it's sent; returns why it can't be.
    private async Task<string?> AuditAsync(string hostId, Actor actor, string action, string what, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return "There's no such host.";
        }

        AgentAudit.Add(db, time, actor.Name, action, $"{what} on {AgentAudit.Agent(host.Name, host.Id)}".TrimStart(), actor.Address);
        await db.SaveChangesAsync(CancellationToken.None);
        return null;
    }

    private static string Describe(AgentCallException e) =>
        e.Code == ChannelErrors.OpNotAllowed ? UpdateAgent : AgentMessages.Describe(e.Code);

    private static string Short(string text) => text.Length <= 200 ? text : text[..200];
}
