using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Data;

namespace Rigging.Web.DnsRecords;

/// <summary>
/// Asks a host's agent for a DNS record and reads how its requests stand. The agent holds the zone and credential and
/// writes nothing until the request is approved on its host.
/// </summary>
internal static class DnsRecordRequests
{
    /// <summary>The agent's answer, or a sentence about why there's none. A request the agent took is audited.</summary>
    public static async Task<(DnsRequest? Request, string? Problem)> CreateAsync(
        RiggingDb db, AgentConnections connections, TimeProvider time, HostSummary host, string actor, DnsUpsertArgs args,
        string? address, CancellationToken ct)
    {
        try
        {
            var request = await connections.CallAsync<DnsRequest>(host.Id, AgentOps.DnsUpsert, args, ct);
            if (request is null)
            {
                return (null, Describe(ChannelErrors.BadResult));
            }

            if (request.Code is not null)
            {
                AgentAudit.Add(db, time, actor, "dns.requested",
                    $"{request.Name} {request.Type} {request.Target}, plan {request.Code} on {AgentAudit.Agent(host.Name, host.Id)}",
                    address);
                await db.SaveChangesAsync(ct);
            }

            return (request, null);
        }
        catch (AgentCallException e)
        {
            return (null, Describe(e.Code));
        }
    }

    public static async Task<(IReadOnlyList<DnsRequest> Requests, string? Problem)> ListAsync(
        AgentConnections connections, string hostId, CancellationToken ct)
    {
        try
        {
            var status = await connections.CallAsync<DnsStatus>(hostId, AgentOps.DnsStatus, null, ct);
            return (status?.Requests ?? [], null);
        }
        catch (AgentCallException e)
        {
            return ([], Describe(e.Code));
        }
    }

    private static string Describe(string code) => code switch
    {
        ChannelErrors.OpNotAllowed => "This host's agent is too old for DNS records. Update it.",
        ChannelErrors.NotConnected or ChannelErrors.Disconnected => "This host's agent isn't connected.",
        ChannelErrors.Timeout => "The agent didn't answer in time.",
        ChannelErrors.BadArgs => "Enter a name and a target.",
        _ => "The agent couldn't do that.",
    };
}
