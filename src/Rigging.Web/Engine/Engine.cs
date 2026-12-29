using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;

namespace Rigging.Web.Engine;

/// <summary>Who is asking, for the audit log. Pages get the name from <c>LiveSession.ActorAsync</c>.</summary>
public sealed record Actor(string Name, string? Address = null);

/// <summary>A done-or-not answer with a sentence for people.</summary>
public sealed record ServiceResult(bool Ok, string Message);

/// <summary>What Rigging says when an agent can't be asked.</summary>
public static class AgentMessages
{
    public static string Describe(string code) => code switch
    {
        ChannelErrors.OpNotAllowed => "This host's agent is too old for this. Update it.",
        ChannelErrors.NotConnected or ChannelErrors.Disconnected => "This host's agent isn't connected.",
        ChannelErrors.Timeout => "The agent didn't answer in time.",
        ChannelErrors.Busy => "The agent is busy. Try again in a moment.",
        ChannelErrors.BadArgs => "The agent didn't accept that. Check the values and that the agent is up to date.",
        _ => "The agent couldn't do that.",
    };

    /// <summary>An agent's answer to <paramref name="op"/>, never null.</summary>
    /// <exception cref="AgentCallException">It couldn't be asked, or answered nothing.</exception>
    public static async Task<T> AskAsync<T>(
        this AgentConnections agents, string hostId, string op, object? args, CancellationToken ct, TimeSpan? timeout = null)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(agents);
        var answer = timeout is { } wait
            ? await agents.CallAsync<T?>(hostId, op, args, wait, ct)
            : await agents.CallAsync<T?>(hostId, op, args, ct);
        return answer ?? throw new AgentCallException(ChannelErrors.BadResult);
    }
}
