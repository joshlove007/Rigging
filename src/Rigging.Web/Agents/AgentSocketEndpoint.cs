using System.Net.WebSockets;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Contracts.Channel;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>
/// <c>GET /agent/v1</c>: the agent's WebSocket. The first message must be a hello signed with the key pinned for that
/// host id; anything else, an unknown or removed host, or a bad signature closes the socket without saying why.
/// </summary>
internal static partial class AgentSocketEndpoint
{
    public static async Task HandleAsync(
        HttpContext http,
        RiggingDb db,
        AgentConnections connections,
        TimeProvider time,
        IOptions<AgentOptions> options,
        IHostApplicationLifetime lifetime,
        ILogger<AgentConnections> log)
    {
        if (!http.WebSockets.IsWebSocketRequest)
        {
            http.Response.StatusCode = StatusCodes.Status400BadRequest;
            return;
        }

        using var socket = await http.WebSockets.AcceptWebSocketAsync(new WebSocketAcceptContext
        {
            KeepAliveInterval = TimeSpan.FromSeconds(30),
            KeepAliveTimeout = TimeSpan.FromSeconds(30),
        });
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted, lifetime.ApplicationStopping);

        var (hostId, peer) = await HelloAsync(socket, db, connections, time, options.Value.HelloTimeout, log, stop.Token);
        if (hostId is null)
        {
            await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, stop.Token);
            return;
        }

        using (peer)
        {
            await connections.RunAsync(hostId, socket, peer!, stop.Token);
        }
    }

    private static async Task<(string? HostId, PeerKey? Peer)> HelloAsync(
        WebSocket socket, RiggingDb db, AgentConnections connections, TimeProvider time, TimeSpan timeout,
        ILogger log, CancellationToken ct)
    {
        byte[]? bytes;
        using (var wait = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            wait.CancelAfter(timeout);
            try
            {
                bytes = await ChannelSocket.ReceiveAsync(socket, 64 * 1024, wait.Token);
            }
            catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException)
            {
                return (null, null);
            }
        }

        var hello = bytes is null ? null : ChannelMessages.TryParse(bytes);
        if (hello is not { Kind: ChannelKinds.Hello })
        {
            LogRefused(log, "no hello");
            return (null, null);
        }

        var host = await db.Hosts.FirstOrDefaultAsync(h => h.Id == hello.HostId && !h.Removed, ct);
        if (host is null || !PeerKey.TryImport(host.AgentSigningKey, out var peer))
        {
            LogRefused(log, "unknown or removed host");
            return (null, null);
        }

        var problem = ChannelMessages.Check(hello, peer!, host.Id, connections.Guard);
        if (problem is not null)
        {
            peer!.Dispose();
            LogRefused(log, problem);
            return (null, null);
        }

        var version = ChannelMessages.ReadBody<AgentHello>(hello.Body)?.AgentVersion;
        host.AgentVersion = version is not null && VersionPattern().IsMatch(version) ? version : null;
        host.LastSeenAt = time.GetUtcNow();
        await db.SaveChangesAsync(ct);
        return (host.Id, peer);
    }

    [GeneratedRegex(@"^[0-9A-Za-z.+_-]{1,64}$")]
    internal static partial Regex VersionPattern();

    [LoggerMessage(LogLevel.Warning, "Refused an agent connection: {Reason}")]
    private static partial void LogRefused(ILogger log, string reason);
}
