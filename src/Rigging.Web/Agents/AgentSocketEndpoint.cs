using System.Net.WebSockets;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Contracts.Channel;
using Rigging.Web.Data;
using Rigging.Web.Hosting;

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

        // Sockets that haven't proved who they are get a small quota per client and a global backstop, taken before
        // the upgrade and held for at most the hello timeout.
        var address = ClientAddress.Key(http.Connection.RemoteIpAddress);
        if (!connections.TryBeginHandshake(address))
        {
            http.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            return;
        }

        // The slot is held through the host lookup and the SQLite writes after the hello, so the whole handshake has
        // a deadline and the database a bounded busy wait; past either, the socket is dropped and the slot freed.
        WebSocket? socket = null;
        string? hostId, agentKey;
        PeerKey? peer;
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(http.RequestAborted, lifetime.ApplicationStopping);
        using var handshake = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
        handshake.CancelAfter(options.Value.HandshakeTimeout);
        var deadline = new HandshakeDeadline(time, options.Value.HandshakeTimeout);
        try
        {
            socket = await http.WebSockets.AcceptWebSocketAsync(new WebSocketAcceptContext
            {
                KeepAliveInterval = TimeSpan.FromSeconds(30),
                KeepAliveTimeout = TimeSpan.FromSeconds(30),
            });
            (hostId, agentKey, peer) = await HelloAsync(
                socket, db, connections, time, options.Value.HelloTimeout, deadline, log, handshake.Token);
        }
        catch (Exception ex) when (
            (ex is OperationCanceledException && handshake.IsCancellationRequested && !stop.IsCancellationRequested)
            || ex is TimeoutException or System.Data.Common.DbException)
        {
            LogRefused(log, ex is System.Data.Common.DbException ? "database busy during the handshake" : "handshake took too long");
            socket?.Abort();
            socket?.Dispose();
            return;
        }
        finally
        {
            connections.EndHandshake(address);
        }

        using (socket)
        using (peer)
        {
            if (hostId is not null)
            {
                connections.NoteSource(hostId, HostAddressDetection.FromConnection(http, HostAddressDetection.OwnGateways()));
            }

            if (hostId is null || !await connections.RunAsync(hostId, agentKey!, socket, peer!, stop.Token))
            {
                if (hostId is not null)
                {
                    LogRefused(log, "key replaced or host removed during hello");
                }

                await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, stop.Token);
            }
        }
    }

    private static async Task<(string? HostId, string? AgentKey, PeerKey? Peer)> HelloAsync(
        WebSocket socket, RiggingDb db, AgentConnections connections, TimeProvider time, TimeSpan timeout,
        HandshakeDeadline deadline, ILogger log, CancellationToken ct)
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
                return (null, null, null);
            }
        }

        var hello = bytes is null ? null : ChannelMessages.TryParse(bytes);
        if (hello is not { Kind: ChannelKinds.Hello })
        {
            LogRefused(log, "no hello");
            return (null, null, null);
        }

        deadline.Apply(db);
        var host = await db.Hosts.AsNoTracking().FirstOrDefaultAsync(h => h.Id == hello.HostId && !h.Removed, ct);
        if (host is null || !PeerKey.TryImport(host.AgentSigningKey, out var peer))
        {
            LogRefused(log, "unknown or removed host");
            return (null, null, null);
        }

        return await HandOverOnSuccessAsync(peer!, async () =>
        {
            var problem = ChannelMessages.Check(hello, peer!, host.Id, connections.Guard);
            if (problem is null or "stale" or "busy")
            {
                // Signed by the pinned key, so a hello refused only for its time still tells how far off the clock is
                // (NoteClock decides whether to believe it). A replayed one never does.
                connections.NoteClock(host.Id, hello.Ts, accepted: problem is null);
            }

            if (problem is not null)
            {
                LogRefused(log, problem);
                return (null, null);
            }

            // Targeted updates, not a save of the row read above: a re-pair may have changed the row since, and its
            // key and version must win. The version is only taken from a hello signed with the key that's still pinned.
            var now = time.GetUtcNow();
            var key = host.AgentSigningKey;
            deadline.Apply(db);
            await db.Hosts.Where(h => h.Id == host.Id && !h.Removed)
                .ExecuteUpdateAsync(s => s.SetProperty(h => h.LastSeenAt, now), ct);
            var version = ChannelMessages.ReadBody<AgentHello>(hello.Body)?.AgentVersion;
            if (version is not null && VersionPattern().IsMatch(version))
            {
                deadline.Apply(db);
                await db.Hosts.Where(h => h.Id == host.Id && !h.Removed && h.AgentSigningKey == key)
                    .ExecuteUpdateAsync(s => s.SetProperty(h => h.AgentVersion, version), ct);
            }

            // The last write can finish after the deadline (its timeout is rounded up, and SQLite's busy wait ignores
            // cancellation), so check once more while the key is still ours to dispose.
            deadline.ThrowIfExpired();
            return (host.Id, key);
        });
    }

    /// <summary>
    /// Runs the checks and writes that follow importing <paramref name="peer"/>. The caller gets the key only when
    /// they succeed (a host id comes back); when they refuse, run out of time or a write fails, it's disposed here.
    /// </summary>
    internal static async Task<(string? HostId, string? AgentKey, PeerKey? Peer)> HandOverOnSuccessAsync(
        PeerKey peer, Func<Task<(string? HostId, string? AgentKey)>> verify)
    {
        var handedOver = false;
        try
        {
            var (hostId, agentKey) = await verify();
            if (hostId is null)
            {
                return (null, null, null);
            }

            handedOver = true;
            return (hostId, agentKey, peer);
        }
        finally
        {
            if (!handedOver)
            {
                peer.Dispose();
            }
        }
    }
    /// <summary>
    /// One deadline for the whole handshake. Microsoft.Data.Sqlite runs commands synchronously and its busy wait
    /// ignores cancellation, so each SQL command gets only the time left (whole seconds, at least 1) as its timeout,
    /// and none starts once it's used up. A hello that comes late leaves less for the database, not more.
    /// </summary>
    internal sealed class HandshakeDeadline(TimeProvider time, TimeSpan budget)
    {
        private readonly long _start = time.GetTimestamp();

        public TimeSpan Left => budget - time.GetElapsedTime(_start);

        /// <exception cref="TimeoutException">The handshake is out of time.</exception>
        public void Apply(RiggingDb db)
        {
            ThrowIfExpired();
            db.Database.SetCommandTimeout(Math.Max(1, (int)Math.Ceiling(Left.TotalSeconds)));
        }

        /// <exception cref="TimeoutException">The handshake is out of time.</exception>
        public void ThrowIfExpired()
        {
            if (Left <= TimeSpan.Zero)
            {
                throw new TimeoutException("The agent handshake took too long.");
            }
        }
    }

    [GeneratedRegex(@"^[0-9A-Za-z.+_-]{1,64}$")]
    internal static partial Regex VersionPattern();

    [LoggerMessage(LogLevel.Warning, "Refused an agent connection: {Reason}")]
    private static partial void LogRefused(ILogger log, string reason);
}
