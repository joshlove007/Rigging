using System.Globalization;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using Rigging.Agent.Certificates;
using Rigging.Agent.Inventory;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Channel;

/// <summary>
/// <c>rigging-agent run</c>'s connection to the control plane (docs/design.md §4.2): outbound only, a signed hello,
/// then signed answers to signed requests. Only <see cref="AgentOps.ReadOnly"/> operations are ever run. When the
/// connection drops it reconnects with backoff (1 s doubling to 60 s, with jitter).
/// </summary>
internal sealed class AgentChannel(
    PairingInfo pairing, SigningKey key, PeerKey controlPlane, IAgentOperations operations, TimeProvider time, TextWriter log)
{
    private const int MaxMessageBytes = 1024 * 1024;
    private static readonly TimeSpan MinDelay = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(30);

    private readonly ReplayGuard _guard = new(time);

    public Uri SocketUri
    {
        get
        {
            var builder = new UriBuilder(AgentPairing.Endpoint(new Uri(pairing.Url), ChannelPaths.Socket));
            builder.Scheme = builder.Scheme == "https" ? "wss" : "ws";
            return builder.Uri;
        }
    }

    /// <summary>Connects, serves, and reconnects until <paramref name="ct"/> is cancelled.</summary>
    public async Task RunAsync(Func<Uri, CancellationToken, Task<WebSocket>> connect, CancellationToken ct)
    {
        var delay = MinDelay;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (await RunOnceAsync(connect, ct))
                {
                    delay = MinDelay;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is WebSocketException or HttpRequestException or IOException or OperationCanceledException)
            {
                await WriteAsync($"connection failed: {ex.Message}");
            }

            if (ct.IsCancellationRequested)
            {
                break;
            }

            // Wait somewhere between half and all of the delay, so many agents don't reconnect in step.
            var wait = TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32(
                (int)delay.TotalMilliseconds / 2, (int)delay.TotalMilliseconds + 1));
            await WriteAsync($"reconnecting in {wait.TotalSeconds:0.#} s");
            try
            {
                await Task.Delay(wait, time, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            delay = delay * 2 > MaxDelay ? MaxDelay : delay * 2;
        }
    }

    /// <summary>
    /// One connection, until it closes. True when the control plane accepted the hello; false when it refused it (an
    /// unknown or removed host, or a bad signature).
    /// </summary>
    public async Task<bool> RunOnceAsync(Func<Uri, CancellationToken, Task<WebSocket>> connect, CancellationToken ct)
    {
        using var socket = await connect(SocketUri, ct);
        using var sendLock = new SemaphoreSlim(1, 1);
        var hello = ChannelMessages.Create(key, pairing.HostId, ChannelKinds.Hello, NewId(), null,
            new AgentHello(AgentOperations.AgentVersion), time.GetUtcNow());
        await ChannelSocket.SendAsync(socket, sendLock, hello, ct);

        if (!await AcceptedAsync(socket, ct))
        {
            await WriteAsync("Rigging refused this agent. Is the host removed, or was it paired again elsewhere?");
            await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, ct);
            return false;
        }

        await WriteAsync($"connected to {pairing.Url} as host {pairing.HostId}");

        // Requests run on the session's token, which is cancelled as soon as the connection ends, so a slow op can't
        // hold up reconnecting: nobody is left to read its answer anyway.
        using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var running = new List<Task>();
        try
        {
            while (true)
            {
                var bytes = await ChannelSocket.ReceiveAsync(socket, MaxMessageBytes, ct);
                if (bytes is null)
                {
                    break;
                }

                var message = ChannelMessages.TryParse(bytes);
                var problem = message is null ? "bad-message" : ChannelMessages.Check(message, controlPlane, pairing.HostId, _guard);
                if (problem is not null)
                {
                    await WriteAsync($"closing: a message from Rigging failed its check ({problem})");
                    await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, ct);
                    break;
                }

                if (message!.Kind == ChannelKinds.Request)
                {
                    running.RemoveAll(t => t.IsCompleted);
                    running.Add(AnswerAsync(socket, sendLock, message, session.Token));
                }
            }
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException)
        {
            // Dropped without a close handshake; that still counts as a session that worked.
        }
        finally
        {
            await session.CancelAsync();
            await Task.WhenAll(running);
        }

        await WriteAsync("disconnected");
        return true;
    }

    /// <summary>Runs one request and builds its signed response. Never runs an op outside the read-only set.</summary>
    internal async Task<ChannelEnvelope> HandleAsync(ChannelEnvelope request, CancellationToken ct)
    {
        ChannelResponse response;
        try
        {
            response = await DispatchAsync(request.Op, request.Body, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // The error text could hold anything (paths, names); only the code goes back.
            response = new ChannelResponse(false, Error: ChannelErrors.OpFailed);
        }

        return ChannelMessages.Create(key, pairing.HostId, ChannelKinds.Response, request.Id, request.Op, response, time.GetUtcNow());
    }

    private async Task<ChannelResponse> DispatchAsync(string? op, JsonElement args, CancellationToken ct)
    {
        if (op is null || !AgentOps.ReadOnly.Contains(op))
        {
            return new ChannelResponse(false, Error: ChannelErrors.OpNotAllowed);
        }

        switch (op)
        {
            case AgentOps.HostFacts:
                return Ok(await operations.HostFactsAsync(ct));
            case AgentOps.InventoryList:
                return Ok(await operations.InventoryListAsync(ct));
            case AgentOps.InventoryGet:
                var get = ChannelMessages.ReadBody<InventoryGetArgs>(args);
                return get is { IdOrName.Length: > 0 and <= 256 }
                    ? Ok(await operations.InventoryGetAsync(get.IdOrName, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.CertStatus:
                var cert = ChannelMessages.ReadBody<CertStatusArgs>(args);
                return cert is not null && CertificateProbe.IsValidTarget(cert.Host, cert.Port)
                    ? Ok(await operations.CertStatusAsync(cert.Host, cert.Port, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            default:
                return new ChannelResponse(false, Error: ChannelErrors.OpNotAllowed);
        }
    }

    private static ChannelResponse Ok<T>(T result) =>
        new(true, JsonSerializer.SerializeToElement(result, RiggingJson.Options));

    private async Task AnswerAsync(WebSocket socket, SemaphoreSlim sendLock, ChannelEnvelope request, CancellationToken ct)
    {
        try
        {
            await ChannelSocket.SendAsync(socket, sendLock, await HandleAsync(request, ct), ct);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            // The connection went away; the control plane times the request out.
        }
    }

    private async Task<bool> AcceptedAsync(WebSocket socket, CancellationToken ct)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(HelloTimeout);
        byte[]? bytes;
        try
        {
            bytes = await ChannelSocket.ReceiveAsync(socket, MaxMessageBytes, wait.Token);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException
            || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }

        var reply = bytes is null ? null : ChannelMessages.TryParse(bytes);
        return reply is { Kind: ChannelKinds.Hello }
            && ChannelMessages.Check(reply, controlPlane, pairing.HostId, _guard) is null;
    }

    private static string NewId() => Guid.NewGuid().ToString("N");

    private Task WriteAsync(string line) =>
        log.WriteLineAsync($"{time.GetUtcNow().ToString("u", CultureInfo.InvariantCulture)} {line}");
}
