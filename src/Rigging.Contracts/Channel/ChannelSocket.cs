using System.Net.WebSockets;

namespace Rigging.Contracts.Channel;

/// <summary>Sends and receives whole channel messages over a WebSocket.</summary>
public static class ChannelSocket
{
    /// <summary>
    /// Reads one whole text message. Returns null when the peer closes, or the message is too big or binary, in which
    /// case the socket is closed too.
    /// </summary>
    public static async Task<byte[]?> ReceiveAsync(WebSocket socket, int maxBytes, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(socket);
        var buffer = new byte[Math.Min(maxBytes, 64 * 1024)];
        using var message = new MemoryStream();
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer, ct);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                await CloseAsync(socket, WebSocketCloseStatus.NormalClosure, ct);
                return null;
            }

            if (result.MessageType != WebSocketMessageType.Text || message.Length + result.Count > maxBytes)
            {
                await CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, ct);
                return null;
            }

            message.Write(buffer, 0, result.Count);
            if (result.EndOfMessage)
            {
                return message.ToArray();
            }
        }
    }

    public static async Task SendAsync(WebSocket socket, SemaphoreSlim sendLock, ChannelEnvelope envelope, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentNullException.ThrowIfNull(sendLock);
        var bytes = ChannelMessages.Serialize(envelope);
        await sendLock.WaitAsync(ct);
        try
        {
            await socket.SendAsync(bytes, WebSocketMessageType.Text, endOfMessage: true, ct);
        }
        finally
        {
            sendLock.Release();
        }
    }

    /// <summary>Closes without throwing; the other side may already be gone.</summary>
    public static async Task CloseAsync(WebSocket socket, WebSocketCloseStatus status, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(socket);
        if (socket.State is not (WebSocketState.Open or WebSocketState.CloseReceived))
        {
            return;
        }

        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            await socket.CloseOutputAsync(status, null, timeout.Token);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            socket.Abort();
        }
    }
}
