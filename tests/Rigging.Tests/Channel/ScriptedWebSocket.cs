using System.Net.WebSockets;
using System.Text;
using System.Threading.Channels;

namespace Rigging.Tests.Channel;

/// <summary>
/// A WebSocket that hands out queued text frames, records what's sent, and then waits until it's closed or aborted
/// (or <see cref="Hangup"/> is called) before reporting a close.
/// </summary>
internal sealed class ScriptedWebSocket(params string[] frames) : WebSocket
{
    private readonly Queue<byte[]> _incoming = new(frames.Select(f => Encoding.UTF8.GetBytes(f)));
    private readonly TaskCompletionSource _hangup = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private WebSocketState _state = WebSocketState.Open;

    private readonly Channel<byte[]> _later = System.Threading.Channels.Channel.CreateUnbounded<byte[]>();

    public List<string> Sent { get; } = [];

    /// <summary>One more frame to receive, for an answer that depends on what was sent.</summary>
    public void Deliver(byte[] frame) => _later.Writer.TryWrite(frame);

    public WebSocketCloseStatus? ClosedWith { get; private set; }

    public override WebSocketCloseStatus? CloseStatus => ClosedWith;

    public override string? CloseStatusDescription => null;

    public override WebSocketState State => _state;

    public override string? SubProtocol => null;

    public void Hangup() => _hangup.TrySetResult();

    public override void Abort()
    {
        _state = WebSocketState.Aborted;
        Hangup();
    }

    public override Task CloseAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken) =>
        CloseOutputAsync(closeStatus, statusDescription, cancellationToken);

    public override Task CloseOutputAsync(WebSocketCloseStatus closeStatus, string? statusDescription, CancellationToken cancellationToken)
    {
        ClosedWith = closeStatus;
        _state = WebSocketState.Closed;
        Hangup();
        return Task.CompletedTask;
    }

    public override void Dispose()
    {
    }

    public override async Task<WebSocketReceiveResult> ReceiveAsync(ArraySegment<byte> buffer, CancellationToken cancellationToken)
    {
        if (_incoming.TryDequeue(out var frame))
        {
            frame.CopyTo(buffer.Array!, buffer.Offset);
            return new WebSocketReceiveResult(frame.Length, WebSocketMessageType.Text, true);
        }

        var delivered = _later.Reader.WaitToReadAsync(cancellationToken).AsTask();
        if (await Task.WhenAny(delivered, _hangup.Task).WaitAsync(cancellationToken) == delivered && _later.Reader.TryRead(out var answer))
        {
            answer.CopyTo(buffer.Array!, buffer.Offset);
            return new WebSocketReceiveResult(answer.Length, WebSocketMessageType.Text, true);
        }

        await _hangup.Task.WaitAsync(cancellationToken);
        _state = WebSocketState.CloseReceived;
        return new WebSocketReceiveResult(0, WebSocketMessageType.Close, true);
    }

    public override Task SendAsync(ArraySegment<byte> buffer, WebSocketMessageType messageType, bool endOfMessage, CancellationToken cancellationToken)
    {
        Sent.Add(Encoding.UTF8.GetString(buffer));
        return Task.CompletedTask;
    }
}
