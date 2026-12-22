using System.Collections.Concurrent;
using System.Net.WebSockets;
using System.Text.Json;
using Microsoft.Extensions.Options;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Web.Agents;

/// <summary>A call to an agent failed. <see cref="Code"/> is one of <see cref="ChannelErrors"/>.</summary>
public sealed class AgentCallException : Exception
{
    public AgentCallException(string code) : base($"The agent call failed: {code}.") => Code = code;

    public AgentCallException() : this(ChannelErrors.OpFailed)
    {
    }

    public AgentCallException(string message, Exception innerException) : base(message, innerException) =>
        Code = ChannelErrors.OpFailed;

    public string Code { get; }
}

/// <summary>
/// The agents connected right now, one connection per host, and the way to call them (docs/design.md §4.2). Only
/// read operations (<see cref="AgentOps.ReadOnly"/>) can be called in v0.
/// </summary>
public sealed partial class AgentConnections(
    ControlPlaneKey key, TimeProvider time, IOptions<AgentOptions> options, ILogger<AgentConnections> log)
{
    /// <summary>The largest message accepted from an agent; a big inventory is a few hundred KB.</summary>
    internal const int MaxMessageBytes = 16 * 1024 * 1024;

    private readonly ConcurrentDictionary<string, AgentConnection> _connections = new(StringComparer.Ordinal);
    private readonly System.Threading.Channels.Channel<string> _connected =
        System.Threading.Channels.Channel.CreateUnbounded<string>();

    /// <summary>Every message from every agent goes through this, keyed by host.</summary>
    internal ReplayGuard Guard { get; } = new(time);

    /// <summary>Host ids, as each connects; the inventory refresh reads them.</summary>
    internal System.Threading.Channels.ChannelReader<string> Connected => _connected.Reader;

    public bool IsConnected(string hostId) => _connections.ContainsKey(hostId);

    public IReadOnlyCollection<string> ConnectedHostIds => [.. _connections.Keys];

    /// <summary>
    /// Calls <paramref name="op"/> on the host's agent and reads the result as <typeparamref name="T"/> (default when
    /// the agent answers null, for example <c>inventory.get</c> for no such container).
    /// </summary>
    /// <exception cref="AgentCallException">
    /// The op isn't allowed, the host isn't connected, the call timed out, or the agent answered with an error.
    /// </exception>
    public async Task<T> CallAsync<T>(string hostId, string op, object? args, CancellationToken ct)
    {
        if (!AgentOps.ReadOnly.Contains(op))
        {
            throw new AgentCallException(ChannelErrors.OpNotAllowed);
        }

        if (!_connections.TryGetValue(hostId, out var connection))
        {
            throw new AgentCallException(ChannelErrors.NotConnected);
        }

        var response = await connection.CallAsync(op, args, options.Value.CallTimeout, ct);
        if (!response.Ok)
        {
            throw new AgentCallException(response.Error is { Length: > 0 and <= 64 } error ? error : ChannelErrors.OpFailed);
        }

        if (response.Result is not { ValueKind: not JsonValueKind.Null } result)
        {
            return default!;
        }

        try
        {
            return result.Deserialize<T>(RiggingJson.Options)!;
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            throw new AgentCallException(ChannelErrors.BadResult);
        }
    }

    /// <summary>Drops the host's connection, if it has one (for example when the host is removed or re-paired).</summary>
    public void Disconnect(string hostId)
    {
        if (_connections.TryRemove(hostId, out var connection))
        {
            connection.Close();
        }
    }

    /// <summary>Runs an authenticated connection until it closes. A newer connection for the same host replaces it.</summary>
    internal async Task RunAsync(string hostId, WebSocket socket, PeerKey peer, CancellationToken ct)
    {
        using var connection = new AgentConnection(hostId, socket, peer, key.Key, Guard, time);
        try
        {
            await connection.SendHelloAsync(ct);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException)
        {
            return;
        }

        _connections.AddOrUpdate(hostId, connection, (_, old) =>
        {
            old.Close();
            return connection;
        });
        _connected.Writer.TryWrite(hostId);
        LogConnected(hostId);
        try
        {
            var problem = await connection.RunAsync(ct);
            if (problem is not null)
            {
                LogRejected(hostId, problem);
            }
        }
        finally
        {
            _connections.TryRemove(KeyValuePair.Create(hostId, connection));
            LogDisconnected(hostId);
        }
    }

    [LoggerMessage(LogLevel.Information, "Agent {HostId} connected")]
    private partial void LogConnected(string hostId);

    [LoggerMessage(LogLevel.Information, "Agent {HostId} disconnected")]
    private partial void LogDisconnected(string hostId);

    [LoggerMessage(LogLevel.Warning, "Closed the connection of agent {HostId}: {Problem}")]
    private partial void LogRejected(string hostId, string problem);
}

/// <summary>One agent's live connection: sends requests and matches responses to them by id.</summary>
internal sealed class AgentConnection(
    string hostId, WebSocket socket, PeerKey peer, SigningKey key, ReplayGuard guard, TimeProvider time) : IDisposable
{
    private readonly ConcurrentDictionary<string, TaskCompletionSource<ChannelResponse>> _pending = new(StringComparer.Ordinal);
    private readonly SemaphoreSlim _sendLock = new(1, 1);
    private readonly CancellationTokenSource _closed = new();

    public async Task<ChannelResponse> CallAsync(string op, object? args, TimeSpan timeout, CancellationToken ct)
    {
        var id = Guid.NewGuid().ToString("N");
        var answer = new TaskCompletionSource<ChannelResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = answer;
        try
        {
            using var call = CancellationTokenSource.CreateLinkedTokenSource(ct, _closed.Token);
            call.CancelAfter(timeout);
            var body = args is null
                ? JsonSerializer.SerializeToElement(new Dictionary<string, string>(), RiggingJson.Options)
                : JsonSerializer.SerializeToElement(args, args.GetType(), RiggingJson.Options);
            var request = ChannelMessages.Create(key, hostId, ChannelKinds.Request, id, op, body, time.GetUtcNow());
            await ChannelSocket.SendAsync(socket, _sendLock, request, call.Token);
            return await answer.Task.WaitAsync(call.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new AgentCallException(IsClosed ? ChannelErrors.Disconnected : ChannelErrors.Timeout);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException)
        {
            throw new AgentCallException(ChannelErrors.Disconnected);
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    /// <summary>Tells the agent its hello was accepted.</summary>
    public Task SendHelloAsync(CancellationToken ct) =>
        ChannelSocket.SendAsync(socket, _sendLock, ChannelMessages.Create(
            key, hostId, ChannelKinds.Hello, Guid.NewGuid().ToString("N"), null,
            new Dictionary<string, string>(), time.GetUtcNow()), ct);

    /// <summary>Reads until the socket closes. Returns why it closed the connection itself, or null.</summary>
    public async Task<string?> RunAsync(CancellationToken ct)
    {
        using var run = CancellationTokenSource.CreateLinkedTokenSource(ct, _closed.Token);
        try
        {
            while (true)
            {
                var bytes = await ChannelSocket.ReceiveAsync(socket, AgentConnections.MaxMessageBytes, run.Token);
                if (bytes is null)
                {
                    return null;
                }

                var message = ChannelMessages.TryParse(bytes);
                var problem = message is null ? "bad-message" : ChannelMessages.Check(message, peer, hostId, guard);
                if (problem is not null)
                {
                    await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, run.Token);
                    return problem;
                }

                if (message!.Kind == ChannelKinds.Response && _pending.TryRemove(message.Id, out var answer))
                {
                    answer.TrySetResult(ChannelMessages.ReadBody<ChannelResponse>(message.Body)
                        ?? new ChannelResponse(false, Error: ChannelErrors.BadResult));
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException or ObjectDisposedException)
        {
            return null;
        }
        finally
        {
            Close();
            foreach (var pending in _pending.Values)
            {
                pending.TrySetException(new AgentCallException(ChannelErrors.Disconnected));
            }
        }
    }

    private int _isClosed;

    private bool IsClosed => Volatile.Read(ref _isClosed) == 1;

    public void Close()
    {
        if (Interlocked.Exchange(ref _isClosed, 1) == 1)
        {
            return;
        }

        _closed.Cancel();
        socket.Abort();
    }

    public void Dispose()
    {
        _closed.Dispose();
        _sendLock.Dispose();
    }
}
