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
/// The agents connected right now, one connection per host, and the way to call them (docs/design.md §4.2). Only the
/// named operations (<see cref="AgentOps.IsCallable"/>) can be called.
/// </summary>
public sealed partial class AgentConnections(
    ControlPlaneKey key, HostChanges changes, TimeProvider time, IOptions<AgentOptions> options, AgentTiming timing,
    ILogger<AgentConnections> log)
{
    /// <summary>The largest message accepted from an agent; a big inventory is a few hundred KB.</summary>
    internal const int MaxMessageBytes = 16 * 1024 * 1024;

    private readonly Lock _lock = new();
    private readonly ConcurrentDictionary<string, AgentConnection> _connections = new(StringComparer.Ordinal);

    // The agent key each host may connect with right now; null once the host is removed. Registration, re-pairing and
    // removal all change this and _connections under _lock, so a hello verified against a key that was replaced
    // meanwhile can't end up registered.
    private readonly Dictionary<string, string?> _pinned = new(StringComparer.Ordinal);

    private readonly ConcurrentDictionary<string, byte> _queued = new(StringComparer.Ordinal);
    private readonly System.Threading.Channels.Channel<string> _connected =
        System.Threading.Channels.Channel.CreateUnbounded<string>();

    private readonly ConcurrentDictionary<string, string> _sources = new(StringComparer.Ordinal);

    /// <summary>Where the host's agent last connected from, when that's the host's own LAN address.</summary>
    internal string? SourceAddress(string hostId) => _sources.GetValueOrDefault(hostId);

    internal void NoteSource(string hostId, string? address)
    {
        if (address is null)
        {
            _sources.TryRemove(hostId, out _);
        }
        else
        {
            _sources[hostId] = address;
        }
    }

    private readonly Lock _handshakeLock = new();
    private readonly Dictionary<string, int> _handshakesByAddress = new(StringComparer.Ordinal);
    private int _handshakes;

    /// <summary>Every message from every agent goes through this, with a quota per host.</summary>
    internal ReplayGuard Guard { get; } = new(time);

    public bool IsConnected(string hostId) => _connections.ContainsKey(hostId);

    private readonly ConcurrentDictionary<string, AgentClock> _clocks = new(StringComparer.Ordinal);

    /// <summary>
    /// How far the host's clock was from Rigging's in its last signed message, kept after it disconnects so a host
    /// dropped for a stale clock can say so. Null until one arrives.
    /// </summary>
    public AgentClock? Clock(string hostId) => _clocks.GetValueOrDefault(hostId);

    private readonly Dictionary<string, long> _acceptedTs = new(StringComparer.Ordinal);
    private readonly Lock _clockLock = new();

    /// <summary>
    /// Notes the timestamp of a message whose signature held, against this clock. An accepted message always counts. A
    /// signed one refused only for its time (<paramref name="accepted"/> false: stale or busy, never replayed) counts
    /// only while the host isn't connected and only when it was sent after the last accepted one, so someone on the
    /// path resending an old signed hello can't raise a false clock alarm.
    /// </summary>
    internal void NoteClock(string hostId, long sentAtMilliseconds, bool accepted)
    {
        lock (_clockLock)
        {
            if (accepted)
            {
                _acceptedTs[hostId] = Math.Max(sentAtMilliseconds, _acceptedTs.GetValueOrDefault(hostId, long.MinValue));
            }
            else if (IsConnected(hostId) || (_acceptedTs.TryGetValue(hostId, out var last) && sentAtMilliseconds <= last))
            {
                return;
            }

            var now = time.GetUtcNow();
            _clocks[hostId] = new AgentClock(TimeSpan.FromMilliseconds(sentAtMilliseconds - now.ToUnixTimeMilliseconds()), now);
        }
    }

    public IReadOnlyCollection<string> ConnectedHostIds => [.. _connections.Keys];
    /// <summary>
    /// Calls <paramref name="op"/> on the host's agent and reads the result as <typeparamref name="T"/> (default when
    /// the agent answers null, for example <c>inventory.get</c> for no such container).
    /// </summary>
    /// <exception cref="AgentCallException">
    /// The op isn't allowed, the host isn't connected, the call timed out, or the agent answered with an error.
    /// </exception>
    public Task<T> CallAsync<T>(string hostId, string op, object? args, CancellationToken ct) =>
        CallAsync<T>(hostId, op, args, timing.Wait, ct);

    /// <summary>The same, waiting up to <paramref name="timeout"/> for ops that take longer.</summary>
    public async Task<T> CallAsync<T>(string hostId, string op, object? args, TimeSpan timeout, CancellationToken ct)
    {
        if (!AgentOps.IsCallable(op))
        {
            throw new AgentCallException(ChannelErrors.OpNotAllowed);
        }

        // Anything not known to only read changes something: from a framed page, only for a click the guard passed.
        if (!AgentOps.ReadOnly.Contains(op) && !OnlyAsks(op, args))
        {
            Framing.FramedSubmit.Demand();
        }

        if (!_connections.TryGetValue(hostId, out var connection))
        {
            throw new AgentCallException(ChannelErrors.NotConnected);
        }

        var response = await connection.CallAsync(op, args, timeout, ct);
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

    // A change operation asked without what would make the change: a plan, or whether or how an install is going.
    private static bool OnlyAsks(string op, object? args) => args switch
    {
        StackArgs { Plan: null } => op is AgentOps.StackAdopt or AgentOps.StackRelease or AgentOps.StackStart
            or AgentOps.StackStop or AgentOps.StackRestart or AgentOps.StackRemove or AgentOps.StackApply or AgentOps.StackRollback,
        LibraryDeployArgs { Compose: null } => op == AgentOps.LibraryDeploy,
        _ => false,
    };

    /// <summary>Drops the host's connection, if it has one. It may reconnect.</summary>
    public void Disconnect(string hostId)
    {
        lock (_lock)
        {
            DropLocked(hostId, keep: null);
        }
    }

    /// <summary>
    /// Pins the host's new agent key after a (re-)pairing is saved, and drops any connection made with another key.
    /// </summary>
    public void Repin(string hostId, string agentSigningKey)
    {
        lock (_lock)
        {
            _pinned[hostId] = agentSigningKey;
            DropLocked(hostId, keep: agentSigningKey);
        }
    }

    /// <summary>The key the host may connect with now: null when removed or never seen. For tests and diagnostics.</summary>
    internal string? PinnedKey(string hostId)
    {
        lock (_lock)
        {
            return _pinned.GetValueOrDefault(hostId);
        }
    }

    /// <summary>After a host is removed: drops its connection and refuses any connection for it from now on.</summary>
    public void Revoke(string hostId)
    {
        lock (_lock)
        {
            _pinned[hostId] = null;
            DropLocked(hostId, keep: null);
        }
    }

    /// <summary>
    /// Takes a slot for a connection that hasn't said hello yet, from the client's own small quota and the global
    /// backstop; false when either is used up. <paramref name="address"/> is a <c>ClientAddress.Key</c>.
    /// </summary>
    internal bool TryBeginHandshake(string address)
    {
        lock (_handshakeLock)
        {
            var mine = _handshakesByAddress.GetValueOrDefault(address);
            if (_handshakes >= options.Value.MaxPendingHandshakes || mine >= options.Value.MaxPendingHandshakesPerAddress)
            {
                return false;
            }

            _handshakesByAddress[address] = mine + 1;
            _handshakes++;
            return true;
        }
    }

    /// <summary>Handshake slots in use now. For tests and diagnostics.</summary>
    internal int PendingHandshakes
    {
        get
        {
            lock (_handshakeLock)
            {
                return _handshakes;
            }
        }
    }

    internal void EndHandshake(string address)
    {
        lock (_handshakeLock)
        {
            _handshakes--;
            if (--_handshakesByAddress[address] == 0)
            {
                _handshakesByAddress.Remove(address);
            }
        }
    }

    /// <summary>Hosts as they connect, each queued at most once until it's read; the inventory refresh reads them.</summary>
    internal async IAsyncEnumerable<string> ConnectedAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken ct)
    {
        await foreach (var hostId in _connected.Reader.ReadAllAsync(ct))
        {
            _queued.TryRemove(hostId, out _);
            yield return hostId;
        }
    }

    /// <summary>
    /// Runs a connection whose hello was verified with <paramref name="agentKey"/> until it closes. Returns false
    /// without registering it when that key is no longer the host's pinned key (re-paired or removed meanwhile). A
    /// newer connection for the same host replaces an older one.
    /// </summary>
    internal async Task<bool> RunAsync(string hostId, string agentKey, WebSocket socket, PeerKey peer, CancellationToken ct)
    {
        using var connection = new AgentConnection(hostId, agentKey, socket, peer, key.Key, Guard, time)
        {
            OnSigned = ts => NoteClock(hostId, ts, accepted: true),
        };
        try
        {
            await connection.SendHelloAsync(ct);
        }
        catch (Exception ex) when (ex is OperationCanceledException or WebSocketException or IOException)
        {
            return true;
        }

        lock (_lock)
        {
            if (_pinned.TryGetValue(hostId, out var pinned) && pinned != agentKey)
            {
                return false;
            }

            _pinned[hostId] = agentKey;
            DropLocked(hostId, keep: null);
            _connections[hostId] = connection;
        }

        if (_queued.TryAdd(hostId, 0))
        {
            _connected.Writer.TryWrite(hostId);
        }

        LogConnected(hostId);
        changes.Notify();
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
            lock (_lock)
            {
                _connections.TryRemove(KeyValuePair.Create(hostId, connection));
            }

            LogDisconnected(hostId);
        }

        return true;
    }

    private void DropLocked(string hostId, string? keep)
    {
        if (_connections.TryGetValue(hostId, out var current) && current.AgentKey != keep)
        {
            _connections.TryRemove(hostId, out _);
            current.Close();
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
    string hostId, string agentKey, WebSocket socket, PeerKey peer, SigningKey key, ReplayGuard guard, TimeProvider time)
    : IDisposable
{
    /// <summary>The agent key this connection's hello was verified with.</summary>
    public string AgentKey => agentKey;

    /// <summary>Gets the timestamp of each message whose signature held, fresh or not.</summary>
    public Action<long>? OnSigned { get; init; }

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
        catch (OperationCanceledException)
        {
            // Timed out or the caller gave up: tell the agent to stop the work, since nobody will read the answer.
            if (!IsClosed)
            {
                _ = SendCancelAsync(id);
            }

            if (ct.IsCancellationRequested)
            {
                throw;
            }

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

    /// <summary>Best effort: a lost cancel only means the agent finishes work nobody reads.</summary>
    private async Task SendCancelAsync(string requestId)
    {
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var cancel = ChannelMessages.Create(key, hostId, ChannelKinds.Event, requestId, ChannelEvents.Cancel,
                new Dictionary<string, string>(), time.GetUtcNow());
            await ChannelSocket.SendAsync(socket, _sendLock, cancel, limit.Token);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            // The connection is going or gone.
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
                if (problem is null)
                {
                    // Accepted: the timestamp is the agent's own. Refused ones on a live connection never count, since
                    // a replayed or delayed message would say more about the path than the clock.
                    OnSigned?.Invoke(message!.Ts);
                }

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

/// <summary>How far an agent's clock was from Rigging's.</summary>
/// <param name="Offset">Positive when the agent is ahead. It includes the message's trip, a few milliseconds.</param>
/// <param name="At">When Rigging read it.</param>
public sealed record AgentClock(TimeSpan Offset, DateTimeOffset At);
