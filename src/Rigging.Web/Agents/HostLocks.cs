namespace Rigging.Web.Agents;

/// <summary>
/// One async lock per host. Pairing, removal and the inventory save each hold it around their database change and the
/// matching change to <see cref="AgentConnections"/>, so for one host those happen one at a time and in order.
/// </summary>
public sealed class HostLocks
{
    private readonly Dictionary<string, (SemaphoreSlim Gate, int Users)> _gates = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    /// <summary>Hosts whose lock is held or waited for right now. For tests and diagnostics.</summary>
    internal IReadOnlyList<string> Busy()
    {
        lock (_lock)
        {
            return [.. _gates.Keys];
        }
    }

    /// <summary>Waits for the host's lock; dispose the result to release it.</summary>
    public async Task<IDisposable> AcquireAsync(string hostId, CancellationToken ct)
    {
        SemaphoreSlim gate;
        lock (_lock)
        {
            var entry = _gates.TryGetValue(hostId, out var found) ? found : (Gate: new SemaphoreSlim(1, 1), Users: 0);
            _gates[hostId] = (entry.Gate, entry.Users + 1);
            gate = entry.Gate;
        }

        try
        {
            await gate.WaitAsync(ct);
        }
        catch
        {
            Leave(hostId, gate, entered: false);
            throw;
        }

        return new Holder(this, hostId, gate);
    }

    private void Leave(string hostId, SemaphoreSlim gate, bool entered)
    {
        if (entered)
        {
            gate.Release();
        }

        lock (_lock)
        {
            var entry = _gates[hostId];
            if (entry.Users == 1)
            {
                _gates.Remove(hostId);
                gate.Dispose();
            }
            else
            {
                _gates[hostId] = (entry.Gate, entry.Users - 1);
            }
        }
    }

    private sealed class Holder(HostLocks owner, string hostId, SemaphoreSlim gate) : IDisposable
    {
        private int _released;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _released, 1) == 0)
            {
                owner.Leave(hostId, gate, entered: true);
            }
        }
    }
}
