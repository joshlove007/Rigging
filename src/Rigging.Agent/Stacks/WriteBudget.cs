using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// At most 30 container writes, and one remove, in any 10 minutes on this host (docs/design-host-control.md A.3),
/// counted on the agent's clock. It starts from the journal, so restarting the agent doesn't hand out a fresh allowance.
/// </summary>
internal sealed class WriteBudget
{
    public const int Limit = 30;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private readonly List<DateTimeOffset> _sent;
    private DateTimeOffset? _removed;

    // Taken by a plan and not sent yet. They count until they're sent or handed back, however long the plan waits.
    private int _taken;

    public WriteBudget(StackJournal journal, TimeProvider time)
    {
        _time = time;
        var lines = journal.Recent();
        _sent = [.. lines.Where(l => l.Kind == "step-start").Select(l => l.At)];
        _removed = lines.LastOrDefault(l => l.Kind == "start" && l.Op == AgentOps.StackRemove)?.At;
    }

    /// <summary>Takes this window's one remove, or nothing when there's been one.</summary>
    public bool TryTakeRemove()
    {
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            if (_removed is { } at && now - (at > now ? now : at) < Window)
            {
                // A time ahead of the clock (it was set back) counts from now, once.
                _removed = at > now ? now : at;
                return false;
            }

            _removed = now;
            return true;
        }
    }

    /// <summary>Takes <paramref name="writes"/> from the allowance, or nothing when they don't all fit.</summary>
    public bool TryTake(int writes)
    {
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            // A time ahead of the clock (it was set back) still counts, for one window from now.
            for (var i = 0; i < _sent.Count; i++)
            {
                if (_sent[i] > now)
                {
                    _sent[i] = now;
                }
            }

            _sent.RemoveAll(at => now - at >= Window);
            if (_sent.Count + _taken + writes > Limit)
            {
                return false;
            }

            _taken += writes;
            return true;
        }
    }

    /// <summary>One of the writes taken is being sent now: its window starts here.</summary>
    public void Sent()
    {
        lock (_gate)
        {
            _taken = Math.Max(0, _taken - 1);
            _sent.Add(_time.GetUtcNow());
        }
    }

    /// <summary>
    /// A write that nothing was taken for (going back after a failed update): never refused, but it counts.
    /// </summary>
    public void SentUntaken()
    {
        lock (_gate)
        {
            _sent.Add(_time.GetUtcNow());
        }
    }

    /// <summary>Hands back writes that were taken and never sent.</summary>
    public void Return(int writes)
    {
        lock (_gate)
        {
            _taken = Math.Max(0, _taken - writes);
        }
    }
}
