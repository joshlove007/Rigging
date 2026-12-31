namespace Rigging.Agent.Stacks;

/// <summary>
/// At most 30 container writes in any 10 minutes on this host (docs/design-host-control.md A.3), counted on the agent's
/// clock. It starts from the journal, so restarting the agent doesn't hand out a fresh allowance.
/// </summary>
internal sealed class WriteBudget
{
    public const int Limit = 30;
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);

    private readonly TimeProvider _time;
    private readonly Lock _gate = new();
    private readonly List<DateTimeOffset> _used;

    public WriteBudget(StackJournal journal, TimeProvider time)
    {
        _time = time;
        _used = [.. journal.Recent().Where(l => l.Kind == "step-start").Select(l => l.At)];
    }

    /// <summary>Takes <paramref name="writes"/> from the allowance, or nothing when they don't all fit.</summary>
    public bool TryTake(int writes)
    {
        lock (_gate)
        {
            var now = _time.GetUtcNow();
            // A time ahead of the clock (it was set back) still counts, for one window from now.
            for (var i = 0; i < _used.Count; i++)
            {
                if (_used[i] > now)
                {
                    _used[i] = now;
                }
            }

            _used.RemoveAll(at => now - at >= Window);
            if (_used.Count + writes > Limit)
            {
                return false;
            }

            _used.AddRange(Enumerable.Repeat(now, writes));
            return true;
        }
    }

    /// <summary>Hands back writes that were taken and never sent.</summary>
    public void Return(int writes)
    {
        lock (_gate)
        {
            var count = Math.Clamp(writes, 0, _used.Count);
            _used.RemoveRange(_used.Count - count, count);
        }
    }
}
