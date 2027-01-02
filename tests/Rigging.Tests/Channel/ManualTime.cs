using System.Diagnostics;

namespace Rigging.Tests.Channel;

/// <summary>A clock the test moves by hand.</summary>
internal sealed class ManualTime : TimeProvider
{
    private DateTimeOffset _now = DateTimeOffset.UtcNow;
    private Stopwatch? _since;

    public override DateTimeOffset GetUtcNow() => _since is null ? _now : _now + _since.Elapsed;

    public void Advance(TimeSpan by) => _now += by;

    /// <summary>From here on it also goes on by itself, for a test that really waits.</summary>
    public void Follow() => _since ??= Stopwatch.StartNew();
}
