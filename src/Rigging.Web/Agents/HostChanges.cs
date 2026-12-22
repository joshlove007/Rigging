namespace Rigging.Web.Agents;

/// <summary>
/// Says that what Rigging knows about its hosts changed, for whatever keeps a copy (the status report): a host paired
/// or re-paired, an agent connected, the first inventory since a connection was stored, or a host was removed.
/// </summary>
public sealed class HostChanges
{
    /// <summary>Raised on the thread that made the change; handlers must be quick and must not throw.</summary>
    public event Action? Changed;

    internal void Notify() => Changed?.Invoke();
}
