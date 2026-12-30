using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>A port forward as a router reports it.</summary>
/// <param name="Revision">A hash of every setting the router keeps for it, not only the ones Rigging manages.</param>
internal sealed record RouterForward(string Id, PortForwardSpec Forward, string Revision);

/// <summary>
/// One router's API. Failures throw <see cref="RouterException"/>. A new router kind implements this; ownership,
/// validation and the confirm rules stay in <see cref="RouterOperations"/>.
/// </summary>
internal interface IRouterProvider : IDisposable
{
    /// <summary>Which router (and site) this is: forward ids are only unique within it.</summary>
    string Identity { get; }

    Task<RouterInfo> InfoAsync(CancellationToken ct);

    Task<IReadOnlyList<RouterDevice>> DevicesAsync(CancellationToken ct);

    /// <summary>The devices connected right now.</summary>
    Task<IReadOnlyList<RouterClient>> ClientsAsync(CancellationToken ct);

    Task<IReadOnlyList<RouterForward>> ForwardsAsync(CancellationToken ct);

    /// <summary>Creates a forward and returns its id.</summary>
    Task<string> CreateForwardAsync(PortForwardSpec forward, CancellationToken ct);

    /// <summary>
    /// Changes a forward, keeping the settings Rigging doesn't manage. Fails when it's no longer at
    /// <paramref name="revision"/>.
    /// </summary>
    Task UpdateForwardAsync(string id, PortForwardSpec forward, string revision, CancellationToken ct);

    Task DeleteForwardAsync(string id, CancellationToken ct);
}

/// <summary>A router call that didn't work. <see cref="Exception.Message"/> is safe to show.</summary>
/// <param name="Lost">No answer came back, so a write may or may not have happened.</param>
internal sealed class RouterException(string message, bool lost = false) : Exception(message)
{
    public bool Lost { get; } = lost;
}
