using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>A port forward as a router reports it.</summary>
internal sealed record RouterForward(string Id, PortForwardSpec Forward);

/// <summary>
/// One router's API. Failures throw <see cref="RouterException"/>. A new router kind implements this; ownership,
/// validation and the confirm rules stay in <see cref="RouterOperations"/>.
/// </summary>
internal interface IRouterProvider : IDisposable
{
    Task<RouterInfo> InfoAsync(CancellationToken ct);

    Task<IReadOnlyList<RouterDevice>> DevicesAsync(CancellationToken ct);

    /// <summary>The devices connected right now.</summary>
    Task<IReadOnlyList<RouterClient>> ClientsAsync(CancellationToken ct);

    Task<IReadOnlyList<RouterForward>> ForwardsAsync(CancellationToken ct);

    /// <summary>Creates a forward and returns it as the router saved it.</summary>
    Task<RouterForward> CreateForwardAsync(PortForwardSpec forward, CancellationToken ct);

    /// <summary>Changes a forward, keeping the settings Rigging doesn't manage.</summary>
    Task<RouterForward> UpdateForwardAsync(string id, PortForwardSpec forward, CancellationToken ct);

    Task DeleteForwardAsync(string id, CancellationToken ct);
}

/// <summary>A router call that didn't work. <see cref="Exception.Message"/> is safe to show.</summary>
/// <param name="Lost">No answer came back, so a write may or may not have happened.</param>
internal sealed class RouterException(string message, bool lost = false) : Exception(message)
{
    public bool Lost { get; } = lost;
}
