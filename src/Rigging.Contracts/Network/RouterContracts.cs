namespace Rigging.Contracts;

// Router ops. Names, host names and labels are untrusted text written by the router and the devices on the network;
// show them as text only.

/// <summary>Who a port forward belongs to. Rigging changes others only when the admin confirms it.</summary>
public enum ForwardOwner
{
    Other,

    Rigging,

    /// <summary>Rigging made it, but it was changed elsewhere since.</summary>
    RiggingChangedElsewhere,
}

/// <summary>A router connection set up on an agent.</summary>
public sealed record RouterConnectionRef(string Id, string Name);

/// <param name="WanStatus">The router's word for its internet link, such as <c>ok</c>.</param>
public sealed record RouterInfo(
    string? Name, string? Model, string? Version, string? WanStatus, string? PublicIp, string? Isp, long? UptimeSeconds);

public sealed record RouterDevice(string Name, string? Type, string? Model, string? Ip, string? Mac, bool Online, string? Version);

public sealed record RouterClient(string Name, string? Ip, string? Mac, bool Wired, string? Network);

/// <param name="ExternalPort">A port, a range (<c>8000-8010</c>) or a comma list, as the router writes it.</param>
/// <param name="ForwardIp">The LAN address the traffic goes to.</param>
/// <param name="Protocol"><c>tcp</c>, <c>udp</c> or <c>tcp_udp</c>.</param>
/// <param name="Source"><c>any</c>, or the IPv4 address or subnet allowed to connect.</param>
public sealed record PortForwardSpec(
    string Name, string ExternalPort, string ForwardIp, string ForwardPort, string Protocol = "tcp", string Source = "any",
    bool Enabled = true);

/// <param name="Revision">A hash of the forward as read; a change must quote it, so it never overwrites unseen edits.</param>
public sealed record PortForwardInfo(string Id, PortForwardSpec Forward, ForwardOwner Owner, string Revision);

/// <summary><c>router.overview</c>.</summary>
/// <param name="ListOnly">Only say which connections there are, without reading a router.</param>
public sealed record RouterArgs(string? ConnectionId = null, bool ListOnly = false);

/// <param name="Connection">The connection read, or null when none is set up on this agent.</param>
/// <param name="Problem">Why the router couldn't be read, or null.</param>
public sealed record RouterOverview(
    RouterConnectionRef? Connection,
    IReadOnlyList<RouterConnectionRef> Connections,
    RouterInfo? Router,
    IReadOnlyList<RouterDevice> Devices,
    IReadOnlyList<RouterClient> Clients,
    IReadOnlyList<PortForwardInfo> Forwards,
    string? Problem = null);

/// <summary><c>router.forward.save</c>: a new forward when <see cref="Id"/> is null, else a change to that one.</summary>
/// <param name="Revision">The changed forward's <see cref="PortForwardInfo.Revision"/>.</param>
/// <param name="ConfirmNotRiggings">The admin confirmed changing a forward Rigging didn't make.</param>
public sealed record ForwardSaveArgs(
    string? ConnectionId, string? Id, PortForwardSpec Forward, string? Revision = null, bool ConfirmNotRiggings = false);

/// <summary><c>router.forward.delete</c>.</summary>
public sealed record ForwardDeleteArgs(string? ConnectionId, string Id, string Revision, bool ConfirmNotRiggings = false);

public static class RouterStates
{
    public const string Applied = "applied";

    /// <summary>It was already so.</summary>
    public const string Unchanged = "unchanged";

    /// <summary>Not done, and <see cref="ForwardChange.Message"/> says why.</summary>
    public const string Refused = "refused";

    /// <summary>The router's answer was lost: it may or may not be done.</summary>
    public const string Unknown = "unknown";
}

public sealed record ForwardChange(string State, string? Id, string Message);
