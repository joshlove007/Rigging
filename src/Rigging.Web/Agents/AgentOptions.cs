namespace Rigging.Web.Agents;

/// <summary>Settings for agents, from <c>Rigging:Agents</c> (env <c>Rigging__Agents__...</c>).</summary>
public sealed class AgentOptions
{
    /// <summary>How often connected hosts are asked for their inventory.</summary>
    public TimeSpan InventoryInterval { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>How long <see cref="AgentConnections.CallAsync{T}"/> waits for an answer.</summary>
    public TimeSpan CallTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long the whole handshake may take: the upgrade, the hello, and the host lookup and writes after it. It also
    /// caps how long those writes wait for a busy database.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>How long a new connection has to send its hello. The agent sends it straight away.</summary>
    public TimeSpan HelloTimeout { get; set; } = TimeSpan.FromSeconds(3);

    /// <summary>Pairing attempts per minute from one address.</summary>
    public int PairPermitsPerMinute { get; set; } = 10;

    /// <summary>Agent connections per minute from one address.</summary>
    public int ConnectPermitsPerMinute { get; set; } = 30;

    /// <summary>Connections that haven't said hello yet from one client (an IPv4 address or IPv6 /64).</summary>
    public int MaxPendingHandshakesPerAddress { get; set; } = 4;

    /// <summary>Connections that haven't said hello yet from all clients together: a backstop, set high.</summary>
    public int MaxPendingHandshakes { get; set; } = 256;

    /// <summary>
    /// The address agents use to reach Rigging, for the pairing command. Defaults to <c>Rigging:PublicUrl</c>.
    /// </summary>
    public string? PublicUrl { get; set; }

    /// <summary>
    /// How long a disconnected host shows as reconnecting before it's offline (<see cref="OfflineAfter"/>): the floor
    /// under the one saved on the Hosts page. Unset means one hour.
    /// </summary>
    public TimeSpan? ReconnectingFor { get; set; }

    /// <summary>The agent image named in the pairing command.</summary>
    public string AgentImage { get; set; } = "joshlove007/rigging-agent";
}
