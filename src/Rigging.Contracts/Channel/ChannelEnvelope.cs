using System.Text.Json;

namespace Rigging.Contracts.Channel;

/// <summary>
/// One message on the agent channel (docs/design.md §4.2). Every field except <see cref="Sig"/> is covered by the
/// signature; see <see cref="ChannelMessages.CanonicalBytes"/>.
/// </summary>
/// <param name="V">Protocol version, always 1.</param>
/// <param name="HostId">The host the message is from or for. Each side checks it's its own host.</param>
/// <param name="Kind">One of <see cref="ChannelKinds"/>.</param>
/// <param name="Id">Correlates a response with its request.</param>
/// <param name="Op">The operation, for requests.</param>
/// <param name="Body">Request args, a <see cref="ChannelResponse"/>, a hello, or an event.</param>
/// <param name="Ts">When it was signed, in unix milliseconds.</param>
/// <param name="Nonce">128 random bits, base64url, so a message can't be replayed.</param>
/// <param name="Sig">ECDSA P-256 / SHA-256 signature (IEEE P1363, 64 bytes), base64url.</param>
public sealed record ChannelEnvelope(
    int V,
    string HostId,
    string Kind,
    string Id,
    string? Op,
    JsonElement Body,
    long Ts,
    string Nonce,
    string Sig);

public static class ChannelKinds
{
    public const string Request = "request";
    public const string Response = "response";
    public const string Hello = "hello";
    public const string Event = "event";

    public static bool IsKnown(string kind) => kind is Request or Response or Hello or Event;
}

/// <summary>The body of a response: a result, or a short error code from <see cref="ChannelErrors"/>.</summary>
public sealed record ChannelResponse(bool Ok, JsonElement? Result = null, string? Error = null);

/// <summary>The body of the agent's hello.</summary>
public sealed record AgentHello(string AgentVersion);

/// <summary>Short, stable error codes. Never exception text.</summary>
public static class ChannelErrors
{
    public const string OpNotAllowed = "op-not-allowed";
    public const string BadArgs = "bad-args";
    public const string OpFailed = "op-failed";
    public const string NotConnected = "not-connected";
    public const string Timeout = "timeout";
    public const string Disconnected = "disconnected";
    public const string BadResult = "bad-result";

    /// <summary>The agent is already running as many requests as it allows on one connection.</summary>
    public const string Busy = "busy";
}

/// <summary>Events: messages of kind <see cref="ChannelKinds.Event"/>, named by their op.</summary>
public static class ChannelEvents
{
    /// <summary>From the control plane: it gave up on the request whose id this event carries, so stop it.</summary>
    public const string Cancel = "cancel";
}

/// <summary>Args for <c>inventory.get</c>.</summary>
public sealed record InventoryGetArgs(string IdOrName);

/// <summary>Args for <c>cert.status</c>.</summary>
public sealed record CertStatusArgs(string Host, int Port);

/// <summary>The control plane's endpoints for agents.</summary>
public static class ChannelPaths
{
    public const string Pair = "/agent/v1/pair";
    public const string Socket = "/agent/v1";
}

/// <summary>What the agent sends to <c>POST /agent/v1/pair</c>.</summary>
public sealed record PairRequest(string Code, string AgentSigningKey, string? AgentSealingKey, string AgentVersion);

/// <summary>The control plane's answer to a successful pairing.</summary>
public sealed record PairResponse(string HostId, string ControlPlaneKey, string Fingerprint);
