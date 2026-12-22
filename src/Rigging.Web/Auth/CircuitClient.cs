using Microsoft.AspNetCore.Components.Server.Circuits;

namespace Rigging.Web.Auth;

/// <summary>
/// The address of the browser behind a live page, for the audit trail, as sign-in records it: the connection's remote
/// address after <see cref="Hosting.TrustedProxies"/>. A live page has no request of its own, so
/// <see cref="CircuitClientHandler"/> captures the address when the circuit connects (and again on a reconnect).
/// Null until then, or when the connection has no address.
/// </summary>
internal sealed class CircuitClient
{
    public string? Address { get; set; }
}

internal sealed class CircuitClientHandler(CircuitClient client, IHttpContextAccessor http) : CircuitHandler
{
    public override Task OnCircuitOpenedAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        Capture();
        return Task.CompletedTask;
    }

    public override Task OnConnectionUpAsync(Circuit circuit, CancellationToken cancellationToken)
    {
        Capture();
        return Task.CompletedTask;
    }

    // The hub call that opens or reconnects the circuit runs inside the connection's request, so its address is there.
    internal void Capture()
    {
        if (http.HttpContext?.Connection.RemoteIpAddress is { } address)
        {
            client.Address = address.ToString();
        }
    }
}
