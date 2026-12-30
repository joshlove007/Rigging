using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Agent.Network;

/// <summary>The UniFi routers among the agent's connections.</summary>
internal static class UniFiConnections
{
    public static IReadOnlyList<RouterConnectionRef> List(ConnectionStore store) =>
        [.. store.List(ConnectionKind.Router).Select(c => new RouterConnectionRef(c.Id, c.Name))];

    public static (IRouterProvider? Router, string? Problem) Open(ConnectionStore store, string id)
    {
        if (store.Get(id) is not { Provider: ProviderCatalog.Unifi } connection)
        {
            return (null, "This agent can't manage that kind of router.");
        }

        var (unifi, problem) = Read(connection);
        return unifi is null ? (null, problem) : (new UniFiRouter(unifi), null);
    }

    // The store only hands out a saved key for the address it was saved with.
    public static (UniFiConnection? Connection, string? Problem) Read(ConnectionValues c) =>
        UniFiRouter.Read(c.Value("url"), c.Secret("apiKey"), c.Value("site"), c.Value("fingerprint"));
}

internal sealed class UniFiTest : IProviderTest
{
    public string Provider => ProviderCatalog.Unifi;

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        var (unifi, problem) = UniFiConnections.Read(connection);
        if (unifi is null)
        {
            return (false, problem!);
        }

        using var router = new UniFiRouter(unifi);
        return await router.TestAsync(ct);
    }
}
