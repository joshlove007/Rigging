using Rigging.Contracts;
using Rigging.Web.Connections;
using ConnectionInfo = Rigging.Web.Connections.ConnectionInfo;

namespace Rigging.Web.Expiry;

/// <summary>
/// The secrets of every connection (Azure DNS, DuckDNS, Arcane, HomePort, Synology DSM, UniFi): their providers don't
/// say when they run out, so each is listed with <c>ManualDate</c> and an admin can set an "expires on" or "rotate by"
/// date. Only which secret fields are set is read, never a value: the agents only ever report them masked.
/// </summary>
internal sealed class ConnectionsExpirySource(ConnectionsService connections) : IExpirySource
{
    public const string SourceId = "connections";

    private static readonly TimeSpan ReadTimeout = TimeSpan.FromSeconds(30);

    public string Id => SourceId;

    public async Task<ExpirySourceResult> ReadAsync(ExpiryReadContext context, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(ReadTimeout);
        var list = await connections.ListConnectionsAsync(timeout.Token);
        var notes = list.Hosts.Where(h => h.Problem is not null)
            .Select(h => $"The connections kept on {h.Name} couldn't be read ({h.Problem!.TrimEnd('.')}); dates set for them are still shown.")
            .ToList();
        return new ExpirySourceResult(Items(list.Connections), notes);
    }

    internal static IReadOnlyList<ExpiryItem> Items(IEnumerable<ConnectionInfo> connections) =>
        [.. connections
            .Where(c => !c.Derived)
            .SelectMany(c => (ProviderCatalog.Find(c.Provider)?.Fields ?? [])
                .Where(f => f.Secret && c.Values.TryGetValue(f.Key, out var value) && value.Value is not null)
                .Select(f => Item(c, f)))];

    private static ExpiryItem Item(ConnectionInfo connection, ProviderField field)
    {
        var provider = ProviderCatalog.Find(connection.Provider)!;
        var (page, label) = Page(connection.Kind);
        var where = connection.HostName is { } host ? $"{provider.Name} on {host}" : provider.Name;
        return new ExpiryItem($"{SourceId}:{connection.Key}:{field.Key}", connection.Name, field.Label, [new ExpiryUse(where)], null,
            ManualDate: true, Action: new ExpiryAction($"Open {label}", page),
            Note: "Its provider doesn't say when it runs out. Set the date it expires, or when you want to replace it.",
            Steps: Steps(connection.Provider, label));
    }

    private static (string Href, string Label) Page(ConnectionKind kind) => kind switch
    {
        ConnectionKind.Dns => ("/settings/dns", "DNS providers"),
        ConnectionKind.Containers => ("/settings/containers", "Container managers"),
        ConnectionKind.Portal => ("/settings/portals", "Portals"),
        ConnectionKind.ReverseProxy => ("/settings/proxies", "Reverse proxies"),
        ConnectionKind.Registry => ("/settings/registries", "Image registries"),
        ConnectionKind.Vpn => ("/vpn", "VPN"),
        _ => ("/settings/routers", "Routers"),
    };

    private static IReadOnlyList<string> Steps(string provider, string page) => provider switch
    {
        ProviderCatalog.AzureDns =>
            ["In the Azure portal, add a new client secret to the app registration and note its end date.",
             $"Enter it in Settings, {page}, then set that date here. Delete the old secret in Azure."],
        ProviderCatalog.Gluetun =>
            ["Give gluetun's control server a new API key.", "Enter it on the VPN page, under Control servers, then set the next date here."],
        ProviderCatalog.DuckDns =>
            ["On duckdns.org, recreate the token.", $"Enter the new one in Settings, {page}, then set the next date here."],
        ProviderCatalog.Arcane =>
            ["In Arcane, make a new API key.", $"Enter it in Settings, {page}, then delete the old key in Arcane."],
        ProviderCatalog.HomePort =>
            ["In HomePort, extend this service token or make a new one, and note its end date.",
             $"Enter a new token in Settings, {page}, then set the date here."],
        ProviderCatalog.Unifi =>
            ["In UniFi, make a new API key (Settings, Control Plane, Integrations).",
             $"Enter it in Settings, {page}, then delete the old key in UniFi."],
        ProviderCatalog.SynologyProxy =>
            ["Change the DSM account's password.", $"Enter the new one in Settings, {page}."],
        ProviderCatalog.Registry =>
            ["Where the registry is, make a new access token that can only read.",
             $"Enter it in Settings, {page}, then delete the old one."],
        _ => [$"Make a new one where it's issued, enter it in Settings, {page}, then set the next date here."],
    };
}
