using System.Security.Cryptography;
using Rigging.Agent.Dns;
using Rigging.Agent.Inventory;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Settings;

/// <summary>How one kind of connection is tried. Routers and proxies register their own.</summary>
internal interface IProviderTest
{
    string Provider { get; }

    Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct);
}

internal sealed class AzureDnsTest(DnsRecords dns) : IProviderTest
{
    public string Provider => ProviderCatalog.AzureDns;

    public Task<(bool Ok, string Message)> TestOneAsync(DnsSettings zone, CancellationToken ct) => dns.TestAsync(zone, ct);

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        if (ConnectionStore.BadZoneLine(connection.Value("zones")) is { } bad)
        {
            return (false, $"Check the DNS zone line \"{bad}\" (subscription ID/resource group/zone).");
        }

        var zones = ConnectionStore.AzureZones(connection).ToList();
        if (zones.Count == 0)
        {
            return (false, "Check the tenant and client IDs, the secret and the DNS zones.");
        }

        var messages = new List<string>();
        var ok = true;
        foreach (var zone in zones)
        {
            var (worked, message) = await dns.TestAsync(zone, ct);
            ok &= worked;
            messages.Add($"{zone.Zone}: {message}");
        }

        return (ok, string.Join(" ", messages));
    }
}

internal sealed class ArcaneTest(HttpMessageHandler handler) : IProviderTest
{
    public string Provider => ProviderCatalog.Arcane;

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        var arcane = ConnectionStore.ArcaneFrom(connection);
        if (arcane.Problem() is { } problem)
        {
            return (false, problem);
        }

        try
        {
            using var http = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(20) };
            var client = new ArcaneClient(http, new Uri(arcane.Url!), arcane.Environment, arcane.ReadApiKey()!);
            var count = await client.CountProjectsAsync(ct);
            return (true, $"Connected to Arcane: {count} projects in environment {arcane.Environment}.");
        }
        catch (ArcaneException e)
        {
            return (false, e.Message);
        }
        catch (Exception e) when (e is HttpRequestException or IOException
            || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return (false, "The agent couldn't reach Arcane at that address.");
        }
    }
}

/// <summary>Signs in to the registry, reading no image.</summary>
internal sealed class RegistryTest(RegistryChecker registries) : IProviderTest
{
    public string Provider => ProviderCatalog.Registry;

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct)
    {
        if (ConnectionStore.RegistryHost(connection.Value("url")) is not { } host)
        {
            return (false, "Enter the registry's address, such as ghcr.io. It has to answer over https.");
        }

        return connection.Value("username") is { } user && connection.Secret("password") is { } password
            ? await registries.SignInAsync(host, new RegistryLogin(user, password), ct)
            : (false, "Enter the user name and the password or access token.");
    }
}

/// <summary><c>connections.list</c>, <c>.save</c>, <c>.test</c> and <c>.delete</c>.</summary>
internal sealed class ConnectionOperations(
    ConnectionStore store, AgentSettings defaults, IReadOnlyList<IProviderTest> tests, string hostId, string sealingKeyPath)
{
    /// <summary>Rigging's own Caddy, which isn't saved as a connection: it's there when it's set up.</summary>
    public Func<AgentConnection?> Edge { get; init; } = () => null;

    public AgentConnectionList List() => new(Edge() is { } edge ? [.. store.Views(), edge] : store.Views(),
        SealedSecrets.IsSupported && File.Exists(sealingKeyPath));

    public ConnectionReply Save(ConnectionArgs args)
    {
        try
        {
            var secrets = Open(args);
            var clear = args.ClearSecrets ?? [];
            switch (args.Id)
            {
                case ProviderCatalog.AzureDns when args.Provider == ProviderCatalog.AzureDns:
                    defaults.SaveDns(FirstDns(args.Values), secrets.GetValueOrDefault("clientSecret"),
                        clear.Contains("clientSecret"));
                    return new(true, "Saved.", args.Id);
                case ProviderCatalog.Arcane when args.Provider == ProviderCatalog.Arcane:
                    defaults.SaveArcane(new(V("url"), V("environment"), V("webUrl")), secrets.GetValueOrDefault("apiKey"),
                        clear.Contains("apiKey"));
                    return new(true, "Saved.", args.Id);
                default:
                    var id = store.Save(args.Id, args.Provider, args.Name, args.Values, secrets, clear);
                    var view = store.Views().First(v => v.Id == id);
                    return new(true, view.Problem is null ? "Saved." : $"Saved. {view.Problem}", id);
            }
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }

        string? V(string key) => args.Values.GetValueOrDefault(key);
    }

    public async Task<ConnectionReply> TestAsync(ConnectionArgs args, CancellationToken ct)
    {
        IReadOnlyDictionary<string, string> secrets;
        try
        {
            secrets = Open(args);
        }
        catch (AgentRefusal e)
        {
            return new(false, e.Message);
        }

        if (tests.FirstOrDefault(t => t.Provider == args.Provider) is not { } test)
        {
            return new(false, "This agent can't test that kind of connection.");
        }

        var clear = args.ClearSecrets ?? [];
        if (args.Provider == ProviderCatalog.CaddyEdge)
        {
            var (answers, said) = await test.TestAsync(
                new(EdgeNames.ConnectionId, args.Provider, "Caddy", new Dictionary<string, string>(), _ => null), ct);
            return new(answers, said);
        }

        // The first Azure DNS and Arcane connections are tested as they'd be saved, environment included.
        ConnectionValues connection;
        if (args.Id == ProviderCatalog.AzureDns && args.Provider == ProviderCatalog.AzureDns)
        {
            var v = args.Values;
            DnsSettingsInput? input;
            try
            {
                input = v.Count == 0 ? null : FirstDns(v);
            }
            catch (AgentRefusal e)
            {
                return new(false, e.Message);
            }

            var (dns, view) = defaults.Dns(input, secrets.GetValueOrDefault("clientSecret"), clear.Contains("clientSecret"));
            if (dns is null)
            {
                return new(false, view.Problem!);
            }

            var (ok, message) = await ((AzureDnsTest)test).TestOneAsync(dns, ct);
            return new(ok, message);
        }

        if (args.Id == ProviderCatalog.Arcane && args.Provider == ProviderCatalog.Arcane)
        {
            var v = args.Values;
            var (arcane, view) = defaults.Arcane(v.Count == 0 ? null : new(v.GetValueOrDefault("url"),
                v.GetValueOrDefault("environment")), secrets.GetValueOrDefault("apiKey"), clear.Contains("apiKey"));
            if (view.Problem is { } problem)
            {
                return new(false, problem);
            }

            connection = new(args.Id, args.Provider, "Arcane",
                new Dictionary<string, string> { ["url"] = arcane.Url!, ["environment"] = arcane.Environment },
                _ => arcane.ReadApiKey());
        }
        else
        {
            connection = store.Draft(args.Id, args.Provider, args.Name, args.Values, secrets, clear);
        }

        var result = await test.TestAsync(connection, ct);
        return new(result.Ok, result.Message);
    }

    public ConnectionReply Delete(string id)
    {
        try
        {
            if (id == ProviderCatalog.AzureDns)
            {
                defaults.SaveDns(new(), null, clearSecret: true);
                return new(true, "Removed what was saved. Environment settings still apply.");
            }

            if (id == ProviderCatalog.Arcane)
            {
                defaults.SaveArcane(new(WebUrl: ""), null, clearKey: true);
                return new(true, "Removed what was saved. Environment settings still apply.");
            }

            return store.Delete(id) ? new(true, "Removed.") : new(false, "There's no such connection.");
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }
    }

    // The first Azure DNS connection is the older settings, which hold one zone.
    private static DnsSettingsInput FirstDns(IReadOnlyDictionary<string, string> values)
    {
        var subscription = values.GetValueOrDefault("subscriptionId");
        var group = values.GetValueOrDefault("resourceGroup");
        var zone = values.GetValueOrDefault("zone");
        if (values.TryGetValue("zones", out var text))
        {
            var lines = text.Split(['\n', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (lines.Length > 1)
            {
                throw new AgentRefusal("This first Azure DNS connection holds one zone. Add another Azure DNS connection for more zones.");
            }

            (subscription, group, zone) = lines.Length == 0 ? (null, null, null)
                : lines[0].Split('/') is [var s, var g, var z] ? (s, g, z)
                : throw new AgentRefusal("Give the zone as subscription ID/resource group/zone.");
        }

        return new(values.GetValueOrDefault("tenantId"), subscription, group, zone, values.GetValueOrDefault("clientId"),
            int.TryParse(values.GetValueOrDefault("ttl"), out var ttl) ? ttl : null);
    }

    private Dictionary<string, string> Open(ConnectionArgs args)
    {
        // The agent's own entries (its alert target, the registry's HMAC key) can't be named from here. The store
        // refuses them too; this says so before anything is decrypted.
        if (Secrets.SecretStore.IsReserved(args.Id ?? "") || (args.SealedSecrets?.Keys.Any(Secrets.SecretStore.IsReserved) ?? false)
            || (args.ClearSecrets?.Any(Secrets.SecretStore.IsReserved) ?? false))
        {
            throw new AgentRefusal($"Names starting with {Secrets.SecretStore.ReservedPrefix} are kept for the agent itself.");
        }

        var secrets = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (field, box) in args.SealedSecrets ?? new Dictionary<string, string>())
        {
            try
            {
                secrets[field] = SealedSecrets.Open(File.ReadAllText(sealingKeyPath), box,
                    ConnectionArgs.SecretContext(hostId, args.Provider, field));
            }
            catch (Exception e) when (e is CryptographicException or IOException or UnauthorizedAccessException
                or ArgumentException or PlatformNotSupportedException)
            {
                throw new AgentRefusal("The agent couldn't decrypt the secret. Pair the host again.", e);
            }
        }

        return secrets;
    }
}
