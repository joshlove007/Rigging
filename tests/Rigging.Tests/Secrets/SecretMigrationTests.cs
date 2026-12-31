using System.Text.Json;
using Rigging.Agent.Secrets;
using Rigging.Agent.Settings;
using Rigging.Contracts;

namespace Rigging.Tests.Secrets;

public sealed class SecretMigrationTests : IDisposable
{
    private const string DnsSecret = "dns-client-secret-9a1f";
    private const string ArcaneKey = "arc_0123456789abcdef";
    private const string RouterKey = "unifi-key-55e1";
    private const string DuckToken = "duck-token-3c3c";

    private readonly string _state = Path.Combine(AppContext.BaseDirectory, $"migration-test-{Guid.NewGuid():N}");

    public SecretMigrationTests() => Directory.CreateDirectory(Settings);

    private string Settings => Path.Combine(_state, AgentSettings.Folder);

    public void Dispose()
    {
        if (Directory.Exists(_state))
        {
            Directory.Delete(_state, recursive: true);
        }
    }

    // The files an agent from before the store left behind.
    private void WriteOldFiles()
    {
        var sub = "11111111-2222-3333-4444-555555555555";
        File.WriteAllText(Path.Combine(Settings, "dns.json"),
            $$"""{"tenantId":"tenant","subscriptionId":"{{sub}}","resourceGroup":"rg","zone":"example.com","clientId":"{{sub}}"}""");
        File.WriteAllText(Path.Combine(Settings, "dns-client-secret"), DnsSecret + "\n");
        File.WriteAllText(Path.Combine(Settings, "arcane.json"),
            """{"url":"http://arcane.test:3552","environment":"0","keyOrigin":"http://arcane.test:3552"}""");
        File.WriteAllText(Path.Combine(Settings, "arcane-api-key"), ArcaneKey);
        File.WriteAllText(Path.Combine(Settings, "conn-unifi-1a2b3c.json"),
            $$"""{"provider":"unifi","name":"Office router","values":{"url":"https://10.0.0.1","site":"default"},"secrets":{"apiKey":"{{RouterKey}}"},"secretOrigin":"https://10.0.0.1","order":1}""");
        File.WriteAllText(Path.Combine(Settings, "conn-duckdns-4d5e6f.json"),
            $$"""{"provider":"duckdns","name":"Duck","values":{"names":"myhome"},"secrets":{"token":"{{DuckToken}}"},"order":2}""");
    }

    private (AgentSettings Settings, ConnectionStore Connections) Open()
    {
        var settings = new AgentSettings(_state, _ => null);
        return (settings, new ConnectionStore(_state, settings));
    }

    private static string Seen(AgentSettings settings, ConnectionStore connections) => JsonSerializer.Serialize(new
    {
        Dns = settings.Dns().Settings?.ClientSecret,
        DnsView = settings.Dns().View,
        Arcane = settings.Arcane().Settings.ApiKey,
        ArcaneView = settings.Arcane().View,
        Router = connections.Secret("unifi-1a2b3c", "apiKey"),
        Duck = connections.Secret("duckdns-4d5e6f", "token"),
        Views = connections.Views(),
    }, RiggingJson.Options);

    [Fact]
    public void Old_secret_files_move_into_the_store_and_everything_reads_as_before()
    {
        WriteOldFiles();
        var (settings, connections) = Open();
        var before = Seen(settings, connections);
        Assert.Contains(RouterKey, before, StringComparison.Ordinal);
        Assert.Contains(DnsSecret, before, StringComparison.Ordinal);
        var log = new StringWriter();

        SecretMigration.Run(settings, connections, _state, log);

        var (fresh, freshConnections) = Open();
        Assert.Equal(before, Seen(fresh, freshConnections));
        Assert.Contains("Moved 4 secret(s)", log.ToString(), StringComparison.Ordinal);
        Assert.Contains("recovery key", log.ToString(), StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(Settings, "dns-client-secret")));
        Assert.False(File.Exists(Path.Combine(Settings, "arcane-api-key")));
        Assert.False(Directory.Exists(Path.Combine(_state, SecretMigration.BackupFolder)));
        foreach (var file in Directory.EnumerateFiles(_state, "*", SearchOption.AllDirectories))
        {
            var text = File.ReadAllText(file);
            foreach (var secret in new[] { DnsSecret, ArcaneKey, RouterKey, DuckToken })
            {
                Assert.DoesNotContain(secret, text, StringComparison.Ordinal);
            }
        }

        var router = File.ReadAllText(Path.Combine(Settings, "conn-unifi-1a2b3c.json"));
        Assert.Contains("\"site\":\"default\"", router, StringComparison.Ordinal);
        Assert.Contains("\"secretOrigin\":\"https://10.0.0.1\"", router, StringComparison.Ordinal);
        var items = fresh.Secrets.Info().Items.ToDictionary(i => i.Name);
        Assert.Equal(
            ["connections/duckdns-4d5e6f/token", "connections/unifi-1a2b3c/apiKey", "settings/arcane-api-key", "settings/dns-client-secret"],
            items.Keys.Order(StringComparer.Ordinal));
        Assert.Equal((SecretKinds.ApiKey, "Office router"), (items["connections/unifi-1a2b3c/apiKey"].Kind,
            items["connections/unifi-1a2b3c/apiKey"].UsedBy.Single().Name));
        Assert.Equal("https://10.0.0.1", fresh.Secrets.Get("connections/unifi-1a2b3c/apiKey")!.Origin);
        Assert.Equal("http://arcane.test:3552", fresh.Secrets.Get("settings/arcane-api-key")!.Origin);

        // Nothing left to move: a second start changes nothing.
        var store = File.ReadAllText(fresh.Secrets.StorePath);
        SecretMigration.Run(fresh, freshConnections, _state, TextWriter.Null);
        Assert.Equal(store, File.ReadAllText(fresh.Secrets.StorePath));
    }

    [Fact]
    public void Saving_after_the_move_keeps_the_write_only_behaviour()
    {
        WriteOldFiles();
        var (settings, connections) = Open();
        SecretMigration.Run(settings, connections, _state, TextWriter.Null);

        // A save without a secret keeps it; at a new address it isn't used; clearing removes it.
        connections.Save("unifi-1a2b3c", ProviderCatalog.Unifi, "Renamed router",
            new Dictionary<string, string> { ["url"] = "https://10.0.0.1", ["site"] = "default" }, new Dictionary<string, string>(), []);
        Assert.Equal(RouterKey, connections.Secret("unifi-1a2b3c", "apiKey"));
        Assert.Equal("Renamed router", settings.Secrets.Info().Items.Single(i => i.Name == "connections/unifi-1a2b3c/apiKey").UsedBy.Single().Name);
        connections.Save("unifi-1a2b3c", ProviderCatalog.Unifi, "Renamed router",
            new Dictionary<string, string> { ["url"] = "https://10.0.0.9" }, new Dictionary<string, string>(), []);
        Assert.Null(connections.Secret("unifi-1a2b3c", "apiKey"));
        Assert.Equal("https://10.0.0.1", settings.Secrets.Get("connections/unifi-1a2b3c/apiKey")!.Origin);
        connections.Save("unifi-1a2b3c", ProviderCatalog.Unifi, "Renamed router",
            new Dictionary<string, string> { ["url"] = "https://10.0.0.9" }, new Dictionary<string, string>(), ["apiKey"]);
        Assert.Null(settings.Secrets.Get("connections/unifi-1a2b3c/apiKey"));

        settings.SaveArcane(new("http://arcane.test:3552"), null, clearKey: true);
        Assert.Null(settings.Secrets.Get(AgentSettings.ArcaneKeyItem));
        Assert.True(connections.Delete("duckdns-4d5e6f"));
        Assert.Null(settings.Secrets.Get("connections/duckdns-4d5e6f/token"));
        settings.SaveDns(new(), "new-dns-secret", clearSecret: false);
        Assert.Equal("new-dns-secret", settings.Secrets.Get(AgentSettings.DnsSecretItem)!.Value);
    }

    [Fact]
    public void A_secret_bound_to_another_address_in_the_store_is_never_used()
    {
        var (settings, connections) = Open();
        var id = connections.Save(null, ProviderCatalog.Unifi, "Router",
            new Dictionary<string, string> { ["url"] = "https://10.0.0.1" }, new Dictionary<string, string> { ["apiKey"] = RouterKey }, []);

        // As if a save got its secret into the store but not its new address into the connection's file.
        settings.Secrets.Put($"connections/{id}/apiKey", new(SecretKinds.ApiKey, "for-another-address", [], "https://10.0.0.2"));

        Assert.Null(connections.Secret(id, "apiKey"));
        connections.Save(id, ProviderCatalog.Unifi, "Router",
            new Dictionary<string, string> { ["url"] = "https://10.0.0.1" }, new Dictionary<string, string>(), []);
        Assert.Null(connections.Secret(id, "apiKey"));

        settings.SaveArcane(new("http://arcane.test:3552"), ArcaneKey, clearKey: false);
        settings.Secrets.Put(AgentSettings.ArcaneKeyItem, new(SecretKinds.ApiKey, ArcaneKey, [], "http://elsewhere.test"));
        Assert.Null(settings.Arcane().Settings.ApiKey);
        Assert.NotNull(settings.Arcane().View.Problem);
    }

    [Fact]
    public void A_locked_store_leaves_the_old_files_in_use()
    {
        // A store whose key file is gone: the move can't write to it.
        var (settings, connections) = Open();
        settings.Secrets.Put("settings/other", new(SecretKinds.Other, "x", []));
        File.Delete(settings.Secrets.KeyPath);
        WriteOldFiles();
        var before = Seen(settings, connections);
        var log = new StringWriter();

        SecretMigration.Run(settings, connections, _state, log);

        Assert.Contains("kept its secrets in the old files", log.ToString(), StringComparison.Ordinal);
        Assert.Equal(before, Seen(settings, connections));
        Assert.Equal(RouterKey, connections.Secret("unifi-1a2b3c", "apiKey"));
        Assert.True(File.Exists(Path.Combine(Settings, "dns-client-secret")));
        Assert.False(Directory.Exists(Path.Combine(_state, SecretMigration.BackupFolder)));
        Assert.Throws<Rigging.Agent.AgentRefusal>(() => settings.SaveDns(new(), "typed", clearSecret: false));
    }

    [Fact]
    public void A_move_cut_short_finishes_at_the_next_start()
    {
        WriteOldFiles();
        var (settings, connections) = Open();
        // Stopped after the store was written and the backup made, before the old files were emptied.
        var backup = Directory.CreateDirectory(Path.Combine(_state, SecretMigration.BackupFolder)).FullName;
        File.Copy(Path.Combine(Settings, "arcane-api-key"), Path.Combine(backup, "arcane-api-key"));
        settings.Secrets.Put(AgentSettings.ArcaneKeyItem, new(SecretKinds.ApiKey, ArcaneKey, [], "http://arcane.test:3552"));
        var before = Seen(settings, connections);

        SecretMigration.Run(settings, connections, _state, TextWriter.Null);

        Assert.Equal(before, Seen(settings, connections));
        Assert.False(Directory.Exists(backup));
        Assert.Empty(settings.LegacyFiles());

        // Stopped after the old files were emptied: only the copy is left, and it goes.
        Directory.CreateDirectory(backup);
        File.WriteAllText(Path.Combine(backup, "arcane-api-key"), ArcaneKey);
        SecretMigration.Run(settings, connections, _state, TextWriter.Null);
        Assert.False(Directory.Exists(backup));
    }

    [Fact]
    public void A_move_that_fails_part_way_leaves_the_files_and_the_store_as_they_were()
    {
        WriteOldFiles();
        // A hand-edited file with a secret name the store doesn't keep.
        File.WriteAllText(Path.Combine(Settings, "conn-unifi-9f9f9f.json"),
            """{"provider":"unifi","name":"Odd","values":{"url":"https://10.0.0.3"},"secrets":{"api key":"x"},"secretOrigin":"https://10.0.0.3","order":3}""");
        var (settings, connections) = Open();
        var before = Seen(settings, connections);
        var files = Directory.EnumerateFiles(Settings).ToDictionary(f => f, File.ReadAllText);
        var log = new StringWriter();

        SecretMigration.Run(settings, connections, _state, log);

        Assert.Contains("kept its secrets in the old files", log.ToString(), StringComparison.Ordinal);
        Assert.Equal(before, Seen(settings, connections));
        Assert.False(settings.Secrets.Exists);
        Assert.False(File.Exists(settings.Secrets.KeyPath));
        Assert.Equal(files, Directory.EnumerateFiles(Settings).ToDictionary(f => f, File.ReadAllText));
        Assert.False(Directory.Exists(Path.Combine(_state, SecretMigration.BackupFolder)));
    }

    [Fact]
    public void A_connection_can_be_removed_while_the_store_is_locked_and_its_secrets_go_once_it_opens()
    {
        var (settings, connections) = Open();
        var id = connections.Save(null, ProviderCatalog.DuckDns, "Duck",
            new Dictionary<string, string> { ["names"] = "myhome" }, new Dictionary<string, string> { ["token"] = DuckToken }, []);
        var recovery = settings.Secrets.PendingRecoveryKey()!;
        File.Delete(settings.Secrets.KeyPath);

        Assert.True(connections.Delete(id));
        settings.Secrets.Restore(recovery);
        Assert.Single(settings.Secrets.List("connections/"));
        SecretMigration.Run(settings, connections, _state, TextWriter.Null);
        Assert.Empty(settings.Secrets.List("connections/"));
    }

    [Fact]
    public void Secrets_of_a_connection_whose_file_is_gone_are_dropped()
    {
        var (settings, connections) = Open();
        var id = connections.Save(null, ProviderCatalog.DuckDns, "Duck",
            new Dictionary<string, string> { ["names"] = "myhome" }, new Dictionary<string, string> { ["token"] = DuckToken }, []);
        File.Delete(Path.Combine(Settings, $"conn-{id}.json"));

        SecretMigration.Run(settings, connections, _state, TextWriter.Null);

        Assert.Empty(settings.Secrets.List("connections/"));
    }
}
