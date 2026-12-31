using System.Text.Json;
using Rigging.Agent.Secrets;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Settings;

/// <summary>A secret in a file from before the secret store, with the store name it moves to.</summary>
internal sealed record LegacySecret(string Name, SecretPut Put, string SourceFile)
{
    public override string ToString() => $"LegacySecret {{ {Name} }}";
}

/// <summary>
/// Moves the secrets that older agents kept in plain owner-only files under <c>settings/</c> into the secret store,
/// when <c>run</c> starts. The old files are copied to <c>secrets-backup/</c> first. Only once the settings and
/// connections read back exactly as before (through the same code the agent uses) is the copy deleted; otherwise the
/// old files and the store are put back as they were and the agent goes on using the files. Run again at every start,
/// so a move that was cut short finishes. It never stops the agent from starting.
/// </summary>
internal static class SecretMigration
{
    public const string BackupFolder = "secrets-backup";

    public static void Run(AgentSettings settings, ConnectionStore connections, string stateDirectory, TextWriter log)
    {
        var store = settings.Secrets;
        var backup = Path.Combine(stateDirectory, BackupFolder);
        IReadOnlyList<LegacySecret> legacy = [.. settings.LegacySecrets(), .. connections.LegacySecrets()];
        var files = settings.LegacyFiles().Concat(legacy.Select(l => l.SourceFile)).Distinct(StringComparer.Ordinal).ToList();
        if (files.Count == 0)
        {
            Tidy(store, connections, backup, log);
            return;
        }

        var before = Observe(settings, connections);
        var previous = store.Snapshot();
        try
        {
            SecretStore.CreateFolder(backup);
            foreach (var file in files)
            {
                KeyFiles.WriteOwnerOnly(Path.Combine(backup, Path.GetFileName(file)), File.ReadAllText(file));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            log.WriteLine("The agent couldn't back up its old secret files, so it left them as they are and goes on using them.");
            return;
        }

        try
        {
            if (legacy.Count > 0)
            {
                store.Change(legacy.ToDictionary(l => l.Name, l => (SecretPut?)l.Put, StringComparer.Ordinal));
            }

            connections.StripLegacy();
            settings.StripLegacy();
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException or ArgumentException or JsonException)
        {
            PutBack(backup, settings, store, previous, log);
            log.WriteLine(e is AgentRefusal
                ? $"The agent kept its secrets in the old files: {e.Message}"
                : "The agent kept its secrets in the old files: it couldn't write its state folder.");
            return;
        }

        if (before == Observe(settings, connections))
        {
            Directory.Delete(backup, recursive: true);
            if (legacy.Count > 0)
            {
                log.WriteLine($"Moved {legacy.Count} secret(s) into the agent's encrypted secret store.");
            }

            if (store.Info().RecoveryKeyPending)
            {
                log.WriteLine("The secret store's recovery key hasn't been saved yet: open this host in Rigging to see it, once.");
            }
        }
        else
        {
            PutBack(backup, settings, store, previous, log);
            log.WriteLine("The agent couldn't check its secrets after moving them, so it put the old files back and goes on using them.");
        }
    }

    // A move that was cut short after the old files were emptied leaves only the copy, which the store makes redundant.
    private static void Tidy(SecretStore store, ConnectionStore connections, string backup, TextWriter log)
    {
        if (store.Info().State != SecretStoreStates.Open)
        {
            return;
        }

        try
        {
            if (Directory.Exists(backup))
            {
                Directory.Delete(backup, recursive: true);
            }

            if (connections.PruneSecrets() is > 0 and var pruned)
            {
                log.WriteLine($"Removed the stored secrets of {pruned} deleted connection(s).");
            }
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            // Tried again at the next start.
        }
    }

    // The store goes back too: the agent reads it before the old files, so a half move must leave nothing in it.
    private static void PutBack(
        string backup, AgentSettings settings, SecretStore store, (string? Store, bool KeyExisted) previous, TextWriter log)
    {
        try
        {
            foreach (var copy in Directory.EnumerateFiles(backup))
            {
                KeyFiles.WriteOwnerOnly(Path.Combine(settings.FolderPath, Path.GetFileName(copy)), File.ReadAllText(copy));
            }

            store.Revert(previous);
            Directory.Delete(backup, recursive: true);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgentRefusal)
        {
            log.WriteLine($"The agent couldn't put back all of its old secret files. Copies are in {backup}.");
        }
    }

    // What the agent would use and what the UI would show, secrets included. Compared in memory only, never written.
    private static string Observe(AgentSettings settings, ConnectionStore connections)
    {
        var (dns, dnsView) = settings.Dns();
        var (arcane, arcaneView) = settings.Arcane();
        var used = new SortedDictionary<string, string?>(StringComparer.Ordinal)
        {
            ["dns"] = JsonSerializer.Serialize(dns, RiggingJson.Options),
            ["dns.view"] = JsonSerializer.Serialize(dnsView, RiggingJson.Options),
            ["arcane"] = JsonSerializer.Serialize(arcane, RiggingJson.Options),
            ["arcane.view"] = JsonSerializer.Serialize(arcaneView, RiggingJson.Options),
            ["views"] = JsonSerializer.Serialize(connections.Views(), RiggingJson.Options),
        };
        foreach (var (key, value) in connections.Observe())
        {
            used[key] = value;
        }

        return JsonSerializer.Serialize(used);
    }
}
