using System.Text;
using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary><c>stack.export</c>: a project's compose files for the disaster recovery export.</summary>
internal sealed partial class StackOperations
{
    // One reply has to fit in one channel message.
    private const int MaxExportText = 300_000;

    /// <summary>Arcane's copy of a project's files (<see cref="Library.AppActions.RawComposeAsync"/>).</summary>
    public Func<string, CancellationToken, Task<(string? FileName, string? Compose, string? Env, string? Problem)?>>? ArcaneCompose { get; init; }

    /// <summary>
    /// One project's compose files with their values blanked (<see cref="ComposeRedactor"/>): an adopted project's from
    /// its folder, or the copy kept at adoption, and otherwise Arcane's. Of the environment files only the variable names
    /// are given. Nothing unblanked leaves this method.
    /// </summary>
    public async Task<StackExportReply> ExportAsync(StackArgs args, CancellationToken ct)
    {
        var project = args.Project;
        var (entries, damaged) = registry.Read();
        if (entries.FirstOrDefault(e => e.Project == project) is { } entry)
        {
            return await ExportAdoptedAsync(entry, ct);
        }

        if (ArcaneCompose is not null && await ArcaneCompose(project, ct) is { } held)
        {
            if (held.Compose is null)
            {
                return new(project, null, [], [], held.Problem ?? "Arcane has no compose file for it.");
            }

            var (names, secrets) = ComposeRedactor.Env(held.Env ?? "");
            return new(project, "arcane", [Blanked(held.FileName ?? "compose.yaml", ComposeRedactor.Redact(held.Compose, secrets), null)], names);
        }

        return new(project, null, [], [], damaged
            ?? "It isn't adopted and Arcane doesn't manage it, so the agent doesn't hand out its compose file. Adopt it under Containers, or copy the file yourself.");
    }

    private async Task<StackExportReply> ExportAdoptedAsync(RegistryEntry entry, CancellationToken ct)
    {
        var containers = ProjectContainers(await operations.InventoryListAsync(ct), entry.Project);
        var running = containers.SelectMany(c => c.Compose!.ConfigFiles).ToHashSet(StringComparer.Ordinal);
        var snapshot = Kept(entry.Project);
        var kept = snapshot?.Files ?? new Dictionary<string, string>();
        // Which files adoption took for compose files. An older copy didn't note it.
        var roles = snapshot?.Compose?.ToHashSet(StringComparer.Ordinal);
        var folders = settings.Current().Folders;
        string? Now(string path) => Inside(path, folders) && ReadFile(path) is { } bytes ? Encoding.UTF8.GetString(bytes) : null;

        // Adoption tracks compose files and environment files alike; a blank hash is one that wasn't there.
        var tracked = entry.Files.Where(f => f.Hash.Length > 0).Select(f => f.Path).ToList();
        var composeFiles = tracked.Where(IsCompose).ToList();
        var dirs = composeFiles.Select(f => f[..Math.Max(0, f.LastIndexOf('/'))])
            .Concat(containers.Select(c => c.Compose!.WorkingDir).OfType<string>().Select(d => d.TrimEnd('/')))
            .Distinct(StringComparer.Ordinal);

        // Environment files are read for their variable names, and to blank copies of their secrets. They're never sent.
        var env = new StringBuilder();
        foreach (var path in tracked.Except(composeFiles).Where(p => !IsYaml(p))
            .Concat(dirs.Select(d => d + "/.env")).Distinct(StringComparer.Ordinal))
        {
            env.Append(Now(path) ?? kept.GetValueOrDefault(path)).Append('\n');
        }

        var (names, secrets) = ComposeRedactor.Env(env.ToString());
        // An environment file can be named like a YAML file: its secrets count too, though its names aren't listed.
        secrets = [.. secrets, .. tracked.Except(composeFiles).Where(IsYaml)
            .SelectMany(p => ComposeRedactor.Env(Now(p) ?? kept.GetValueOrDefault(p) ?? "").Secrets)];

        var held = composeFiles.Select(path =>
        {
            var now = Now(path);
            return (Path: path, Text: now ?? kept.GetValueOrDefault(path), Kept: now is null);
        }).ToList();
        // All together: what one file shows to be secret is blanked in every one.
        var readable = held.Where(f => f.Text is not null).ToList();
        var blanked = readable.Zip(ComposeRedactor.RedactAll([.. readable.Select(f => f.Text!)], secrets))
            .ToDictionary(f => f.First.Path, f => f.Second, StringComparer.Ordinal);
        var files = new List<StackExportFile>();
        var size = 0;
        foreach (var (path, text, old) in held)
        {
            var made = text is not null
                ? Blanked(path, blanked[path], old ? "The agent couldn't read it now, so this is the copy kept when it was adopted." : null)
                : new StackExportFile(path, null, "The agent couldn't read it and has no copy.");
            size += made.Text?.Length ?? 0;
            files.Add(size > MaxExportText ? new(path, null, "Too large to include. Copy it yourself.") : made);
        }

        return new(entry.Project, "adopted", files, names);

        // What Docker says it was made from; with no containers left, the YAML files adoption saw.
        bool IsCompose(string path) => !Path.GetFileName(path).EndsWith(".env", StringComparison.OrdinalIgnoreCase)
            && (running.Count == 0
                ? roles?.Contains(path) ?? IsYaml(path)
                : running.Contains(path) || (OverrideNames.Contains(Path.GetFileName(path)) && (roles?.Contains(path) ?? true)));

        static bool IsYaml(string path) =>
            path.EndsWith(".yml", StringComparison.OrdinalIgnoreCase) || path.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase);
    }

    private static StackExportFile Blanked(string name, string? redacted, string? note) =>
        redacted is not null && redacted.Length <= MaxExportText
            ? new(name, redacted, note)
            : new(name, null, "Rigging couldn't read this file well enough to be sure nothing secret would be left in it, so it isn't included. Copy it yourself.");

    private IReadOnlyDictionary<string, string> KeptSnapshot(string project) =>
        Kept(project)?.Files ?? new Dictionary<string, string>();

    // The copy kept at adoption, or null when there's none or it can't be read.
    private Snapshot? Kept(string project)
    {
        try
        {
            return store.Get(SnapshotPrefix + project) is { } item
                && JsonSerializer.Deserialize<Snapshot>(item.Value, Json) is { Files: not null } kept
                    ? kept
                    : null;
        }
        catch (Exception e) when (e is AgentRefusal or JsonException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    // A file is compared line by line only when it's a compose file on both sides; anything else by variable names, which
    // never shows a value. An older copy didn't note which is which: then today's compose files say, and one that's gone
    // since is compared by name.
    private static HashSet<string> ComposeAmong(Snapshot kept, Snapshot now)
    {
        var today = now.Compose?.ToHashSet(StringComparer.Ordinal) ?? [];
        var before = kept.Compose?.ToHashSet(StringComparer.Ordinal) ?? today;
        return kept.Files.Keys.Union(now.Files.Keys, StringComparer.Ordinal)
            .Where(p => (!kept.Files.ContainsKey(p) || before.Contains(p)) && (!now.Files.ContainsKey(p) || today.Contains(p)))
            .ToHashSet(StringComparer.Ordinal);
    }
}
