using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Agents;
using Rigging.Web.Auth;
using Rigging.Web.Connections;
using Rigging.Web.Data;
using Rigging.Web.DnsRecords;
using Rigging.Web.Engine;
using Rigging.Web.HomePort;
using Rigging.Web.ReverseProxies;
using Rigging.Web.Settings;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Web.Recovery;

/// <param name="Missing">What couldn't be read, also written into the file.</param>
internal sealed record RecoveryExport(string FileName, byte[] Bytes, IReadOnlyList<string> Missing, int Apps, int ComposeFiles);

/// <summary>
/// The disaster recovery export: one file to rebuild apps and routes on a new computer, encrypted with a passphrase
/// typed for this download and never kept. It holds compose files with their values blanked (by the agents, before they
/// leave their hosts), the names of environment variables, and Rigging's records of images, ports, folders, DNS, reverse
/// proxies, HomePort and port forwards. Every download needs a fresh second factor and is audited. There's no API or MCP
/// way to it.
/// </summary>
internal sealed class RecoveryExportService(
    IServiceScopeFactory scopes, AgentConnections agents, Hosts hosts, DnsService dns, RoutesService routes,
    IDataProtectionProvider protection, IConfirmCheck confirm, TimeProvider time) : IDisposable
{
    public const int MinPassphrase = 12;
    public const int MaxPassphrase = 1000;
    public const string AuditAction = "recovery.exported";

    private static readonly TimeSpan AgentLimit = TimeSpan.FromSeconds(60);

    // Making one takes 128 MB for the passphrase, so one at a time.
    private readonly SemaphoreSlim _one = new(1, 1);

    /// <summary>The work factor; tests lower it.</summary>
    internal int WorkFactor { get; set; } = AgeFile.WorkFactor;

    public void Dispose() => _one.Dispose();

    public async Task<(RecoveryExport? Export, string? Refused)> MakeAsync(
        string? sessionId, string? passphrase, Actor actor, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(actor);
        if (!await confirm.AllowsAsync(sessionId, ConfirmGroup.Recovery, ct))
        {
            return (null, "Confirm it's you first.");
        }

        if (passphrase is null || passphrase.Length < MinPassphrase || passphrase.Length > MaxPassphrase)
        {
            return (null, $"Use a passphrase of at least {MinPassphrase} characters. A few words are easy to type and hard to guess.");
        }

        if (!await _one.WaitAsync(0, ct))
        {
            return (null, "An export is already being made. Try again when it's done.");
        }

        try
        {
            var files = new Dictionary<string, string>(StringComparer.Ordinal);
            var records = await GatherAsync(files, ct);
            var zip = RecoveryArchive.Build(records, files);
            var bytes = await Task.Run(() => AgeFile.Encrypt(zip, passphrase, WorkFactor), ct);
            CryptographicOperations.ZeroMemory(zip);

            var apps = records.Hosts.Sum(h => h.Apps.Count);
            var composeFiles = records.Hosts.SelectMany(h => h.Apps).SelectMany(a => a.ComposeFiles).Count(f => f.File is not null);
            var name = $"rigging-recovery-{records.MadeAt.UtcDateTime:yyyyMMdd-HHmmss}.zip.age";
            // Written before the file is handed out: if it can't be, there's no download.
            await using var scope = scopes.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
            AgentAudit.Add(db, time, actor.Name, AuditAction,
                $"{name}: {apps} apps, {composeFiles} compose files, {records.Missing.Count} things missing", actor.Address);
            await db.SaveChangesAsync(ct);
            return (new(name, bytes, records.Missing, apps, composeFiles), null);
        }
        finally
        {
            _one.Release();
        }
    }

    private async Task<RecoveryRecords> GatherAsync(Dictionary<string, string> files, CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var missing = new List<string>();
        var list = await hosts.ListAsync(db, ct);
        var inventories = await db.Inventories.AsNoTracking().ToDictionaryAsync(i => i.HostId, StringComparer.Ordinal, ct);
        var made = new List<RecoveryHost>();
        var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var host in list)
        {
            var record = inventories.GetValueOrDefault(host.Id);
            var snapshot = Read<InventorySnapshot>(record?.SnapshotJson);
            var facts = Read<HostFacts>(record?.HostFactsJson);
            if (!host.Connected)
            {
                missing.Add($"{host.Name} isn't connected: no compose files from it, none of its apps that are taken down, and none of the DNS records, proxy rules or port forwards only it can read.");
            }

            if (snapshot is null)
            {
                missing.Add($"There's no list of what runs on {host.Name}, so its apps aren't here.");
            }
            else if (!host.Connected)
            {
                missing.Add($"The apps listed for {host.Name} are as they were on {snapshot.At.UtcDateTime:yyyy-MM-dd HH:mm} UTC.");
            }

            var folder = RecoveryArchive.Unique(folders, RecoveryArchive.Safe(host.Name));
            var apps = new List<RecoveryApp>();
            var outdated = false;
            var found = snapshot is null ? [] : AppGrouping.Group(snapshot);
            // A project that's been taken down has no containers, so it's asked for by name.
            var down = host.Connected ? await DownAsync(host, found, missing, ct) : [];
            foreach (var app in found.Concat(down.Select(n => new DiscoveredApp($"compose:{n}", n, AppKind.Compose, []))))
            {
                var containers = app.Containers.Select(Container).ToList();
                string? from = null;
                List<RecoveryComposeFile> composeFiles = [];
                IReadOnlyList<string> envNames = [];
                string? without = null;
                if (app.Kind != AppKind.Compose)
                {
                    without = "it wasn't started with Compose";
                }
                else if (host.Connected && !outdated)
                {
                    try
                    {
                        var reply = await agents.AskAsync<StackExportReply>(
                            host.Id, AgentOps.StackExport, new StackArgs(app.Name), ct, AgentLimit);
                        from = reply.Source;
                        envNames = reply.EnvNames;
                        var appFolder = $"compose/{folder}/{RecoveryArchive.Safe(app.Name)}";
                        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { RecoveryArchive.EnvExample };
                        foreach (var file in reply.Files)
                        {
                            string? path = null;
                            if (file.Text is { } text)
                            {
                                var leaf = file.Name[(file.Name.LastIndexOf('/') + 1)..];
                                path = $"{appFolder}/{RecoveryArchive.Unique(names, RecoveryArchive.Safe(leaf))}";
                                files[path] = text;
                            }

                            composeFiles.Add(new(path, file.Name, file.Note));
                            if (path is null)
                            {
                                missing.Add($"{app.Name} on {host.Name}: {file.Name} isn't included. {file.Note}");
                            }
                        }

                        if (envNames.Count > 0)
                        {
                            files[$"{appFolder}/{RecoveryArchive.EnvExample}"] = string.Concat(envNames.Select(n => n + "=\n"));
                        }

                        without = composeFiles.Count == 0 ? reply.Problem ?? "the agent found none" : null;
                    }
                    catch (AgentCallException e) when (e.Code is ChannelErrors.OpNotAllowed)
                    {
                        outdated = true;
                        missing.Add($"Update the Rigging agent on {host.Name} to get compose files from it.");
                    }
                    catch (AgentCallException e)
                    {
                        without = AgentMessages.Describe(e.Code);
                    }
                }

                if (without is not null)
                {
                    missing.Add($"{app.Name} on {host.Name} has no compose file here: {without.TrimEnd('.')}.");
                }

                apps.Add(new(app.Name, app.Kind == AppKind.Compose ? "compose" : "container", containers, from, composeFiles, envNames));
            }

            made.Add(new(host.Name, snapshot?.At, facts?.OperatingSystem, facts?.DockerVersion, facts?.ComposeVersion,
                facts?.Addresses ?? [], apps));
        }

        var hostNames = list.ToDictionary(h => h.Id, h => h.Name, StringComparer.Ordinal);
        return new("rigging-recovery/1", time.GetUtcNow(), made,
            await DnsAsync(missing, ct),
            await ProxyAsync(missing, ct),
            await PortalsAsync(scope.ServiceProvider, db, missing, ct),
            await RoutersAsync(list, missing, ct),
            await WiringsAsync(db, hostNames, ct),
            missing);
    }

    // The adopted and Arcane projects on a host that have no containers to show up in its inventory.
    private async Task<IReadOnlyList<string>> DownAsync(
        HostSummary host, IReadOnlyList<DiscoveredApp> found, List<string> missing, CancellationToken ct)
    {
        var there = found.Where(a => a.Kind == AppKind.Compose).Select(a => a.Name).ToList();
        var down = new SortedSet<string>(StringComparer.Ordinal);
        try
        {
            var status = await agents.AskAsync<StackStatus>(host.Id, AgentOps.StackStatus, null, ct, AgentLimit);
            down.UnionWith(status.Projects.Where(p => p.Adopted).Select(p => p.Project).Except(there, StringComparer.Ordinal));
            if (status.RegistryProblem is { } damaged)
            {
                missing.Add($"Adopted apps on {host.Name} may be missing: {damaged}");
            }
        }
        catch (AgentCallException e)
        {
            missing.Add($"Couldn't check {host.Name} for adopted apps that are taken down: {AgentMessages.Describe(e.Code)}");
        }

        try
        {
            var arcane = await agents.AskAsync<ArcaneProjects>(host.Id, AgentOps.ArcaneProjects, null, ct, AgentLimit);
            if (arcane is { Configured: true, Problem: { } problem })
            {
                missing.Add($"Couldn't ask Arcane on {host.Name} for apps that are taken down: {problem}");
            }

            foreach (var project in arcane.Projects)
            {
                if (!there.Exists(project.Is) && !down.Any(project.Is))
                {
                    down.Add(project.ComposeName is { Length: > 0 } compose ? compose : (project.DirName ?? project.Name).ToLowerInvariant());
                }
            }
        }
        catch (AgentCallException e) when (e.Code is ChannelErrors.OpNotAllowed)
        {
            // An agent without Arcane has no Arcane apps.
        }
        catch (AgentCallException e)
        {
            missing.Add($"Couldn't ask Arcane on {host.Name} for apps that are taken down: {AgentMessages.Describe(e.Code)}");
        }

        return [.. down];
    }

    private static RecoveryContainer Container(ContainerInfo c) => new(
        AppGrouping.ContainerName(c), c.Compose?.Service, c.Image.Reference, Pinned(c.Image), c.RestartPolicy, c.Ports,
        [.. c.Mounts.Select(m => new RecoveryMount(
            m.Kind.ToString().ToLowerInvariant(), m.Destination, m.Kind == MountKind.Bind ? m.Source : null, m.VolumeName, m.ReadOnly))],
        [.. c.Networks.Select(n => n.Name)]);

    /// <summary><c>name:tag@sha256:…</c>, or the reference as it is when the digest isn't known (an image built on the host).</summary>
    internal static string Pinned(ImageInfo image) =>
        image.Digest is null || image.Reference.StartsWith("sha256:", StringComparison.Ordinal)
            ? image.Reference
            : $"{image.Reference.Split('@')[0]}@{image.Digest}";

    private static T? Read<T>(string? json)
        where T : class
    {
        try
        {
            return json is null ? null : JsonSerializer.Deserialize<T>(json, RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private async Task<IReadOnlyList<RecoveryZone>> DnsAsync(List<string> missing, CancellationToken ct)
    {
        var zones = new List<RecoveryZone>();
        foreach (var (host, zone) in await dns.ZonesAsync(ct))
        {
            var view = await dns.ListAsync(host.Id, zone, ct);
            if (view.Problem is { } problem)
            {
                missing.Add($"DNS records of {zone} couldn't be read: {problem}");
                continue;
            }

            var follows = await dns.FollowListAsync(host.Id, ct);
            zones.Add(new(zone,
                [.. view.Records.Select(r => new RecoveryDnsRecord(r.FullName, r.Type, r.Values, r.Ttl, r.Owner.ToString()))],
                [.. (follows?.Names ?? []).Where(n => n == zone || n.EndsWith("." + zone, StringComparison.OrdinalIgnoreCase))]));
        }

        if (zones.Count == 0)
        {
            missing.Add("No DNS records: no connected host has DNS set up, or it couldn't be read.");
        }

        return zones;
    }

    private async Task<IReadOnlyList<RecoveryProxyRule>> ProxyAsync(List<string> missing, CancellationToken ct)
    {
        var view = await routes.ListRulesAsync(ct);
        missing.AddRange(view.Problems.Select(p => $"Reverse proxy rules: {p}"));
        return [.. view.Rules.Select(r => new RecoveryProxyRule(
            r.HostName, r.Rule.ConnectionName, r.Rule.Description,
            $"{r.Rule.SourceScheme}://{r.Rule.SourceHost}:{r.Rule.SourcePort}",
            $"{r.Rule.DestinationScheme}://{r.Rule.DestinationHost}:{r.Rule.DestinationPort}", r.Rule.Owned))];
    }

    private async Task<IReadOnlyList<RecoveryPortal>> PortalsAsync(
        IServiceProvider services, RiggingDb db, List<string> missing, CancellationToken ct)
    {
        var portals = new List<RecoveryPortal>();
        foreach (var portal in await Portals.ListAsync(db, protection, ct))
        {
            if (portal is not { Url: { } url, Token: { } token })
            {
                missing.Add($"{portal.Name}'s routes and tabs couldn't be read: its address or token isn't set.");
                continue;
            }

            var snapshot = await services.GetRequiredService<HomePortClient>().FetchAsync(url, token, ct);
            if (snapshot.Problem is { } problem)
            {
                missing.Add($"{portal.Name}: {problem}");
            }

            portals.Add(new(portal.Name, url.GetLeftPart(UriPartial.Path),
                [.. (snapshot.GateApps ?? []).Select(g => new RecoveryRoute(
                    g.Host, g.PathPrefix, g.Upstream, g.Mode, g.Summary, g.Enabled, g.Maintenance))],
                [.. (snapshot.Tabs ?? []).Select(t => new RecoveryTab(t.Name, t.Url, t.Category, t.Enabled, t.WhoSees))]));
        }

        return portals;
    }

    private async Task<IReadOnlyList<RecoveryRouter>> RoutersAsync(
        IReadOnlyList<HostSummary> list, List<string> missing, CancellationToken ct)
    {
        var routers = new List<RecoveryRouter>();
        foreach (var host in list.Where(h => h.Connected))
        {
            try
            {
                var found = await agents.AskAsync<RouterOverview>(host.Id, AgentOps.RouterOverview, new RouterArgs(ListOnly: true), ct);
                foreach (var connection in found.Connections)
                {
                    var overview = await agents.AskAsync<RouterOverview>(
                        host.Id, AgentOps.RouterOverview, new RouterArgs(connection.Id), ct, AgentLimit);
                    if (overview.Problem is { } problem)
                    {
                        missing.Add($"Port forwards of {connection.Name} may be incomplete: {problem}");
                    }

                    routers.Add(new(host.Name, connection.Name, [.. overview.Forwards.Select(f => f.Forward)]));
                }
            }
            catch (AgentCallException e)
            {
                missing.Add($"Port forwards couldn't be read through {host.Name}: {AgentMessages.Describe(e.Code)}");
            }
        }

        return routers;
    }

    private static async Task<IReadOnlyList<RecoveryWiring>> WiringsAsync(
        RiggingDb db, Dictionary<string, string> hostNames, CancellationToken ct)
    {
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith("wiring:")).OrderBy(s => s.Key).ToListAsync(ct);
        var wirings = new List<RecoveryWiring>();
        foreach (var row in rows)
        {
            // wiring:<host id>:<app id>; app ids have colons of their own.
            if (row.Key.Split(':', 3) is not [_, var host, _])
            {
                continue;
            }

            try
            {
                if (row.Value is not null && JsonSerializer.Deserialize<WiringRecord>(row.Value) is { } w)
                {
                    wirings.Add(new(hostNames.GetValueOrDefault(host, host), w.AppName, w.Address, w.Dns?.Name, w.Dns?.Type,
                        w.Proxy is not null, w.Gated));
                }
            }
            catch (JsonException)
            {
                // A row Rigging can't read any more says nothing about the app.
            }
        }

        return wirings;
    }
}
