using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Rigging.Agent.Alerts;
using Rigging.Agent.Channel;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Agent.Settings;
using Rigging.Agent.Stacks;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Edge;

/// <summary>
/// Rigging's own Caddy (docs/design-library.md §6.2): the <c>rigging-edge</c> Compose project, deployed through Arcane
/// only when an admin asks, its routes, and a certificate for each from the agent's own DNS-01. The private keys and
/// the DNS credential never leave this host. Existing containers are never changed.
/// </summary>
internal sealed partial class EdgeOperations(
    string stateDirectory, Func<ArcaneSettings> arcane, Func<IAgentOperations> docker, HttpMessageHandler arcaneHandler,
    Func<CertIssueArgs, CancellationToken, Task<CertIssueResult>> issue, AgentJobs jobs, TimeProvider time, TextWriter log) : IProviderTest, IDisposable
{
    public const string Folder = "edge";

    private const string JobKey = "edge";

    // Where the image of an update is named while Arcane downloads it.
    private const string PullProject = EdgeNames.Project + "-pull";

    private static readonly TimeSpan PutBackLimit = TimeSpan.FromMinutes(5);

    internal static readonly TimeSpan DeployLimit = TimeSpan.FromMinutes(15);

    private static readonly TimeSpan CertificateLimit = TimeSpan.FromMinutes(10);

    private static readonly string[] ProxyImages =
        ["nginx-proxy-manager", "swag", "traefik", "caddy", "zoraxy", "nginx-proxy", "homeport"];

    private readonly string _state = Path.GetFullPath(stateDirectory);
    private readonly string _folder = Path.Combine(Path.GetFullPath(stateDirectory), Folder);
    private readonly SemaphoreSlim _lock = new(1, 1);

    // Keeps a read of the record off a write of it: Windows refuses one while the other has the file.
    private readonly Lock _file = new();
    private readonly ConcurrentDictionary<string, string> _issuing = new(StringComparer.Ordinal);
    private string? _change;
    private bool _removing;

    /// <summary>Whether something answers on a port of this computer. Tests swap in their own.</summary>
    public Func<string, int, CancellationToken, Task<bool>> Listening { get; init; } = ConnectsAsync;

    /// <summary>This computer's addresses as seen from the agent's network: its gateways.</summary>
    public Func<IReadOnlyList<string>> Gateways { get; init; } = DefaultGateways;

    public bool InContainer { get; init; } = Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true";

    /// <summary>Caddy's admin API for tests; null connects to its socket.</summary>
    public Func<HttpMessageHandler>? AdminHandler { get; init; }

    /// <summary>Whether a reverse proxy connection here (DSM) can send a name on to Caddy.</summary>
    public Func<bool> CanFront { get; init; } = () => false;

    /// <summary>DSM's reverse proxy rules, to say which of them holds a port. None where DSM can't be asked.</summary>
    public Func<CancellationToken, Task<IReadOnlyList<ProxyRule>>> ProxyRules { get; set; } = _ => Task.FromResult<IReadOnlyList<ProxyRule>>([]);

    public Action<AgentAlert>? Alert { get; set; }

    public TimeSpan VerifyDelay { get; init; } = TimeSpan.FromSeconds(2);

    /// <summary>How long saving a route waits for its certificate before it answers.</summary>
    public TimeSpan CertificateWait { get; init; } = TimeSpan.FromSeconds(30);

    public string Provider => ProviderCatalog.CaddyEdge;

    /// <summary>Whether Caddy's route for the name is also sent there by a proxy in front.</summary>
    public bool IsFront(string name) => Peek()?.Routes.Any(r => r.Name == name && r.Front) == true;

    public void Dispose() => _lock.Dispose();

    private string RecordPath => Path.Combine(_folder, "edge.json");

    private string ConfigPath => Path.Combine(_folder, "config", EdgeConfig.ConfigFile);

    private string Certificates => Path.Combine(_folder, "certs");

    private CaddyAdmin Admin => new(Path.Combine(_folder, "admin", EdgeConfig.SocketFile), AdminHandler);

    // ---- status ----

    public async Task<EdgeStatus> StatusAsync(CancellationToken ct, string? problem = null)
    {
        var record = Load();
        var job = _change is null ? null : jobs.Get(_change);
        var containers = (await docker().InventoryListAsync(ct)).Containers;
        var own = containers.Where(Ours).ToList();
        var running = own.Count > 0 && own.All(c => c.State == ContainerState.Running);

        string state;
        var message = job is { State: JobStates.Failed or JobStates.Succeeded } ? job.Message : null;
        if (job?.State == JobStates.Running)
        {
            state = _removing ? EdgeStates.Removing : EdgeStates.Deploying;
        }
        else if (record is { Deployed: true })
        {
            state = running ? EdgeStates.Running : EdgeStates.Stopped;
        }
        else
        {
            state = record is null && job?.State != JobStates.Failed ? EdgeStates.None : EdgeStates.Failed;
            if (record is not null)
            {
                message ??= "Setting it up didn't finish. Try again.";
            }
        }

        var (ports, note, portProblem) = record is { Deployed: true }
            ? ((record.HttpsPort, record.HttpPort, record.BackPort), PortNote(record.HttpsPort), null)
            : await PortsAsync(containers, ct);
        problem ??= state is EdgeStates.None or EdgeStates.Failed
            ? await CannotDeployAsync(record, own.Count, ct) ?? portProblem
            : job is { State: JobStates.Failed } ? job.Message : null;
        var routes = (record?.Routes ?? []).Select(r => new EdgeRoute(
            r.Name, Address(r), r.Front, r.NotAfter, r.Problem, Issuing(r.Name))).ToList();
        var others = containers
            .Where(c => !Ours(c) && c.State == ContainerState.Running && IsProxy(c.Image.Reference))
            .Select(c => c.Name)
            .ToList();
        return new(state, message, ports.Item1, ports.Item2, ports.Item3, note, others, CanFront(), routes, problem,
            record is { Deployed: true } && record.Image != EdgeConfig.Image);
    }

    private static string? PortNote(int https) => https == 443
        ? null
        : $"Something else on this computer already uses port 443 (on a Synology NAS that's DSM), so Caddy listens on {https}.";

    private static bool IsProxy(string image)
    {
        var repository = ProtectedImages.Repository(image);
        return ProxyImages.Contains(repository[(repository.LastIndexOf('/') + 1)..], StringComparer.Ordinal);
    }

    private static bool Ours(ContainerInfo c) =>
        c.Compose?.Project == EdgeNames.Project || c.AllowedLabels.GetValueOrDefault("com.docker.compose.project") == EdgeNames.Project;

    private async Task<string?> CannotDeployAsync(EdgeRecord? record, int containers, CancellationToken ct)
    {
        if (arcane().Problem() is { } problem)
        {
            return $"Caddy is installed through Arcane. {problem}";
        }

        if (record is null && containers > 0)
        {
            return $"This computer already has a Compose project called {EdgeNames.Project} that Rigging didn't make.";
        }

        return (await HostFolderAsync(ct)).Problem;
    }

    // ---- ports and paths ----

    private async Task<((int, int?, int?) Ports, string? Note, string? Problem)> PortsAsync(
        IReadOnlyList<ContainerInfo> containers, CancellationToken ct)
    {
        var addresses = await AddressesAsync(ct);
        async Task<bool> Taken(int port)
        {
            if (containers.Where(c => !Ours(c)).Any(c => c.Ports.Any(p => p.HostPort == port
                    && p.Protocol.Equals("tcp", StringComparison.OrdinalIgnoreCase))))
            {
                return true;
            }

            var tried = await Task.WhenAll(addresses.Select(a => Listening(a, port, ct)));
            return tried.Any(t => t);
        }

        if (!await Taken(443))
        {
            return ((443, await Taken(80) ? null : 80, null), null, null);
        }

        var https = await Taken(8443) ? 0 : 8443;
        int? back = null;
        for (var port = 8480; port < 8490 && back is null; port++)
        {
            back = await Taken(port) ? null : port;
        }

        return https == 0
            ? ((8443, null, back), PortNote(8443), await BothTakenAsync(containers, ct))
            : ((https, null, back), PortNote(https), null);
    }

    private async Task<string> BothTakenAsync(IReadOnlyList<ContainerInfo> containers, CancellationToken ct)
    {
        IReadOnlyList<ProxyRule> rules = [];
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        // This answers a page, so a DSM that's slow to say isn't waited for.
        limit.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            rules = await ProxyRules(limit.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
        }

        return "Ports 443 and 8443 are both in use on this computer. Free one of them. "
            + $"{Holder(containers, rules, 443)} {Holder(containers, rules, 8443)}";
    }

    // Who holds a port, as far as the agent can tell, and where to free it.
    private static string Holder(IReadOnlyList<ContainerInfo> containers, IReadOnlyList<ProxyRule> rules, int port)
    {
        static string Few(IEnumerable<string> names)
        {
            var all = names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            return string.Join(", ", all.Take(3)) + (all.Count > 3 ? $" and {all.Count - 3} more" : "");
        }

        var publishing = containers.Where(c => !Ours(c) && c.Ports.Any(p => p.HostPort == port
            && p.Protocol.Equals("tcp", StringComparison.OrdinalIgnoreCase))).Select(c => c.Name.TrimStart('/')).ToList();
        if (publishing.Count > 0)
        {
            return $"Port {port} is published by the container {Few(publishing)}: stop it, or give it another port.";
        }

        var named = rules.Where(r => r.ConnectionId != EdgeNames.ConnectionId && r.SourcePort == port).Select(r => r.SourceHost).ToList();
        if (named.Count > 0)
        {
            // Rules on 443 only share DSM's own port, so moving them frees nothing.
            return port == 443
                ? $"Port 443 is DSM's (its reverse proxy serves {Few(named)} there), and DSM keeps it either way, so free 8443."
                : $"Port {port} is used by DSM's reverse proxy for {Few(named)}: change it in DSM under Control Panel > "
                    + "Login Portal > Advanced > Reverse Proxy.";
        }

        var host = containers.Where(c => !Ours(c) && c.State == ContainerState.Running && c.Risk.HostNetwork)
            .Select(c => c.Name.TrimStart('/')).ToList();
        var maybe = host.Count > 0 ? $" It may be a container on the host network: {Few(host)}." : "";
        return $"Port {port} is held by a program that publishes no container port.{maybe} "
            + (port == 443
                ? "On a Synology NAS that's DSM, which keeps it, so free 8443."
                : "On a Synology NAS, look in Control Panel > Login Portal (DSM's own ports) and at Web Station's web portals.");
    }

    // Where a program on this computer could answer: its LAN addresses, the Docker gateways and Docker Desktop's name.
    private async Task<IReadOnlyList<string>> AddressesAsync(CancellationToken ct)
    {
        var facts = await docker().HostFactsAsync(ct);
        return [.. (facts.Addresses ?? []).Concat(Gateways()).Append(EdgeConfig.HostGateway)
            .Concat(InContainer ? [] : ["127.0.0.1"]).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    private static async Task<bool> ConnectsAsync(string host, int port, CancellationToken ct)
    {
        using var client = new TcpClient();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(1));
        try
        {
            await client.ConnectAsync(host, port, limit.Token);
            return true;
        }
        catch (Exception e) when (e is SocketException || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }
    }

    internal static IReadOnlyList<string> DefaultGateways()
    {
        try
        {
            return
            [
                .. NetworkInterface.GetAllNetworkInterfaces()
                    .Where(n => n.OperationalStatus == OperationalStatus.Up)
                    .SelectMany(n => n.GetIPProperties().GatewayAddresses)
                    .Select(g => g.Address)
                    .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !a.Equals(IPAddress.Any))
                    .Select(a => a.ToString()),
            ];
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
        {
            return [];
        }
    }

    // The edge folder as the Docker daemon names it, from where the agent's own state folder is mounted from.
    private async Task<(string? Folder, string? Problem)> HostFolderAsync(CancellationToken ct)
    {
        if (!InContainer)
        {
            return (_folder, null);
        }

        var mounts = await docker().OwnMountsAsync(ct);
        var mounted = mounts.Keys
            .Where(d => _state == d || _state.StartsWith(d.TrimEnd('/') + "/", StringComparison.Ordinal))
            .MaxBy(d => d.Length);
        return mounted is null
            ? (null, "The agent couldn't find where its state folder is on this computer, so it can't share files with Caddy. "
                + "Run the agent with the command from Hosts > Add host.")
            : (mounts[mounted].TrimEnd('/') + _state[mounted.TrimEnd('/').Length..].TrimEnd('/') + "/" + Folder, null);
    }

    // ---- deploy and remove ----

    /// <summary>Starts setting Caddy up, or updating it. Nothing changes when it can't be done.</summary>
    public async Task<EdgeStatus> DeployAsync(CancellationToken ct)
    {
        var settings = arcane();
        var record = Load();
        var own = (await docker().InventoryListAsync(ct)).Containers.Count(Ours);
        if (await CannotDeployAsync(record, own, ct) is { } problem)
        {
            return await StatusAsync(ct, problem);
        }

        var folder = (await HostFolderAsync(ct)).Folder!;
        var started = jobs.Start(record is { Deployed: true } ? "update Caddy" : "set up Caddy", JobKey, DeployLimit,
            limit => DeployJobAsync(settings, folder, limit));
        if (started.Id is null)
        {
            return await StatusAsync(ct, started.Message);
        }

        (_change, _removing) = (started.Id, false);
        Alert?.Invoke(new AgentAlert("Caddy is being set up",
            "Rigging is setting up its own Caddy reverse proxy on this host. If that wasn't you, check who has admin access.",
            Urgent: false));
        return await StatusAsync(ct);
    }

    private async Task<string> DeployJobAsync(ArcaneSettings settings, string folder, CancellationToken ct)
    {
        using var http = new HttpClient(arcaneHandler, disposeHandler: false) { Timeout = Timeout.InfiniteTimeSpan };
        var client = new ArcaneClient(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
        var before = Load();
        if (await ProjectAsync(client, ct) is { } existing && before?.ProjectId != existing.Id)
        {
            throw new ArcaneException(
                $"Arcane already has a project called {EdgeNames.Project} that Rigging didn't make. Delete or rename it in Arcane, then try again.");
        }

        // The Caddy that's there stays until the new image is on this computer.
        var update = before is { Deployed: true } && before.Image != EdgeConfig.Image;
        if (update)
        {
            await PullAsync(client, ct);
        }

        try
        {
            return $"Caddy is running on port {await ReplaceAsync(client, folder, before, EdgeConfig.Image, ct)}.";
        }
        catch (Exception e) when (update)
        {
            throw await PutBackAsync(client, folder, before!, e);
        }
    }

    // Takes down what's there and starts one from the image, which the record names once it was seen running.
    private async Task<int> ReplaceAsync(
        ArcaneClient client, string folder, EdgeRecord? before, string image, CancellationToken ct)
    {
        if (await ProjectAsync(client, ct) is { } existing && Load()?.ProjectId == existing.Id)
        {
            await client.DestroyProjectAsync(existing.Id, ct);
        }

        await GoneAsync(ct);
        var containers = (await docker().InventoryListAsync(ct)).Containers;
        (int Https, int? Http, int? Back) ports;
        if (before is { Deployed: true })
        {
            // An update keeps the addresses people already use.
            ports = (before.HttpsPort, before.HttpPort, before.BackPort);
        }
        else
        {
            var (chosen, _, problem) = await PortsAsync(containers, ct);
            ports = problem is null ? chosen : throw new ArcaneException(problem);
        }

        MakeFolders();
        while (true)
        {
            var record = (await ChangeRecordAsync(now => (now ?? new EdgeRecord(0, null, null, "", null, false, [])) with
            {
                HttpsPort = ports.Https, HttpPort = ports.Http, BackPort = ports.Back, ProjectId = null,
            }, ct, writeConfig: true))!;
            var id = await client.CreateProjectAsync(EdgeNames.Project, EdgeConfig.Compose(record with { Image = image }, folder, User()), ct);
            await ChangeRecordAsync(now => now! with { ProjectId = id }, ct);
            try
            {
                await client.UpAsync(id, log, ct);
                break;
            }
            catch (ArcaneException e) when (LibraryInstaller.PortTaken(e.Detail) && before is not { Deployed: true }
                && Fallback(ports) is { } next)
            {
                // Something the check couldn't see holds a port.
                await client.DestroyProjectAsync(id, ct);
                ports = next;
            }
        }

        await StartedAsync(ct);
        await ChangeRecordAsync(now => now! with { Deployed = true, Image = image }, ct);
        return ports.Https;
    }

    // An update that didn't work: the version from before runs again. Returns what to say about both.
    private async Task<ArcaneException> PutBackAsync(ArcaneClient client, string folder, EdgeRecord before, Exception failed)
    {
        var why = Why(failed);
        var detail = (failed as ArcaneException)?.Detail ?? failed.Message;
        // Its own time: what failed may have been the job running out of it.
        using var limit = new CancellationTokenSource(PutBackLimit);
        try
        {
            // The record keeps its project until that's been taken down.
            var own = (await docker().InventoryListAsync(limit.Token)).Containers.Where(Ours).ToList();
            if (Load()?.ProjectId == before.ProjectId && own.Count > 0 && own.All(c => c.State == ContainerState.Running))
            {
                return new ArcaneException($"Caddy wasn't updated. The one from before is still running. {why}", detail);
            }

            if (await ProjectAsync(client, limit.Token) is { } existing && existing.Id == before.ProjectId)
            {
                // It was never taken away, or only partly: starting it again is enough.
                await client.UpAsync(existing.Id, log, limit.Token);
                await StartedAsync(limit.Token);
            }
            else
            {
                await ReplaceAsync(client, folder, before, before.Image, limit.Token);
            }
        }
        catch (Exception e)
        {
            return new ArcaneException(
                $"Caddy wasn't updated, and the version from before didn't start again either. {why} {Why(e)}",
                $"{detail} {(e as ArcaneException)?.Detail ?? e.Message}");
        }

        return new ArcaneException($"Caddy wasn't updated. The version from before is running again. {why}", detail);

        static string Why(Exception e) => e switch
        {
            ArcaneException or ArcaneUnreachableException or AgentRefusal => e.Message,
            OperationCanceledException => "It took too long.",
            _ => "Something went wrong on the agent. Its log says why.",
        };
    }

    // Arcane only pulls the images a project names, so the new one is named in a project of its own that's never started.
    private async Task PullAsync(ArcaneClient client, CancellationToken ct)
    {
        try
        {
            await DropPullProjectAsync(client, ct);
            if ((await client.ListProjectsAsync(ct)).Any(p => p.Is(PullProject)))
            {
                throw new ArcaneException(
                    $"Arcane already has a project called {PullProject} that Rigging didn't make. Delete or rename it in Arcane, then try again.");
            }

            var id = await client.CreateProjectAsync(PullProject, EdgeConfig.PullCompose(), ct);
            await ChangeRecordAsync(now => now is null ? null : now with { PullProjectId = id }, ct);
            await client.PullAsync(id, ct);
        }
        catch (Exception e) when (e is ArcaneException or ArcaneUnreachableException)
        {
            throw new ArcaneException($"Caddy wasn't updated, and nothing was changed. {e.Message}", (e as ArcaneException)?.Detail);
        }
        finally
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(1));
            await TryDropPullProjectAsync(client, limit.Token);
        }
    }

    private async Task DropPullProjectAsync(ArcaneClient client, CancellationToken ct)
    {
        if (Load()?.PullProjectId is not { } id)
        {
            return;
        }

        if ((await client.ListProjectsAsync(ct)).Any(p => p.Id == id))
        {
            await client.DestroyProjectAsync(id, ct);
        }

        await ChangeRecordAsync(now => now is null ? null : now with { PullProjectId = null }, ct);
    }

    // It was never started, so one left behind only takes a line in Arcane, and the next update tries again.
    private async Task TryDropPullProjectAsync(ArcaneClient client, CancellationToken ct)
    {
        try
        {
            await DropPullProjectAsync(client, ct);
        }
        catch (Exception e) when (e is ArcaneException or HttpRequestException or IOException or AgentRefusal
            or OperationCanceledException)
        {
            log.WriteLine($"Arcane still has the {PullProject} project: {ReadCommands.TerminalSafe(e.Message)}");
        }
    }

    private static (int, int?, int?)? Fallback((int Https, int? Http, int? Back) ports) =>
        ports.Http is not null ? (ports.Https, null, ports.Back) : ports.Https == 443 ? (8443, null, 8480) : null;

    // Caddy reads the configuration and makes its socket in these, as the agent's own user.
    private void MakeFolders()
    {
        foreach (var path in new[] { _folder, Path.Combine(_folder, "config"), Certificates, Path.Combine(_folder, "admin") })
        {
            if (OperatingSystem.IsWindows())
            {
                Directory.CreateDirectory(path);
            }
            else
            {
                Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
        }
    }

    private static string User() => int.TryParse(AgentState.CurrentUid(), NumberStyles.None, CultureInfo.InvariantCulture, out var uid)
        ? uid.ToString(CultureInfo.InvariantCulture)
        : "1654";

    private static async Task<ArcaneProject?> ProjectAsync(ArcaneClient client, CancellationToken ct) =>
        (await client.ListProjectsAsync(ct)).FirstOrDefault(p => p.Is(EdgeNames.Project));

    private async Task GoneAsync(CancellationToken ct)
    {
        for (var attempt = 0; (await docker().InventoryListAsync(ct)).Containers.Any(Ours); attempt++)
        {
            if (attempt == 5)
            {
                throw new ArcaneException(
                    $"This computer still has containers of {EdgeNames.Project} that Rigging can't remove. Remove them in Arcane.");
            }

            await Task.Delay(VerifyDelay, ct);
        }
    }

    // Arcane's word isn't enough: Docker shows it running, and it answers on the socket the agent will use.
    private async Task StartedAsync(CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            var own = (await docker().InventoryListAsync(ct)).Containers.Where(Ours).ToList();
            var running = own.Count > 0 && own.All(c => c.State == ContainerState.Running);
            if (running && await Admin.AnswersAsync(ct))
            {
                // It started from the file the agent wrote before; a route may have changed since.
                await ApplyCurrentAsync(ct);
                return;
            }

            if (attempt == 10)
            {
                throw new ArcaneException(running
                    ? "Caddy is running, but the agent can't reach its admin socket. Check its log in Arcane."
                    : "Deployed, but Caddy isn't running. Check its log in Arcane.");
            }

            await Task.Delay(VerifyDelay, ct);
        }
    }

    /// <summary>Starts removing Caddy, its routes and their certificates.</summary>
    public async Task<EdgeStatus> RemoveAsync(
        Func<string, int, CancellationToken, Task<(bool Gone, string? Note)>> frontOff, CancellationToken ct)
    {
        if (Load() is not { } record)
        {
            return await StatusAsync(ct);
        }

        var settings = arcane();
        if (settings.Problem() is { } problem)
        {
            return await StatusAsync(ct, $"Caddy is removed through Arcane. {problem}");
        }

        var started = jobs.Start("remove Caddy", JobKey, DeployLimit, async limit =>
        {
            // DSM's rules first, while everything is still here to try again from if one can't be removed.
            var notes = new List<string>();
            if (Load() is { BackPort: { } back } now)
            {
                foreach (var route in now.Routes.Where(r => r.Front))
                {
                    var (gone, note) = await frontOff(route.Name, back, limit);
                    if (!gone)
                    {
                        throw new AgentRefusal($"Caddy is still here, because DSM may still send {route.Name} to it. {note}");
                    }

                    if (note is not null)
                    {
                        notes.Add(note);
                    }

                    await SetFrontAsync(route.Name, false, limit);
                }
            }

            using var http = new HttpClient(arcaneHandler, disposeHandler: false) { Timeout = TimeSpan.FromMinutes(5) };
            var client = new ArcaneClient(http, new Uri(settings.Url!), settings.Environment, settings.ReadApiKey()!);
            if (await ProjectAsync(client, limit) is { } existing && existing.Id == Load()?.ProjectId)
            {
                await client.DestroyProjectAsync(existing.Id, limit);
            }

            await TryDropPullProjectAsync(client, limit);
            await GoneAsync(limit);
            await _lock.WaitAsync(limit);
            try
            {
                lock (_file)
                {
                    Directory.Delete(_folder, recursive: true);
                }
            }
            finally
            {
                _lock.Release();
            }

            return string.Join(' ', ["Caddy is removed.", .. notes]);
        });
        if (started.Id is null)
        {
            return await StatusAsync(ct, started.Message);
        }

        (_change, _removing) = (started.Id, true);
        return await StatusAsync(ct);
    }

    // ---- routes ----

    public bool IsSetUp => Peek() is { Deployed: true };

    public bool Removing => _removing && _change is { } id && jobs.Get(id).State == JobStates.Running;

    /// <summary>Notes whether the proxy in front sends a name, and serves it on the back port or not.</summary>
    public async Task SetFrontAsync(string name, bool front, CancellationToken ct)
    {
        await ChangeRecordAsync(r => r is null ? null : r with
        {
            Routes = [.. r.Routes.Select(x => x.Name == name ? x with { Front = front } : x)],
        }, ct);
        await ApplyCurrentAsync(ct);
    }

    /// <summary>The port another proxy on this computer sends a name to, or null when Caddy holds 443 itself.</summary>
    public int? BackPort => Peek()?.BackPort;

    public AgentConnection? Connection() => Peek() is { Deployed: true } record
        ? new(EdgeNames.ConnectionId, ProviderCatalog.CaddyEdge, "Caddy", true, null, new Dictionary<string, SettingValue>
        {
            ["port"] = new(record.HttpsPort.ToString(CultureInfo.InvariantCulture), SettingSource.Ui),
        })
        : null;

    public IReadOnlyList<ProxyRule> Rules()
    {
        if (Peek() is not { Deployed: true } record)
        {
            return [];
        }

        return
        [
            .. record.Routes.Select(r => new ProxyRule(EdgeNames.ConnectionId, "Caddy", r.Name, $"{r.Description} (Rigging)",
                "https", r.Name, record.HttpsPort, r.Scheme, r.Host, r.Port, true, r.Front ? record.BackPort : null)),
        ];
    }

    /// <param name="stillSent">Keep the route marked as sent by the proxy in front until that's seen to have stopped.</param>
    public async Task<ProxyChange> SaveRouteAsync(ProxySaveArgs args, CancellationToken ct, bool stillSent = false)
    {
        var name = args.SourceHost.Trim().TrimEnd('.').ToLowerInvariant();
        var destination = args.DestinationHost.Trim().Trim('[', ']').ToLowerInvariant();
        var literal = IPAddress.TryParse(destination, out _);
        if (name.Length > 253 || !NameShape().IsMatch(name) || IPAddress.TryParse(name, out _)
            // An IPv6 zone id takes nearly anything, braces included, which Caddy would read as a placeholder.
            || destination.Contains('%', StringComparison.Ordinal)
            || !(literal || DestinationShape().IsMatch(destination)) || destination == name
            || args.DestinationScheme is not ("http" or "https") || args.DestinationPort is < 1 or > 65535)
        {
            return new(false, "Give a full host name, and a destination of http or https with a host and port.");
        }

        if (Removing)
        {
            return new(false, "Caddy is being removed.");
        }

        if (Load() is not { Deployed: true } current)
        {
            return new(false, "Set up Caddy on this host first, on the Reverse proxy page.");
        }

        var existing = current.Routes.Find(r => r.Name == name);
        var front = current.BackPort is not null && (args.Front ?? existing?.Front ?? false);
        var here = EdgeConfig.IsThisComputer(destination) || Gateways().Contains(destination)
            || (await docker().HostFactsAsync(ct)).Addresses?.Contains(destination) == true;
        if (here && (args.DestinationPort == current.HttpsPort || args.DestinationPort == current.HttpPort
                || args.DestinationPort == current.BackPort || (front && args.DestinationPort == 443)))
        {
            return new(false, $"Port {args.DestinationPort} on this computer leads back to Caddy. Give the app's own port.");
        }

        var description = args.Description.Trim();
        EdgeRecord record;
        await _lock.WaitAsync(ct);
        try
        {
            if (Load() is not { Deployed: true } now)
            {
                return new(false, "Caddy is being removed.");
            }

            var held = now.Routes.Find(r => r.Name == name);
            var route = (held ?? new EdgeRouteRecord(name, "", "", 0, "", false)) with
            {
                Scheme = args.DestinationScheme, Host = destination, Port = args.DestinationPort, Description = description,
                Front = front || stillSent,
            };
            record = now with { Routes = [.. now.Routes.Where(r => r.Name != name), route] };
            await ApplyAsync(record, CancellationToken.None);
            Save(record);
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }
        finally
        {
            _lock.Release();
        }

        var certificate = "";
        if (Due(record.Routes.Find(r => r.Name == name)!))
        {
            var job = StartCertificate(name);
            job = job.Id is null ? job : await jobs.WaitAsync(job.Id, CertificateWait, ct);
            certificate = job.State switch
            {
                JobStates.Succeeded => " Its certificate is in place.",
                JobStates.Running => " Its certificate is on the way, which can take a few minutes.",
                _ => $" There's no certificate yet: {job.Message}",
            };
        }

        var suffix = record.HttpsPort == 443 ? "" : $":{record.HttpsPort}";
        return new(true, $"Caddy sends https://{name}{suffix} to {args.DestinationScheme}://{destination}:{args.DestinationPort}.{certificate}",
            EdgeNames.ConnectionId, name, existing is null);
    }

    public async Task<ProxyChange> DeleteRouteAsync(string name, CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (Load() is not { } record || record.Routes.Find(r => r.Name == name) is not { } route)
            {
                return new(true, "Already gone.", EdgeNames.ConnectionId, name);
            }

            record = record with { Routes = [.. record.Routes.Where(r => r.Name != name)] };
            await ApplyAsync(record, CancellationToken.None);
            Save(record);
            DeleteCertificate(route.CertificateFile);
            return new(true, $"Removed Caddy's route for {name}.", EdgeNames.ConnectionId, name);
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException)
        {
            return new(false, e is AgentRefusal ? e.Message : "The agent couldn't write its state folder.");
        }
        finally
        {
            _lock.Release();
        }
    }

    private static string Address(EdgeRouteRecord r) =>
        $"{r.Scheme}://{(r.Host.Contains(':', StringComparison.Ordinal) ? $"[{r.Host}]" : r.Host)}:{r.Port}";

    public async Task<(bool Ok, string Message)> TestAsync(ConnectionValues connection, CancellationToken ct) =>
        !IsSetUp ? (false, "Caddy isn't set up on this host.")
        : await Admin.AnswersAsync(ct) ? (true, "Caddy is answering.")
        : (false, "Caddy isn't answering. Check that its container is running.");

    // ---- certificates ----

    private bool Issuing(string name) => _issuing.TryGetValue(name, out var id) && jobs.Get(id).State == JobStates.Running;

    // A third of the certificate's life ahead, at most 30 days.
    private bool Due(EdgeRouteRecord route) =>
        route is not { CertificateFile: not null, NotAfter: { } end, NotBefore: { } start }
        || end - time.GetUtcNow() < Min((end - start) / 3, TimeSpan.FromDays(30));

    private static TimeSpan Min(TimeSpan a, TimeSpan b) => a < b ? a : b;

    private JobResult StartCertificate(string name)
    {
        var job = jobs.Start($"certificate for {name}", $"edge-cert:{name}", CertificateLimit, ct => IssueAsync(name, ct));
        if (job.Id is not null)
        {
            _issuing[name] = job.Id;
        }

        return job;
    }

    private async Task<string> IssueAsync(string name, CancellationToken ct)
    {
        try
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest(new X500DistinguishedName(""), key, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName(name);
            request.CertificateExtensions.Add(names.Build());
            var result = await issue(new CertIssueArgs(Convert.ToBase64String(request.CreateSigningRequest()), [name]), ct);
            if (!result.Ok || result.ChainPem is not { } chain)
            {
                throw new AgentRefusal(result.Message ?? "The certificate couldn't be issued.");
            }

            using var leaf = X509Certificate2.CreateFromPem(chain);
            if (!leaf.PublicKey.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo())
                || !leaf.MatchesHostname(name))
            {
                throw new AgentRefusal("The certificate that came back isn't the one asked for.");
            }

            var file = $"{name}.{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(4))}";
            await _lock.WaitAsync(ct);
            try
            {
                if (Load() is not { } record || record.Routes.Find(r => r.Name == name) is not { } route)
                {
                    return $"{name} has no route any more.";
                }

                KeyFiles.WriteOwnerOnly(Path.Combine(Certificates, $"{file}.key"), key.ExportPkcs8PrivateKeyPem());
                KeyFiles.WriteOwnerOnly(Path.Combine(Certificates, $"{file}.crt"), chain);
                var next = route with
                {
                    CertificateFile = file, NotBefore = leaf.NotBefore.ToUniversalTime(), NotAfter = leaf.NotAfter.ToUniversalTime(),
                    Problem = null, AlertedAt = null,
                };
                var updated = record with { Routes = [.. record.Routes.Select(r => r.Name == name ? next : r)] };
                try
                {
                    await ApplyAsync(updated, CancellationToken.None);
                }
                catch (AgentRefusal)
                {
                    DeleteCertificate(file);
                    throw;
                }

                Save(updated);
                DeleteCertificate(route.CertificateFile);
                return $"Caddy has a certificate for {name}.";
            }
            finally
            {
                _lock.Release();
            }
        }
        catch (Exception e) when (e is AgentRefusal or CryptographicException or IOException or UnauthorizedAccessException
            or OperationCanceledException)
        {
            var why = e is AgentRefusal ? e.Message
                : e is OperationCanceledException ? "It took too long." : "The agent couldn't keep the certificate.";
            await ChangeRecordAsync(
                now => now is null ? null : now with { Routes = [.. now.Routes.Select(r => r.Name == name ? r with { Problem = why } : r)] },
                CancellationToken.None);
            throw new AgentRefusal(why, e);
        }
    }

    private void DeleteCertificate(string? file)
    {
        if (file is null)
        {
            return;
        }

        try
        {
            File.Delete(Path.Combine(Certificates, $"{file}.crt"));
            File.Delete(Path.Combine(Certificates, $"{file}.key"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // A spare file does no harm.
        }
    }

    /// <summary>Renews certificates that are due, twice a day, and says when one is about to run out.</summary>
    public async Task RunAsync(CancellationToken stop)
    {
        try
        {
            await Task.Delay(TimeSpan.FromMinutes(1), time, stop);
            while (true)
            {
                try
                {
                    await CheckAsync(stop);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log.WriteLine($"Caddy's certificate check failed: {ReadCommands.TerminalSafe(e.Message)}");
                }

                await Task.Delay(TimeSpan.FromHours(12), time, stop);
            }
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
        }
    }

    internal async Task CheckAsync(CancellationToken ct)
    {
        if (Load() is not { Deployed: true } record)
        {
            return;
        }

        // A newer agent may render the configuration differently.
        if (!File.Exists(ConfigPath) || await File.ReadAllTextAsync(ConfigPath, ct) != Render(record))
        {
            await ApplyCurrentAsync(ct);
        }

        foreach (var name in record.Routes.Where(Due).Select(r => r.Name).ToList())
        {
            if (StartCertificate(name).Id is { } id)
            {
                await jobs.WaitAsync(id, CertificateLimit, ct);
            }
        }

        var now2 = time.GetUtcNow();
        foreach (var route in Load()?.Routes ?? [])
        {
            if (route is { NotAfter: { } end, NotBefore: { } start }
                && end - now2 < Min((end - start) / 6, TimeSpan.FromDays(14))
                && (route.AlertedAt is not { } said || now2 - said > TimeSpan.FromHours(23)))
            {
                Alert?.Invoke(new AgentAlert("a certificate is about to run out",
                    $"Caddy's certificate for {route.Name} runs out on {end.UtcDateTime:yyyy-MM-dd} and hasn't been renewed. {route.Problem}".TrimEnd()));
                await ChangeRecordAsync(
                    r => r is null ? null : r with { Routes = [.. r.Routes.Select(x => x.Name == route.Name ? x with { AlertedAt = now2 } : x)] }, ct);
            }
        }
    }

    // ---- the record and Caddy's configuration ----

    private static string Render(EdgeRecord record) => EdgeConfig.Caddy(record).ToJsonString();

    // Caddy takes it before it's written, so a restart never meets a configuration it refused.
    private async Task ApplyAsync(EdgeRecord record, CancellationToken ct)
    {
        var config = Render(record);
        await Admin.LoadAsync(config, ct);
        KeyFiles.WriteOwnerOnly(ConfigPath, config);
    }

    private async Task ApplyCurrentAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct);
        try
        {
            if (Load() is { } record)
            {
                await ApplyAsync(record, ct);
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    private EdgeRecord? Load()
    {
        try
        {
            lock (_file)
            {
                return File.Exists(RecordPath)
                    ? JsonSerializer.Deserialize<EdgeRecord>(File.ReadAllText(RecordPath), RiggingJson.Options)
                    : null;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException)
        {
            // Not "no Caddy": that would let a deploy take over what's there.
            throw new AgentRefusal("The agent couldn't read what it knows about its Caddy.", e);
        }
    }

    private void Save(EdgeRecord record)
    {
        lock (_file)
        {
            KeyFiles.WriteOwnerOnly(RecordPath, JsonSerializer.Serialize(record, RiggingJson.Options));
        }
    }

    // For what only lists: a record that can't be read then lists as no Caddy, and every change still refuses.
    private EdgeRecord? Peek()
    {
        try
        {
            return Load();
        }
        catch (AgentRefusal)
        {
            return null;
        }
    }

    /// <param name="writeConfig">Also write what Caddy starts from, for one that isn't running.</param>
    private async Task<EdgeRecord?> ChangeRecordAsync(
        Func<EdgeRecord?, EdgeRecord?> change, CancellationToken ct, bool writeConfig = false)
    {
        await _lock.WaitAsync(ct);
        try
        {
            var record = change(Load());
            if (record is not null)
            {
                Save(record);
                if (writeConfig)
                {
                    KeyFiles.WriteOwnerOnly(ConfigPath, Render(record));
                }
            }

            return record;
        }
        finally
        {
            _lock.Release();
        }
    }

    // Names Let's Encrypt takes: no wildcard, no underscore. They name files and go into Caddy's configuration.
    [GeneratedRegex(@"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}\z")]
    private static partial Regex NameShape();

    // A host name only: nothing Caddy would read as a network (unix//) or a placeholder.
    [GeneratedRegex(@"^[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9])?\z")]
    private static partial Regex DestinationShape();
}
