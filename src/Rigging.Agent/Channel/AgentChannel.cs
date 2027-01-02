using System.Collections.Concurrent;
using System.Globalization;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;
using Rigging.Agent.Alerts;
using Rigging.Agent.Azure;
using Rigging.Agent.Certificates;
using Rigging.Agent.Acme;
using Rigging.Agent.Dns;
using Rigging.Agent.Edge;
using Rigging.Agent.Health;
using Rigging.Agent.Inventory;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Agent.Network;
using Rigging.Agent.Proxy;
using Rigging.Agent.Secrets;
using Rigging.Agent.Settings;
using Rigging.Agent.Stacks;
using Rigging.Agent.Vpn;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Agent.Channel;

/// <summary>
/// <c>rigging-agent run</c>'s connection to the control plane (docs/design.md §4.2): outbound only, a signed hello,
/// then signed answers to signed requests. Only the named operations (<see cref="AgentOps"/>) are run. When the
/// connection drops it reconnects with backoff (1 s doubling to 60 s, with jitter).
/// </summary>
internal sealed class AgentChannel(
    PairingInfo pairing, SigningKey key, PeerKey controlPlane, IAgentOperations operations, TimeProvider time, TextWriter log)
{
    private const int MaxMessageBytes = 1024 * 1024;

    /// <summary>Requests one connection may have running at once; more are answered "busy".</summary>
    internal const int MaxConcurrentRequests = 8;
    private static readonly TimeSpan MinDelay = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan HelloTimeout = TimeSpan.FromSeconds(30);

    private readonly ReplayGuard _guard = new(time);

    /// <summary>
    /// How long the WebSocket connect (TCP, TLS and the upgrade) may take; a proxy that accepts the connection but
    /// never answers the upgrade then counts as a failed attempt and the backoff takes over.
    /// </summary>
    internal TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>The DNS ops; without it they're refused like any unknown op.</summary>
    internal DnsRecords? Dns { get; init; }

    /// <summary>Gets certificates through ACME DNS-01 (<c>cert.issue</c>); null until the ACME client is set up.</summary>
    internal CertIssueOperation? Certs { get; init; }

    /// <summary>Asks registries about the host's images (<c>images.updates</c>).</summary>
    internal Inventory.RegistryChecker? Images { get; init; }

    /// <summary>The settings ops; without it they're refused like any unknown op.</summary>
    internal SettingsOperations? Settings { get; init; }

    /// <summary>The Library and compose ops; without it they're refused like any unknown op.</summary>
    internal LibraryInstaller? Library { get; init; }

    /// <summary>The Arcane app ops.</summary>
    internal AppActions? Apps { get; init; }

    /// <summary>Removes unused images and build cache through Arcane.</summary>
    internal DiskCleanup? Cleanup { get; init; }

    /// <summary>What Arcane has backed up, and "Back up now".</summary>
    internal AppBackupOperations? Backups { get; init; }

    /// <summary>The connection ops.</summary>
    internal ConnectionOperations? Connections { get; init; }

    /// <summary>Azure DNS setup by sign-in.</summary>
    internal AzureSetup? Azure { get; init; }

    /// <summary>The reverse proxy ops.</summary>
    internal ProxyOperations? Proxy { get; init; }

    /// <summary>Rigging's own Caddy.</summary>
    internal EdgeOperations? Edge { get; init; }

    /// <summary><c>job.status</c>.</summary>
    internal AgentJobs? Jobs { get; init; }

    /// <summary>The router ops.</summary>
    internal RouterOperations? Router { get; init; }

    /// <summary>The secret store's recovery key, and its metadata in the inventory.</summary>
    internal StoreOperations? Store { get; init; }

    /// <summary>The agent's own alert target (FEAT-008).</summary>
    internal AgentAlerts? Alerts { get; init; }

    /// <summary>The project registry, adopt and release, and the container settings.</summary>
    internal StackOperations? Stacks { get; init; }

    /// <summary><c>probe.http</c>.</summary>
    internal HttpProbe? Http { get; init; }

    /// <summary><c>vpn.status</c>.</summary>
    internal GluetunReader? Vpn { get; init; }

    /// <summary><c>vpn.restart</c>.</summary>
    internal VpnRestart? VpnRestart { get; init; }

    public Uri SocketUri
    {
        get
        {
            var builder = new UriBuilder(AgentPairing.Endpoint(new Uri(pairing.Url), ChannelPaths.Socket));
            builder.Scheme = builder.Scheme == "https" ? "wss" : "ws";
            return builder.Uri;
        }
    }

    /// <summary>Connects, serves, and reconnects until <paramref name="ct"/> is cancelled.</summary>
    public async Task RunAsync(Func<Uri, CancellationToken, Task<WebSocket>> connect, CancellationToken ct)
    {
        var delay = MinDelay;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (await RunOnceAsync(connect, ct))
                {
                    delay = MinDelay;
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is WebSocketException or HttpRequestException or IOException or TimeoutException
                or OperationCanceledException)
            {
                await WriteAsync($"connection failed: {ex.Message}");
            }

            if (ct.IsCancellationRequested)
            {
                break;
            }

            // Wait somewhere between half and all of the delay, so many agents don't reconnect in step.
            var wait = TimeSpan.FromMilliseconds(RandomNumberGenerator.GetInt32(
                (int)delay.TotalMilliseconds / 2, (int)delay.TotalMilliseconds + 1));
            await WriteAsync($"reconnecting in {wait.TotalSeconds:0.#} s");
            try
            {
                await Task.Delay(wait, time, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            delay = delay * 2 > MaxDelay ? MaxDelay : delay * 2;
        }
    }

    /// <summary>
    /// One connection, until it closes. True when the control plane accepted the hello; false when it refused it (an
    /// unknown or removed host, or a bad signature).
    /// </summary>
    public async Task<bool> RunOnceAsync(Func<Uri, CancellationToken, Task<WebSocket>> connect, CancellationToken ct)
    {
        using var socket = await ConnectAsync(connect, ct);
        using var sendLock = new SemaphoreSlim(1, 1);
        var hello = ChannelMessages.Create(key, pairing.HostId, ChannelKinds.Hello, NewId(), null,
            new AgentHello(AgentOperations.AgentVersion), time.GetUtcNow());
        await ChannelSocket.SendAsync(socket, sendLock, hello, ct);

        if (!await AcceptedAsync(socket, ct))
        {
            await WriteAsync("Rigging refused this agent. Is the host removed, or was it paired again elsewhere?");
            await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, ct);
            return false;
        }

        await WriteAsync($"connected to {pairing.Url} as host {pairing.HostId}");

        // Requests run on the session's token, which is cancelled as soon as the connection ends, so a slow op can't
        // hold up reconnecting: nobody is left to read its answer anyway.
        using var session = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var running = new List<Task>();

        // Requests in progress, each with its own token so the control plane can cancel one it gave up on.
        var active = new ConcurrentDictionary<string, CancellationTokenSource>(StringComparer.Ordinal);
        try
        {
            while (true)
            {
                var bytes = await ChannelSocket.ReceiveAsync(socket, MaxMessageBytes, ct);
                if (bytes is null)
                {
                    break;
                }

                var message = ChannelMessages.TryParse(bytes);
                var problem = message is null ? "bad-message" : ChannelMessages.Check(message, controlPlane, pairing.HostId, _guard);
                if (problem is not null)
                {
                    await WriteAsync($"closing: a message from Rigging failed its check ({problem})");
                    await ChannelSocket.CloseAsync(socket, WebSocketCloseStatus.PolicyViolation, ct);
                    break;
                }

                if (message!.Kind == ChannelKinds.Request)
                {
                    running.RemoveAll(t => t.IsCompleted);
                    var work = CancellationTokenSource.CreateLinkedTokenSource(session.Token);
                    if (active.Count < MaxConcurrentRequests && active.TryAdd(message.Id, work))
                    {
                        running.Add(AnswerAsync(socket, sendLock, message, work, active, session.Token));
                    }
                    else
                    {
                        work.Dispose();
                        running.Add(RefuseBusyAsync(socket, sendLock, message, session.Token));
                    }
                }
                else if (message.Kind == ChannelKinds.Event && message.Op == ChannelEvents.Cancel
                    && active.TryGetValue(message.Id, out var cancelled))
                {
                    try
                    {
                        await cancelled.CancelAsync();
                    }
                    catch (ObjectDisposedException)
                    {
                        // It finished meanwhile.
                    }
                }
            }
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException)
        {
            // Dropped without a close handshake; that still counts as a session that worked.
        }
        finally
        {
            await session.CancelAsync();
            await Task.WhenAll(running);
        }

        await WriteAsync("disconnected");
        return true;
    }

    private async Task<WebSocket> ConnectAsync(Func<Uri, CancellationToken, Task<WebSocket>> connect, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(ConnectTimeout);
        try
        {
            return await connect(SocketUri, limit.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException($"Rigging didn't accept the connection within {ConnectTimeout.TotalSeconds:0.#} s.");
        }
    }

    /// <summary>Runs one request and builds its signed response.</summary>
    internal async Task<ChannelEnvelope> HandleAsync(ChannelEnvelope request, CancellationToken ct)
    {
        ChannelResponse response;
        try
        {
            response = await DispatchAsync(request.Op, request.Body, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            // The error text could hold anything (paths, names); only the code goes back.
            response = new ChannelResponse(false, Error: ChannelErrors.OpFailed);
        }

        return ChannelMessages.Create(key, pairing.HostId, ChannelKinds.Response, request.Id, request.Op, response, time.GetUtcNow());
    }

    private async Task<ChannelResponse> DispatchAsync(string? op, JsonElement args, CancellationToken ct)
    {
        if (op is null || !AgentOps.IsCallable(op))
        {
            return new ChannelResponse(false, Error: ChannelErrors.OpNotAllowed);
        }

        switch (op)
        {
            case AgentOps.HostFacts:
                return Ok(await operations.HostFactsAsync(ct));
            case AgentOps.InventoryList:
                var snapshot = await operations.InventoryListAsync(ct);
                return Ok(Store is null ? snapshot : snapshot with { Secrets = Store.Info() });
            case AgentOps.InventoryGet:
                var get = ChannelMessages.ReadBody<InventoryGetArgs>(args);
                return get is { IdOrName.Length: > 0 and <= 256 }
                    ? Ok(await operations.InventoryGetAsync(get.IdOrName, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.InventoryWritable:
                return ChannelMessages.ReadBody<WritableArgs>(args) is { } writable
                    && (writable.Project is null) != (writable.Container is null)
                    && (writable.Project ?? writable.Container)!.Length is > 0 and <= 256
                    ? Ok(await WritableLayers.ForAppAsync(operations, writable, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AppStats:
                return ChannelMessages.ReadBody<AppStatsArgs>(args) is { } stats
                    && (stats.Project is null) != (stats.Container is null)
                    && (stats.Project ?? stats.Container)!.Length is > 0 and <= 256
                    ? Ok(await operations.AppStatsAsync(stats, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.DiskUsage:
                return Ok(await operations.DiskUsageAsync(ChannelMessages.ReadBody<DiskUsageArgs>(args)?.Force ?? false, ct));
            case AgentOps.DiskCleanup when Cleanup is not null:
                return ChannelMessages.ReadBody<DiskCleanupArgs>(args) is { } clean && Cleanup.Request(clean) is { } cleaning
                    ? Ok(await ChangedAsync(Task.FromResult(cleaning), r => $"disk.cleanup {ReadCommands.TerminalSafe(clean.What)}: {r.State}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ImageUpdates when Images is not null:
                // Only the images of this host's own containers: the control plane can't name a registry to call.
                var force = ChannelMessages.ReadBody<ImageUpdatesArgs>(args)?.Force ?? false;
                return Ok(await ImageUpdatesAsync(Images, (await operations.InventoryListAsync(ct)).Containers, force, ct));
            case AgentOps.ProbeHttp when Http is not null:
                return ChannelMessages.ReadBody<ProbeHttpArgs>(args) is { Targets: { Count: > 0 and <= ProbeHttpArgs.MaxTargets } targets }
                    && targets.All(t => t is { Container: { Length: > 0 and <= 256 }, Port: > 0 and <= 65535 } && HealthPaths.IsValid(t.Path))
                    ? Ok(await Http.ProbeAsync(targets, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.VpnStatus when Vpn is not null:
                return Ok(await Vpn.ReadAsync(ct));
            case AgentOps.VpnRestart when VpnRestart is not null:
                return ChannelMessages.ReadBody<VpnRestartArgs>(args) is { Container: { Length: > 0 and <= 255 } } vpn && (vpn.By?.Length ?? 0) <= 100
                    ? Ok(await ChangedAsync(Task.FromResult(VpnRestart.Request(vpn)), r => $"vpn.restart {ReadCommands.TerminalSafe(vpn.Container)}: {r.State}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.CertStatus:
                var cert = ChannelMessages.ReadBody<CertStatusArgs>(args);
                return cert is not null && CertificateProbe.IsValidTarget(cert.Host, cert.Port)
                    ? Ok(await operations.CertStatusAsync(cert.Host, cert.Port, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.CertIssue or AgentOps.CertIssueTest when Certs is not null:
                return ChannelMessages.ReadBody<CertIssueArgs>(args) is { } issue && CertIssueOperation.IsValid(issue)
                    ? Ok(await ChangedAsync(op == AgentOps.CertIssueTest ? Certs.IssueTestAsync(issue, ct) : Certs.IssueAsync(issue, ct),
                        r => $"{op} {string.Join(' ', issue.Names.Select(ReadCommands.TerminalSafe))}: {(r.Ok ? "issued" : r.Code)}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.DnsFollowList when Dns is not null:
                return Ok(Dns.FollowView());
            case AgentOps.DnsList when Dns is not null:
                return Ok(await Dns.ListAsync(ChannelMessages.ReadBody<DnsListArgs>(args) ?? new(), ct));
            case AgentOps.DnsUpsert when Dns is not null:
                var dns = ChannelMessages.ReadBody<DnsUpsertArgs>(args);
                if (dns is not { Name.Length: > 0 and <= 253, Target.Length: > 0 and <= 253 })
                {
                    return new ChannelResponse(false, Error: ChannelErrors.BadArgs);
                }

                return Ok(await ChangedAsync(Dns.UpsertAsync(dns, ct), c => $"dns.upsert {c.Name} {c.Type} {c.Target}: {c.State}. {c.Message}"));
            case AgentOps.DnsFollow when Dns is not null:
                return ChannelMessages.ReadBody<DnsFollowArgs>(args) is { Zone.Length: > 0 and <= 253, Name.Length: > 0 and <= 253, From.Length: > 0 and <= 15, To.Length: > 0 and <= 15 } follow
                    ? Ok(await ChangedAsync(Dns.FollowAsync(follow, ct), c => $"dns.follow {c.Name} {c.Type} {c.Target}: {c.State}. {c.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.DnsKeep when Dns is not null:
                return ChannelMessages.ReadBody<DnsKeepArgs>(args) is { Zone.Length: > 0 and <= 253, Name.Length: > 0 and <= 253 } keep
                    ? Ok(await ChangedAsync(Dns.KeepAsync(keep, ct), c => $"dns.keep {c.Name}: {c.State}. {c.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.DnsTxt when Dns is not null:
                return ChannelMessages.ReadBody<DnsTxtArgs>(args) is { Zone.Length: > 0 and <= 253 } txt
                    && (txt.Value?.Length ?? 0) <= 255
                    ? Ok(await ChangedAsync(Dns.TextAsync(txt, ct), c => $"dns.txt {c.Name}: {c.State}. {c.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.DnsDelete when Dns is not null:
                var delete = ChannelMessages.ReadBody<DnsDeleteArgs>(args);
                if (delete is not { Name.Length: > 0 and <= 253, Type.Length: > 0 and <= 10 })
                {
                    return new ChannelResponse(false, Error: ChannelErrors.BadArgs);
                }

                return Ok(await ChangedAsync(Dns.DeleteAsync(delete, ct), c => $"dns.delete {c.Name} {c.Type}: {c.State}. {c.Message}"));
            case AgentOps.SettingsGet when Settings is not null:
                return Ok(Settings.Get());
            case AgentOps.SettingsSet when Settings is not null:
                if (ChannelMessages.ReadBody<SettingsArgs>(args) is not { Section: not null } set)
                {
                    return new ChannelResponse(false, Error: ChannelErrors.BadArgs);
                }

                return Ok(await ChangedAsync(Task.FromResult(Settings.Set(set)),
                    r => $"settings.set {ReadCommands.TerminalSafe(set.Section)}: {(r.Ok ? "saved" : r.Message)}"));
            case AgentOps.SettingsTest when Settings is not null:
                return ChannelMessages.ReadBody<SettingsArgs>(args) is { Section: not null } test
                    ? Ok(await Settings.TestAsync(test, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ConnectionsList when Connections is not null:
                return Ok(Connections.List());
            case AgentOps.ConnectionsTest when Connections is not null:
                return ReadConnection(args) is { } tried
                    ? Ok(await Connections.TestAsync(tried, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ConnectionsSave when Connections is not null:
                return ReadConnection(args) is { } kept
                    ? Ok(await ChangedAsync(Task.FromResult(Connections.Save(kept)), r =>
                        $"connections.save {ReadCommands.TerminalSafe(kept.Provider)} {r.Id}: {(r.Ok ? "saved" : r.Message)}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ConnectionsDelete when Connections is not null:
                return ChannelMessages.ReadBody<ConnectionIdArgs>(args) is { Id.Length: > 0 and <= 64 } gone
                    ? Ok(await ChangedAsync(Task.FromResult(Connections.Delete(gone.Id)),
                        r => $"connections.delete {ReadCommands.TerminalSafe(gone.Id)}: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AzureSignIn when Azure is not null:
                return Ok(await Azure.StartAsync(ChannelMessages.ReadBody<AzureSignInArgs>(args) ?? new(), ct));
            case AgentOps.AzureStatus when Azure is not null:
                return ChannelMessages.ReadBody<AzureSessionArgs>(args) is { SessionId.Length: > 0 and <= 64 } polled
                    ? Ok(await Azure.StatusAsync(polled, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AzureCancel when Azure is not null:
                return ChannelMessages.ReadBody<AzureSessionArgs>(args) is { SessionId.Length: > 0 and <= 64 } cancel
                    ? Ok(new ConnectionReply(await Azure.CancelAsync(cancel, ct), "Cancelled."))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AzureCreate when Azure is not null:
                return ChannelMessages.ReadBody<AzureCreateArgs>(args) is
                {
                    SessionId.Length: > 0 and <= 64, Name: not null and { Length: <= 100 },
                    Zones: not null and { Count: <= 100 },
                } create
                    ? Ok(await Azure.CreateAsync(create, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.EdgeStatus when Edge is not null:
                return Ok(await Edge.StatusAsync(ct));
            case AgentOps.EdgeDeploy when Edge is not null:
                return Ok(await ChangedAsync(Edge.DeployAsync(ct), r => $"edge.deploy: {r.State}. {r.Problem ?? r.Message}"));
            case AgentOps.EdgeRemove when Edge is not null && Proxy is not null:
                return Ok(await ChangedAsync(Edge.RemoveAsync(Proxy.FrontOffAsync, ct), r => $"edge.remove: {r.State}. {r.Problem ?? r.Message}"));
            case AgentOps.ProxyRules when Proxy is not null:
                return Ok(await Proxy.RulesAsync(ct));
            case AgentOps.ProxySave when Proxy is not null:
                return ChannelMessages.ReadBody<ProxySaveArgs>(args) is
                {
                    SourceHost.Length: > 0 and <= 253, DestinationHost.Length: > 0 and <= 253,
                    DestinationScheme: not null, Description: not null and { Length: <= 100 },
                } rule
                    ? Ok(await ChangedAsync(Proxy.SaveAsync(rule, ct),
                        r => $"proxy.save {ReadCommands.TerminalSafe(rule.SourceHost)}: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ProxyDelete when Proxy is not null:
                return ChannelMessages.ReadBody<ProxyDeleteArgs>(args) is { } drop
                    && (drop.ConnectionId?.Length ?? 0) <= 64
                    && (drop.Id is { Length: > 0 and <= 64 } || (drop.Id is null && drop.SourceHost is { Length: > 0 and <= 253 }))
                    ? Ok(await ChangedAsync(Proxy.DeleteAsync(drop, ct),
                        r => $"proxy.delete {ReadCommands.TerminalSafe(drop.Id ?? drop.SourceHost!)}: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ArcaneApp when Apps is not null:
                return ChannelMessages.ReadBody<ArcaneAppArgs>(args) is { } asked
                    && (asked.Project is null) != (asked.Container is null)
                    && (asked.Project ?? asked.Container)!.Length is > 0 and <= 256
                    ? Ok(await Apps.DetailAsync(asked, ct))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.JobStatus when Jobs is not null:
                return ChannelMessages.ReadBody<JobArgs>(args) is { Id.Length: > 0 and <= 64 } job
                    ? Ok(Jobs.Get(job.Id))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ArcaneProjects when Apps is not null:
                return Ok(await Apps.ProjectsAsync(ct));
            case AgentOps.ArcaneAction when Apps is not null:
                return ChannelMessages.ReadBody<AppActionArgs>(args) is { } action && Apps.Request(action) is { } started
                    ? Ok(await ChangedAsync(Task.FromResult(started), r => $"arcane.action {action.Action} {action.Project ?? action.Container}{(action is { DiscardWritable: true, Action: AppAction.Redeploy } ? " (writable layer discarded)" : "")}: {r.State}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ArcaneBackups when Backups is not null:
                return Ok(await Backups.CoverageAsync(ct));
            case AgentOps.ArcaneBackup when Backups is not null:
                return ChannelMessages.ReadBody<BackupNowArgs>(args) is { } backup
                    && (backup.Project ?? backup.Container)?.Length is > 0 and <= 256
                    && Backups.Request(backup) is { } taken
                    ? Ok(await ChangedAsync(Task.FromResult(taken), r => $"arcane.backup {ReadCommands.TerminalSafe(backup.Project ?? backup.Container!)}: {r.State}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.LibraryDeploy when Library is not null:
                return ChannelMessages.ReadBody<LibraryDeployArgs>(args) is { } deploy && Library.Request(deploy) is { } result
                    ? Ok(result)
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ComposeCheck when Library is not null:
                return ChannelMessages.ReadBody<ComposeArgs>(args) is { Project: not null } pasted
                    && await Library.CheckAsync(pasted, ct) is { } checkedFile
                    ? Ok(checkedFile)
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.ComposeDeploy when Library is not null:
                return ChannelMessages.ReadBody<ComposeArgs>(args) is { Project: not null } mine
                    && await Library.ComposeAsync(mine, ct) is { } deployed
                    ? Ok(await ChangedAsync(Task.FromResult(deployed), r => $"compose.deploy {mine.Project}: {r.State}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.TunnelDeploy when Library is not null:
                return ChannelMessages.ReadBody<TunnelArgs>(args) is { Project: not null } tunnel
                    && await Library.TunnelAsync(tunnel, ct) is { } opened
                    ? Ok(await ChangedAsync(Task.FromResult(opened), r => $"tunnel.deploy {tunnel.Project}: {r.State}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.RouterOverview when Router is not null:
                return Ok(await Router.OverviewAsync(ChannelMessages.ReadBody<RouterArgs>(args) ?? new RouterArgs(), ct));
            case AgentOps.RouterForwardSave when Router is not null:
                return ChannelMessages.ReadBody<ForwardSaveArgs>(args) is { Forward: not null } save
                    ? Ok(await ChangedAsync(Router.SaveAsync(save, ct), c => $"router.forward.save {save.Forward.Name}: {c.State}. {c.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.RouterForwardDelete when Router is not null:
                return ChannelMessages.ReadBody<ForwardDeleteArgs>(args) is { Id.Length: > 0 and <= 64, Revision: not null } remove
                    ? Ok(await ChangedAsync(Router.DeleteAsync(remove, ct), c => $"router.forward.delete {remove.Id}: {c.State}. {c.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.StoreRecovery when Store is not null:
                // The answer's sealed key is never written to the log.
                return ChannelMessages.ReadBody<StoreRecoveryArgs>(args) is { } recovery
                    && (recovery.ReceiverKey?.Length ?? 0) <= 256 && (recovery.SealedRecoveryKey?.Length ?? 0) <= 512
                    ? Ok(await ChangedAsync(Task.FromResult(Store.Recovery(recovery)), r =>
                        $"store.recovery {(recovery.Saved ? "saved" : recovery.SealedRecoveryKey is not null ? "unlock" : recovery.Replace ? "replaced" : "shown")}: {(r.Ok ? "done" : r.Message)}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AlertsGet when Alerts is not null:
                return Ok(Alerts.View());
            case AgentOps.AlertsSave when Alerts is not null:
                return ChannelMessages.ReadBody<AgentAlertSaveArgs>(args) is
                {
                    Channel.Length: > 0 and <= 20, Values: not null and { Count: <= 20 },
                } alert
                    && alert.Values.All(v => v.Key.Length <= 40 && (v.Value?.Length ?? 0) <= 500)
                    && (alert.SealedSecrets?.All(v => v.Key.Length <= 40 && (v.Value?.Length ?? 0) <= 4096) ?? true)
                    && (alert.SealedSecrets?.Count ?? 0) <= 5
                    ? Ok(await ChangedAsync(Task.FromResult(Alerts.Save(alert)),
                        r => $"alerts.save {ReadCommands.TerminalSafe(alert.Channel)}: {(r.Ok ? "saved, pending" : r.Message)}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AlertsTest when Alerts is not null:
                return Ok(await ChangedAsync(Alerts.TestAsync(ct), r => $"alerts.test: {r.Message}"));
            case AgentOps.AlertsConfirm when Alerts is not null:
                return ChannelMessages.ReadBody<AgentAlertConfirmArgs>(args) is { Code.Length: > 0 and <= 32 } confirm
                    ? Ok(await ChangedAsync(Task.FromResult(Alerts.Confirm(confirm.Code)), r => $"alerts.confirm: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.AlertsRemove when Alerts is not null:
                return Ok(await ChangedAsync(Task.FromResult(Alerts.Remove()), r => $"alerts.remove: {r.Message}"));
            case AgentOps.AlertsCancel when Alerts is not null:
                return Ok(await ChangedAsync(Task.FromResult(Alerts.Cancel()), r => $"alerts.cancel: {r.Message}"));
            case AgentOps.StackStatus when Stacks is not null:
                return Ok(await Stacks.StatusAsync(ct));
            case AgentOps.StackAdopt when Stacks is not null:
                return ReadStack(args) is { } adopt
                    ? Ok(await ChangedAsync(Stacks.AdoptAsync(adopt, ct), r => $"stack.adopt {adopt.Project}{(adopt.Plan is null ? " (plan)" : "")}: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.StackRelease when Stacks is not null:
                return ReadStack(args) is { } release
                    ? Ok(await ChangedAsync(Stacks.ReleaseAsync(release), r => $"stack.release {release.Project}{(release.Plan is null ? " (plan)" : "")}: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.StackStart or AgentOps.StackStop or AgentOps.StackRestart or AgentOps.StackRemove when Stacks is { CanWrite: true }:
                return ReadStack(args) is { } act
                    ? Ok(await ChangedAsync(Stacks.LifecycleAsync(op, act, ct),
                        r => $"{op} {act.Project}{(act.Service is null ? "" : $" {act.Service}")}{(act.Plan is null ? " (plan)" : "")}: {ReadCommands.TerminalSafe(r.Message)}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.StackApply or AgentOps.StackRollback when Stacks is { CanUpdate: true }:
                return ReadStack(args) is { } update
                    ? Ok(await ChangedAsync(Stacks.UpdateAsync(op, update, ct),
                        r => $"{op} {update.Project}{(update.Service is null ? "" : $" {update.Service}")}{(update.Plan is null ? " (plan)" : "")}: {ReadCommands.TerminalSafe(r.Message)}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.StackExport when Stacks is not null:
                // Blanked on the way out; the host's log still says which project's files were asked for.
                return ReadStack(args) is { } export
                    ? Ok(await ChangedAsync(Stacks.ExportAsync(export, ct),
                        r => $"stack.export {export.Project}: {r.Files.Count(f => f.Text is not null)} compose file(s), values blanked"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            case AgentOps.StackSettings when Stacks is not null:
                return ChannelMessages.ReadBody<StackSettingsArgs>(args) is { Kind.Length: > 0 and <= 40, Value: not null and { Length: <= 400 } } change
                    ? Ok(await ChangedAsync(Stacks.SettingsAsync(change), r => $"stack.settings {ReadCommands.TerminalSafe(change.Kind)} {ReadCommands.TerminalSafe(change.Value)}{(change.Cancel ? " cancel" : "")}: {r.Message}"))
                    : new ChannelResponse(false, Error: ChannelErrors.BadArgs);
            default:
                return new ChannelResponse(false, Error: ChannelErrors.OpNotAllowed);
        }
    }

    // A container Rigging updated is pinned to the digest it was given; its tag is still what it follows for updates. The
    // answer goes back under the reference the container has, which is what the control plane matches on.
    internal static async Task<ImageUpdateReport> ImageUpdatesAsync(
        Inventory.RegistryChecker images, IReadOnlyList<ContainerInfo> containers, bool force, CancellationToken ct)
    {
        var own = containers.Select(c => (c.Image, Followed:
            c.AllowedLabels.TryGetValue("io.rigging.follows", out var tag) && c.Image.Reference == tag + "@" + c.Image.Digest
                ? new ImageInfo(tag, c.Image.Digest)
                : c.Image)).ToList();
        var report = await images.CheckAsync(own.Select(o => o.Followed), force, ct);
        return report with
        {
            Images = [.. report.Images.SelectMany(u => own
                .Where(o => o.Followed.Reference == u.Reference && o.Followed.Digest == u.Local)
                .Select(o => u with { Reference = o.Image.Reference })
                .Distinct())],
        };
    }

    // A compose project name as Docker allows it, a service name likewise, and a plan hash when there is one.
    private static StackArgs? ReadStack(JsonElement args) =>
        ChannelMessages.ReadBody<StackArgs>(args) is { Project: { Length: > 0 and <= 100 } project } stack
        && project.All(c => char.IsAsciiLetterLower(c) || char.IsAsciiDigit(c) || c is '-' or '_') && char.IsAsciiLetterOrDigit(project[0])
        && (stack.Plan is null || (stack.Plan.Length == 64 && stack.Plan.All(char.IsAsciiHexDigitLower)))
        && (stack.Service is null || (stack.Service.Length is > 0 and <= 100 && stack.Service.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')))
        && (stack.By?.Length ?? 0) <= 100
            ? stack
            : null;

    private static ConnectionArgs? ReadConnection(JsonElement args) =>
        ChannelMessages.ReadBody<ConnectionArgs>(args) is
        {
            Id: null or { Length: <= 64 }, Provider.Length: > 0 and <= 40, Name: not null and { Length: <= 100 },
            Values: not null and { Count: <= 20 },
        } connection
            ? connection
            : null;

    // Every change is written to the agent's own log too, so the host has its own record.
    private async Task<T> ChangedAsync<T>(Task<T> change, Func<T, string> describe)
    {
        var result = await change;
        await WriteAsync(ReadCommands.TerminalSafe(describe(result)));
        return result;
    }

    private static ChannelResponse Ok<T>(T result) =>
        new(true, JsonSerializer.SerializeToElement(result, RiggingJson.Options));

    private async Task AnswerAsync(
        WebSocket socket, SemaphoreSlim sendLock, ChannelEnvelope request, CancellationTokenSource work,
        ConcurrentDictionary<string, CancellationTokenSource> active, CancellationToken session)
    {
        try
        {
            // A cancelled request gets no answer: the control plane has already given up on it.
            await ChannelSocket.SendAsync(socket, sendLock, await HandleAsync(request, work.Token), session);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            // The connection went away; the control plane times the request out.
        }
        finally
        {
            active.TryRemove(request.Id, out _);
            work.Dispose();
        }
    }

    private async Task RefuseBusyAsync(WebSocket socket, SemaphoreSlim sendLock, ChannelEnvelope request, CancellationToken ct)
    {
        try
        {
            var busy = ChannelMessages.Create(key, pairing.HostId, ChannelKinds.Response, request.Id, request.Op,
                new ChannelResponse(false, Error: ChannelErrors.Busy), time.GetUtcNow());
            await ChannelSocket.SendAsync(socket, sendLock, busy, ct);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or OperationCanceledException or ObjectDisposedException)
        {
            // The connection went away.
        }
    }

    private async Task<bool> AcceptedAsync(WebSocket socket, CancellationToken ct)
    {
        using var wait = CancellationTokenSource.CreateLinkedTokenSource(ct);
        wait.CancelAfter(HelloTimeout);
        byte[]? bytes;
        try
        {
            bytes = await ChannelSocket.ReceiveAsync(socket, MaxMessageBytes, wait.Token);
        }
        catch (Exception ex) when (ex is WebSocketException or IOException or ObjectDisposedException
            || (ex is OperationCanceledException && !ct.IsCancellationRequested))
        {
            return false;
        }

        var reply = bytes is null ? null : ChannelMessages.TryParse(bytes);
        return reply is { Kind: ChannelKinds.Hello }
            && ChannelMessages.Check(reply, controlPlane, pairing.HostId, _guard) is null;
    }

    private static string NewId() => Guid.NewGuid().ToString("N");

    private Task WriteAsync(string line) =>
        log.WriteLineAsync($"{time.GetUtcNow().ToString("u", CultureInfo.InvariantCulture)} {line}");
}
