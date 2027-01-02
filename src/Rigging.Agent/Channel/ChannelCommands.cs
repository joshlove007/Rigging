using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Rigging.Agent.Acme;
using Rigging.Agent.Alerts;
using Rigging.Agent.Azure;
using Rigging.Agent.Dns;
using Rigging.Agent.Docker;
using Rigging.Agent.Edge;
using Rigging.Agent.Health;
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

/// <summary>The <c>pair</c> and <c>run</c> commands.</summary>
internal static class ChannelCommands
{
    /// <summary>
    /// The agent's <c>cert.issue</c>, as <c>run</c> builds it: the ACME client with its account key in the secret store,
    /// the agent's own DNS for the challenges, and Let's Encrypt (its staging service for <c>cert.issue.test</c>). Dispose
    /// the handler with the agent. An agent still set to the old <c>RIGGING_ACME_DIRECTORY=staging</c> orders nothing real,
    /// rather than start doing what it was set not to.
    /// </summary>
    internal static (CertIssueOperation Operation, HttpMessageHandler Handler) CertIssueFor(
        SecretStore secrets, DnsRecords dns, Func<string, string?> environment, TextWriter log)
    {
        var (acme, handler) = AcmeClient.Live(secrets, log);
        return (new CertIssueOperation(acme, (_, _) => dns.AcmeSolver(), AcmeDirectories.LetsEncrypt, noRealOrders: OldStagingSetting(environment, log)), handler);
    }

    // Why cert.issue orders nothing, when the old staging setting is still there.
    private static string? OldStagingSetting(Func<string, string?> environment, TextWriter log)
    {
        if (!string.Equals(environment("RIGGING_ACME_DIRECTORY")?.Trim(), "staging", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        const string why = "This agent still has RIGGING_ACME_DIRECTORY=staging, which Rigging no longer uses, so it orders no real certificate. Remove it from the agent's settings, and use Test mode under Settings > Portals to try certificates out.";
        log.WriteLine(why);
        return why;
    }

    /// <summary><c>pair --url &lt;url&gt; --code &lt;code&gt; [--state &lt;folder&gt;]</c></summary>
    public static async Task<int> PairAsync(string[] args, CancellationToken ct)
    {
        var url = Option(args, "--url");
        var code = Option(args, "--code");
        if (url is null || code is null || !Uri.TryCreate(url, UriKind.Absolute, out var controlPlane))
        {
            Console.Error.WriteLine("Usage: rigging-agent pair --url <Rigging address> --code <code> [--state <folder>]");
            return 2;
        }

        using var http = AgentPairing.CreateHttpClient();
        return await AgentPairing.PairAsync(
            http, controlPlane, code, AgentState.Resolve(Option(args, "--state")), TimeProvider.System, Console.Out, ct);
    }

    /// <summary>
    /// The one command's first start: pairs with a code it hasn't settled yet, then <c>run</c> goes on. A code Rigging
    /// accepted or refused is remembered (its hash), so a restart never sends it again; one that didn't get through is
    /// tried again when Docker restarts the agent. A refused code leaves an earlier pairing in use. 0 to go on.
    /// </summary>
    /// <param name="onTurnedDown">Called when Rigging turned this code down, now or at an earlier start.</param>
    internal static async Task<int> PairOnStartAsync(
        HttpClient http, string? url, string code, AgentState state, TimeProvider time, TextWriter output, CancellationToken ct,
        Action? onTurnedDown = null)
    {
        if (url is null || !Uri.TryCreate(url, UriKind.Absolute, out var controlPlane))
        {
            output.WriteLine("Usage: rigging-agent run --url <Rigging address> --code <code> [--state <folder>]");
            return 2;
        }

        var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(code.Trim().ToUpperInvariant())));
        var turnedDown = "refused " + hash;
        try
        {
            var seen = File.Exists(state.CodePath) ? (await File.ReadAllTextAsync(state.CodePath, ct)).Trim() : null;
            if (seen == turnedDown)
            {
                onTurnedDown?.Invoke();
                return 0;
            }

            if (seen == hash)
            {
                return 0;
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            // Pairing checks the folder and says what's wrong with it.
        }

        var refused = false;
        var result = await AgentPairing.PairAsync(http, controlPlane, code, state, time, output, ct, () => refused = true);
        if (result != 0 && !refused)
        {
            return result;
        }

        try
        {
            AgentState.ReplaceAll([(state.CodePath, refused ? turnedDown : hash)], ct);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            output.WriteLine($"Couldn't remember the code in {state.Directory}: {e.Message}");
        }

        if (refused)
        {
            output.WriteLine("Make a new command in Rigging (Hosts > Add host, with this host's name) and run it here.");
            onTurnedDown?.Invoke();
        }

        return 0;
    }

    // Until Ctrl+C or Docker's stop.
    private static async Task UntilStoppedAsync()
    {
        var stopped = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        void Stop(PosixSignalContext context)
        {
            context.Cancel = true;
            stopped.TrySetResult();
        }

        using var sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
        using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
        await stopped.Task;
    }

    /// <summary><c>run [--url &lt;url&gt; --code &lt;code&gt;] [--state &lt;folder&gt;]</c></summary>
    public static Task<int> RunAsync(string[] args) => RunAsync(args, null, UntilStoppedAsync);

    /// <summary>For tests: <paramref name="pairingHttp"/> instead of the real client, and what waiting to be stopped does.</summary>
    internal static async Task<int> RunAsync(string[] args, HttpClient? pairingHttp, Func<Task> untilStopped)
    {
        var state = AgentState.Resolve(Option(args, "--state"));
        if ((state.Tighten() ?? state.CheckEntries()) is { } problem)
        {
            await Console.Error.WriteLineAsync(problem + "\nThe agent won't run until then.");
            return 1;
        }

        var turnedDown = false;
        if (Option(args, "--code") is { } code)
        {
            using var own = pairingHttp is null ? AgentPairing.CreateHttpClient() : null;
            var paired = await PairOnStartAsync(
                pairingHttp ?? own!, Option(args, "--url"), code, state, TimeProvider.System, Console.Out, CancellationToken.None,
                () => turnedDown = true);
            if (paired != 0)
            {
                return paired;
            }
        }

        var pairing = state.ReadPairing();
        var unpaired = pairing is null || !File.Exists(state.SigningKeyPath);
        if (unpaired && turnedDown)
        {
            // The one command's code was turned down and there's nothing older to run with. Stay up, so the log ends on
            // the reason; exiting would only have Docker restart it over and over.
            await Console.Out.WriteLineAsync(
                "Not paired: Rigging turned the code down. Make a new command in Rigging (Hosts > Add host) and run it here.");
            await untilStopped();
            return 0;
        }

        if (unpaired && Option(args, "--code") is not null)
        {
            await Console.Error.WriteLineAsync($"The pairing in {state.Directory} is missing or damaged, and this command's code "
                + "is used up. Make a new command in Rigging (Hosts > Add host) and run it here.");
            return 2;
        }

        if (pairing is null || !File.Exists(state.SigningKeyPath))
        {
            await Console.Error.WriteLineAsync($"Not paired yet: no pairing in {state.Directory}. Run rigging-agent pair first.");
            return 2;
        }

        if (!PeerKey.TryImport(pairing.ControlPlaneKey, out var controlPlane))
        {
            await Console.Error.WriteLineAsync($"{state.PairingPath} is damaged. Pair again.");
            return 2;
        }

        IAgentOperations operations;
        try
        {
            operations = AgentComposition.CreateOperations();
        }
        catch (NotSupportedException e)
        {
            await Console.Error.WriteLineAsync($"rigging-agent: {e.Message}");
            controlPlane!.Dispose();
            return 1;
        }

        using var stop = new CancellationTokenSource();
        void Stop(PosixSignalContext context)
        {
            context.Cancel = true;
            stop.Cancel();
        }

        using var sigint = PosixSignalRegistration.Create(PosixSignal.SIGINT, Stop);
        using var sigterm = PosixSignalRegistration.Create(PosixSignal.SIGTERM, Stop);
        using (operations as IDisposable)
        using (controlPlane)
        using (var key = state.LoadSigningKey())
        {
            var secrets = StoreCommands.For(state.Directory);
            var settings = new AgentSettings(state.Directory, Environment.GetEnvironmentVariable, secrets);
            using var jobs = new AgentJobs(Console.Out, TimeProvider.System);
            var connections = new ConnectionStore(state.Directory, settings);
            try
            {
                SecretMigration.Run(settings, connections, state.Directory, Console.Out);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or AgentRefusal)
            {
                // The agent still runs: until the move works, its old secret files are used as before.
                await Console.Out.WriteLineAsync("The agent couldn't move its secrets into the secret store this time.");
            }

            LibraryInstaller.DropTunnelTokens(secrets);
            using var duckHandler = DnsRecords.CreateHandler();
            var duck = new DuckDns(duckHandler, System.Net.Dns.GetHostAddressesAsync);
            using var home = new HomeAddress(HomeAddress.CreateHandler(), TimeProvider.System);
            using var dns = new DnsRecords(settings, state.Directory, DnsRecords.CreateHandler(), TimeProvider.System)
            {
                Connections = connections,
                Duck = duck,
                Home = home,
                // The challenge records it sets and removes for an ACME order go to the agent's log.
                Log = Console.Out,
            };
            var (certs, acmeHandler) = CertIssueFor(secrets, dns, Environment.GetEnvironmentVariable, Console.Out);
            using var acmeHttp = acmeHandler;
            using var settingsOps = new SettingsOperations(
                settings, dns, ArcaneClient.CreateHandler(), pairing.HostId, state.SealingKeyPath);
            using var arcaneHandler = ArcaneClient.CreateHandler();
            using var registryHandler = Inventory.RegistryChecker.CreateHandler();
            using var images = new Inventory.RegistryChecker(registryHandler, TimeProvider.System, connections.RegistryLogin);
            using var edgeHandler = ArcaneClient.CreateHandler();
            using var edge = new EdgeOperations(
                state.Directory, connections.Arcane, () => operations, edgeHandler, certs.IssueAsync, jobs, TimeProvider.System, Console.Out)
            {
                CanFront = () => connections.List(ConnectionKind.ReverseProxy).Any(c => c.Provider == ProviderCatalog.SynologyProxy),
            };
            using var proxy = new ProxyOperations(connections, state.Directory, SynologyClient.CreateHandler) { Edge = edge };
            edge.ProxyRules = async ct => (await proxy.RulesAsync(ct)).Rules;
            // Its own reading of the home address, so a leak is compared with what it is now.
            using var vpnHome = new HomeAddress(HomeAddress.CreateHandler(), TimeProvider.System);
            using var vpn = new GluetunReader(() => operations, () => connections.List(ConnectionKind.Vpn), vpnHome,
                GluetunReader.HostAddresses, GluetunReader.CreateHandler(), TimeProvider.System);
            var connectionOps = new ConnectionOperations(connections, settings,
                [new AzureDnsTest(dns), duck, new ArcaneTest(arcaneHandler), proxy, new UniFiTest(), new RegistryTest(images), edge, vpn],
                pairing.HostId, state.SealingKeyPath)
            {
                Edge = edge.Connection,
            };
            using var azureHandler = DnsRecords.CreateHandler();
            using var azure = new AzureSetup(azureHandler, connections, settings, new AzureDnsTest(dns),
                Environment.GetEnvironmentVariable, TimeProvider.System, Console.Out);
            using var apps = new AppActions(
                connections.Arcane, () => operations, ArcaneClient.CreateHandler(), jobs, Console.Out);
            using var cleanup = new DiskCleanup(
                connections.Arcane, () => operations, ArcaneClient.CreateHandler(), jobs, Console.Out);
            var diskLoop = operations.KeepDiskUsageAsync(stop.Token);
            using var backups = new AppBackupOperations(
                connections.Arcane, () => operations, ArcaneClient.CreateHandler(), jobs, Console.Out, TimeProvider.System);
            using var alertTransport = new AlertTransport(TimeProvider.System);
            using var alerts = new AgentAlerts(secrets, alertTransport, pairing.HostId, state.SealingKeyPath, TimeProvider.System, Console.Out);
            var alertLoop = alerts.RunAsync(stop.Token);
            dns.AlertsWorking = () => alerts.IsWorking;
            dns.Alert = alerts.Send;
            var hostControl = new HostControlSettings(secrets, alerts, TimeProvider.System);
            var hostControlLoop = hostControl.RunAsync(stop.Token);
            using var library = new LibraryInstaller(
                connections.Arcane, () => operations, ArcaneClient.CreateHandler(), jobs, Console.Out)
            {
                Folders = () => hostControl.Current().Folders,
                Unseal = box => SealedSecrets.Open(File.ReadAllText(state.SealingKeyPath), box, ComposeArgs.Context(pairing.HostId)),
                Alert = alerts.Send,
                AlertsWorking = () => alerts.IsWorking,
                UnsealTunnel = box => SealedSecrets.Open(File.ReadAllText(state.SealingKeyPath), box, TunnelArgs.Context(pairing.HostId)),
            };
            var homeLoop = dns.WatchHomeAsync(stop.Token);
            edge.Alert = alerts.Send;
            var edgeLoop = edge.RunAsync(stop.Token);
            using var dockerWrites = DockerWriteClient.FromEnvironment();
            using var dockerUpdates = DockerUpdateClient.FromEnvironment();
            var stacks = new StackOperations(operations, ct => apps.ProjectsAsync(ct), new ProjectRegistry(state.Directory, secrets),
                hostControl, secrets, alerts, dockerWrites.ProbeAsync, TimeProvider.System)
            {
                Writes = dockerWrites,
                Jobs = jobs,
                ArcaneCompose = apps.RawComposeAsync,
                Compose = ComposeRunner.FromEnvironment(),
                Docker = dockerUpdates,
                Registries = images,
                RegistryLogins = connections.RegistryLogin,
                HostId = pairing.HostId,
            };
            using var router = new RouterOperations(
                () => UniFiConnections.List(connections), id => UniFiConnections.Open(connections, id), state.Directory);
            using var vpnRestart = new VpnRestart(
                connections.Arcane, () => operations, ArcaneClient.CreateHandler(), jobs, Console.Out, TimeProvider.System);
            var httpProbe = new HttpProbe(() => operations, Inventory.HostAddressReader.Live.Read)
            {
                Gateway = ct => operations is Inventory.AgentOperations docker ? docker.HostGatewayAsync(ct) : Task.FromResult<string?>(null),
            };
            var channel = new AgentChannel(pairing, key, controlPlane!, operations, TimeProvider.System, Console.Out)
            {
                Dns = dns,
                Certs = certs,
                Images = images,
                Settings = settingsOps,
                Connections = connectionOps,
                Azure = azure,
                Proxy = proxy,
                Edge = edge,
                Library = library,
                Backups = backups,
                Apps = apps,
                Cleanup = cleanup,
                Jobs = jobs,
                Router = router,
                Store = new StoreOperations(secrets, pairing.HostId, state.SealingKeyPath),
                Alerts = alerts,
                Stacks = stacks,
                Vpn = vpn,
                VpnRestart = vpnRestart,
                Http = httpProbe,
            };
            await channel.RunAsync(ConnectAsync, stop.Token);
            await alertLoop;
            await hostControlLoop;
            await homeLoop;
            await edgeLoop;
            await diskLoop;
        }

        return 0;
    }

    private static async Task<WebSocket> ConnectAsync(Uri uri, CancellationToken ct)
    {
        var socket = new ClientWebSocket();
        socket.Options.KeepAliveInterval = TimeSpan.FromSeconds(30);
        socket.Options.KeepAliveTimeout = TimeSpan.FromSeconds(30);
        try
        {
            await socket.ConnectAsync(uri, ct);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private static string? Option(string[] args, string name)
    {
        var index = Array.IndexOf(args, name);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }
}
