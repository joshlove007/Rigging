using System.Net.Sockets;
using System.Text.Json;
using Rigging.Agent.Inventory;

namespace Rigging.Agent;

/// <summary>
/// The Rigging agent: the small process on each host that holds the Docker socket and, in its encrypted secret store,
/// the DNS and Arcane credentials. Docker is only ever read; changes go to the configured DNS zone and Arcane, through
/// named operations only.
/// </summary>
internal static class AgentProgram
{
    private const string Usage = """
        Usage:
          rigging-agent inventory [--json]   List the containers on this host (redacted)
          rigging-agent facts                Show facts about this host
          rigging-agent cert <host> [port]   Check the TLS certificate at host:port (default 443)
          rigging-agent pair --url <url> --code <code> [--state <dir>]   Pair this host with a Rigging control plane
          rigging-agent run [--url <url> --code <code>] [--state <dir>]   Connect to the control plane and answer its
                                             requests, pairing first when given a new code
          rigging-agent store status [--state <dir>]   Show what the encrypted secret store holds (never a value)
          rigging-agent store restore [--state <dir>]  Unlock a restored secret store with its recovery key (read from input)
        """;

    public static async Task<int> Main(string[] args)
    {
        using var stop = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; stop.Cancel(); };
        var ct = stop.Token;
        try
        {
            return args switch
            {
                ["inventory"] => await WithOperations(ops => ReadCommands.InventoryAsync(ops, json: false, Console.Out, ct)),
                ["inventory", "--json"] => await WithOperations(ops => ReadCommands.InventoryAsync(ops, json: true, Console.Out, ct)),
                ["facts"] => await WithOperations(ops => ReadCommands.FactsAsync(ops, Console.Out, ct)),
                ["cert", var host] => await ReadCommands.CertAsync(host, null, Console.Out, ct),
                ["cert", var host, var port] => await ReadCommands.CertAsync(host, port, Console.Out, ct),
                ["pair", .. var rest] => await Channel.ChannelCommands.PairAsync(rest, ct),
                ["run", .. var rest] => await Channel.ChannelCommands.RunAsync(rest),
                ["store", .. var rest] => Secrets.StoreCommands.Run(rest, Console.In, Console.Out, Console.Error),
                ["--version"] => Print(AgentOperations.AgentVersion),
                _ => await PrintUsageAsync(),
            };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            return 130;
        }
    }

    private static async Task<int> WithOperations(Func<AgentOperations, Task<int>> command)
    {
        AgentOperations operations;
        try
        {
            operations = AgentOperations.FromEnvironment();
        }
        catch (NotSupportedException e)
        {
            await Console.Error.WriteLineAsync($"rigging-agent: {e.Message}");
            return 1;
        }

        using (operations)
            return await RunAsync(operations, command, Console.Error);
    }

    /// <summary>Runs a command, turning Docker being unreachable, slow or answering garbage into one clean error.</summary>
    internal static async Task<int> RunAsync(AgentOperations operations, Func<AgentOperations, Task<int>> command, TextWriter error)
    {
        try
        {
            return await command(operations);
        }
        catch (Exception e) when (e is HttpRequestException or TimeoutException or InvalidDataException or JsonException)
        {
            var hint = e.InnerException is SocketException { SocketErrorCode: SocketError.AccessDenied }
                ? " Give the agent the socket's group (docker run --group-add <gid>)."
                : "";
            await error.WriteLineAsync($"rigging-agent: can't read from Docker at {operations.DockerEndpoint}: {e.Message}{hint}");
            return 1;
        }
    }

    private static int Print(string text)
    {
        Console.WriteLine(text);
        return 0;
    }

    private static async Task<int> PrintUsageAsync()
    {
        await Console.Error.WriteLineAsync(Usage);
        return 2;
    }
}
