using System.Net.Sockets;
using Rigging.Agent.Inventory;

namespace Rigging.Agent;

/// <summary>
/// The Rigging agent: the small process on each host that holds the Docker socket and the DNS and certificate
/// credentials. v0 is read-only (docs/design.md §12).
/// </summary>
internal static class AgentProgram
{
    private const string Usage = """
        Usage:
          rigging-agent inventory [--json]   List the containers on this host (redacted)
          rigging-agent facts                Show facts about this host
          rigging-agent cert <host> [port]   Check the TLS certificate at host:port (default 443)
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
                ["cert", var host] => await WithOperations(ops => ReadCommands.CertAsync(ops, host, null, Console.Out, ct)),
                ["cert", var host, var port] => await WithOperations(ops => ReadCommands.CertAsync(ops, host, port, Console.Out, ct)),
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
        {
            try
            {
                return await command(operations);
            }
            catch (HttpRequestException e)
            {
                var hint = e.InnerException is SocketException { SocketErrorCode: SocketError.AccessDenied }
                    ? " Give the agent the socket's group (docker run --group-add <gid>)."
                    : "";
                await Console.Error.WriteLineAsync($"rigging-agent: can't read from Docker at {operations.DockerEndpoint}: {e.Message}{hint}");
                return 1;
            }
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
