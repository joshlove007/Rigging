namespace Rigging.Agent;

/// <summary>
/// The Rigging agent: the small process on each host that holds the Docker socket and the DNS and certificate
/// credentials. v0 is read-only (docs/design.md §12).
/// </summary>
internal static class AgentProgram
{
    public static async Task<int> Main(string[] args)
    {
        switch (args.FirstOrDefault())
        {
            case "pair": return await Channel.ChannelCommands.PairAsync(args[1..]);
            case "run": return await Channel.ChannelCommands.RunAsync(args[1..]);
        }

        var version = typeof(AgentProgram).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        Console.WriteLine($"rigging-agent {version}: not implemented yet. See docs/design.md.");
        return 0;
    }
}
