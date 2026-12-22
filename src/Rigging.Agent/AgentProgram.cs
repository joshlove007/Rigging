namespace Rigging.Agent;

/// <summary>
/// The Rigging agent: the small process on each host that holds the Docker socket and the DNS and certificate
/// credentials. v0 is read-only (docs/design.md §12).
/// </summary>
internal static class AgentProgram
{
    public static int Main()
    {
        var version = typeof(AgentProgram).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";
        Console.WriteLine($"rigging-agent {version}: not implemented yet. See docs/design.md.");
        return 0;
    }
}
