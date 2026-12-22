namespace Rigging.Web.Agents;

/// <summary>What the Hosts page tells the admin to run on a host, next to the pairing command.</summary>
public static class AgentSetupText
{
    /// <summary>Prints the group id of the host's Docker socket, which the agent needs in <c>group_add</c>.</summary>
    public const string SocketGroupCommand = "stat -c %g /var/run/docker.sock";

    /// <summary>
    /// The long-running agent as a compose service: the read-only Docker socket and the state folder the pairing
    /// command wrote to, nothing else (v0 only reads). The agent runs as a non-root user, so it needs the socket's
    /// group: on Linux that's usually the <c>docker</c> group with a host-specific id; <c>0</c> fits Docker Desktop.
    /// </summary>
    public static string Compose(string image) => $"""
        services:
          rigging-agent:
            image: {image}
            command: ["run"]
            restart: unless-stopped
            group_add:
              # The Docker socket's group id. Find it on the host with: {SocketGroupCommand}
              # and put that number here. "0" is right on Docker Desktop.
              - "0"
            volumes:
              - /var/run/docker.sock:/var/run/docker.sock:ro
              - /var/lib/rigging-agent:/state  # where the pair command saved the keys
        """;
}
