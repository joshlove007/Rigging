namespace Rigging.Web.Agents;

/// <summary>What the Hosts page tells the admin to run on a host, next to the pairing command.</summary>
public static class AgentSetupText
{
    /// <summary>
    /// The long-running agent as a compose service (docs/design.md §4.1, with the §3 default folders). The state
    /// folder is the one the pairing command writes to.
    /// </summary>
    public static string Compose(string image) => $"""
        services:
          rigging-agent:
            image: {image}
            command: ["run"]
            restart: unless-stopped
            group_add:
              - "0"  # the Docker socket's group: stat -c %g /var/run/docker.sock
            volumes:
              - /var/run/docker.sock:/var/run/docker.sock:ro
              - /:/host:ro                                     # to resolve host paths and compare identity
              - /var/lib/rigging-agent:/state                  # where the pair command saved the keys
              - /var/lib/rigging-agent:/var/lib/rigging-agent  # also at its host path
              - /var/lib/rigging-secrets:/var/lib/rigging-secrets
        """;
}
