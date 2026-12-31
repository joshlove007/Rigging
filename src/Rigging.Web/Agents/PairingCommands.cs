namespace Rigging.Web.Agents;

/// <summary>
/// The one command that adds a host: it starts the agent for good, and the agent pairs itself on its first start
/// (<c>run --url … --code …</c>). Neither form can point an agent in a container at this computer's own loopback address,
/// which there is the container itself.
/// </summary>
public static class PairingCommands
{
    /// <summary>The agent's container, replaced when the command is run again. Its state is kept outside it.</summary>
    public const string Container = "rigging-agent";

    /// <summary>The named volume holding the agent's state on Docker Desktop.</summary>
    public const string DesktopVolume = "rigging-agent-state";

    private const string Socket = "/var/run/docker.sock";

    /// <summary>An address only this computer (or this container) can use.</summary>
    public static bool IsLoopback(Uri url)
    {
        ArgumentNullException.ThrowIfNull(url);
        var host = url.Host.TrimEnd('.');
        return url.IsLoopback || host is "0.0.0.0" or "[::]" || string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>For Linux and NAS hosts; null when <paramref name="url"/> is a loopback address.</summary>
    public static string? Linux(string image, string url, string code)
    {
        if (IsLoopback(new Uri(url)))
        {
            return null;
        }

        const string state = PairingCodes.StateFolder;
        // Docker would create a missing state folder owned by root, which the agent (not root) can't write to. The image
        // is fetched before the old container goes, so a failed download leaves a running agent alone.
        return $"sudo install -d -o {PairingCodes.AgentUid} -m 700 {state} && sudo docker pull {image} && "
            + $"{{ sudo docker rm -f {Container} >/dev/null 2>&1; "
            + $"sudo docker run -d --name {Container} --restart unless-stopped --group-add \"$(stat -c %g {Socket})\" "
            + $"-v {Socket}:{Socket}:ro -v {state}:/state "
            // The host's LAN address, which a container can't see for itself (HostAddressReader in the agent).
            + "-e RIGGING_HOST_ADDRESS=\"$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p')\" "
            + $"{image} run --url {url} --code {code}; }} && sudo docker logs -f {Container}";
    }

    /// <summary>
    /// For Docker Desktop, in PowerShell or a terminal. A loopback address becomes <c>host.docker.internal</c>, which is
    /// how a container there reaches the computer; null for an https one, whose certificate wouldn't match it.
    /// </summary>
    public static string? DockerDesktop(string image, string url, string code)
    {
        var address = new Uri(url);
        if (IsLoopback(address))
        {
            if (address.Scheme != Uri.UriSchemeHttp)
            {
                return null;
            }

            url = new UriBuilder(address) { Host = "host.docker.internal" }.Uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
        }

        // The doubled slash keeps Git Bash from rewriting the socket's path. No &&: Windows PowerShell has none.
        return $"docker pull {image}; docker rm -f {Container}; "
            + $"docker run -d --name {Container} --restart unless-stopped --group-add 0 -v /{Socket}:{Socket}:ro "
            + $"-v {DesktopVolume}:/state {image} run --url {url} --code {code}; docker logs -f {Container}";
    }
}
