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

    // The rigging-agent container, when Docker Compose runs it: its state folder, networks and settings are the Compose
    // file's, and a plain `docker run` would lose them. No double quotes, which Windows PowerShell 5.1 drops.
    private const string FindComposed = $"docker ps -aq --filter 'name=^/{Container}$' --filter label=com.docker.compose.project";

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
        // Docker would create a missing state folder owned by root, which the agent (not root) can't write to, so it's made
        // first, once it's known that Compose doesn't run the agent. The image is fetched before the old container goes,
        // so a failed download leaves a running agent alone.
        var run = $"sudo docker run -d --name {Container} --restart unless-stopped --group-add \"$(stat -c %g {Socket})\" "
            + $"-v {Socket}:{Socket}:ro -v {state}:/state "
            // The host's LAN address, which a container can't see for itself (HostAddressReader in the agent).
            + "-e RIGGING_HOST_ADDRESS=\"$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p')\" "
            + $"{image} run --url '{url}' --code {code}";
        return $"sudo docker pull {image} && "
            + Shell("sudo ", run, url, code, $"sudo install -d -o {PairingCodes.AgentUid} -m 700 {state}");
    }

    /// <summary>
    /// For Docker Desktop: Windows PowerShell (5.1 has no <c>&amp;&amp;</c>) or a Mac's terminal. A loopback address becomes
    /// <c>host.docker.internal</c>, which is how a container there reaches the computer; null for an https one, whose
    /// certificate wouldn't match it.
    /// </summary>
    public static string? DockerDesktop(string image, string url, string code, bool windows)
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

        // The doubled slash keeps Git Bash from rewriting the socket's path.
        var run = $"docker run -d --name {Container} --restart unless-stopped --group-add 0 -v /{Socket}:{Socket}:ro "
            + $"-v {DesktopVolume}:/state {image} run --url '{url}' --code {code}";
        return windows
            ? $"docker pull {image}; if ($LASTEXITCODE -eq 0) {{ $composed = {FindComposed}; if ($LASTEXITCODE -eq 0) {{ "
                + $"if ($composed) {{ Write-Host '{LeftToCompose(url, code)}' }} else {{ docker rm -f {Container} 2>$null; {run}; "
                + $"if ($LASTEXITCODE -eq 0) {{ docker logs -f {Container} }} }} }} }}"
            : $"docker pull {image} && " + Shell("", run, url, code);
    }

    // What follows a successful pull in a POSIX shell. Each step runs only if the one before it worked.
    private static string Shell(string sudo, string run, string url, string code, string? prepare = null)
    {
        var replace = $"{sudo}docker rm -f {Container} >/dev/null 2>&1; {run} && {sudo}docker logs -f {Container}";
        return $"composed=$({sudo}{FindComposed}) && if [ -n \"$composed\" ]; then echo '{LeftToCompose(url, code)}'; "
            + $"else {(prepare is null ? replace : $"{prepare} && {{ {replace}; }}")}; fi";
    }

    // Printed by the command itself, inside single quotes: the address has none (PairingCodes.CommandUrl).
    private static string LeftToCompose(string url, string code) =>
        $"Nothing was changed: Docker Compose runs the {Container} here. In its Compose folder run: "
        + $"docker compose run --rm {Container} pair --url {url} --code {code}   and then: docker compose restart {Container}";
}
