using Rigging.Contracts;

namespace Rigging.Web.Agents;

/// <summary>
/// The one command that adds a host: it starts a Docker socket proxy (<see cref="SocketProxyRules"/>) and the agent
/// behind it, for good, and the agent pairs itself on its first start (<c>run --url … --code …</c>). The agent never
/// gets Docker's own socket, so what it can do is what the proxy's rules allow. Neither form can point an agent in a
/// container at this computer's own loopback address, which there is the container itself. Also the command that adds
/// the start and stop rules to the proxy of a host already there.
/// </summary>
public static class PairingCommands
{
    /// <summary>The agent's container, replaced when the command is run again. Its state is kept outside it.</summary>
    public const string Container = "rigging-agent";

    /// <summary>The named volume holding the agent's state on Docker Desktop.</summary>
    public const string DesktopVolume = "rigging-agent-state";

    private const string Proxy = SocketProxyRules.Name;
    private const string Socket = "/var/run/docker.sock";

    // Where the agent finds the proxy's socket: a small volume in memory the two containers share.
    private const string ProxySocket = "/proxy/docker.sock";
    private const string Volume = $"docker volume create --driver local --opt type=tmpfs --opt device=tmpfs "
        + $"--opt 'o=size=1k,uid=0,gid=0,mode=0711,noexec,nosuid,nodev' {Proxy}";

    // The rigging-agent or its proxy, when Docker Compose runs it: its folders, networks and settings are the Compose
    // file's, and a plain `docker run` would lose them. No double quotes, which Windows PowerShell 5.1 drops.
    private const string FindComposed = $"docker ps -aq --filter 'name=^/{Container}$' --filter 'name=^/{Proxy}$' "
        + "--filter label=com.docker.compose.project";

    /// <summary>An address only this computer (or this container) can use.</summary>
    public static bool IsLoopback(Uri url)
    {
        ArgumentNullException.ThrowIfNull(url);
        var host = url.Host.TrimEnd('.');
        return url.IsLoopback || host is "0.0.0.0" or "[::]" || string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>For Linux and NAS hosts; null when <paramref name="url"/> is a loopback address.</summary>
    /// <param name="allowChanges">The proxy also lets start, stop, restart and remove through.</param>
    public static string? Linux(string image, string url, string code, bool allowChanges = false)
    {
        if (IsLoopback(new Uri(url)))
        {
            return null;
        }

        const string state = PairingCodes.StateFolder;
        // Docker would create a missing state folder owned by root, which the agent (not root) can't write to, so it's made
        // first, once it's known that Compose doesn't run the agent. The images are fetched before the old containers go,
        // so a failed download leaves a running agent alone.
        var run = $"sudo {Volume} >/dev/null && sudo {RunProxy(allowChanges, Socket)} >/dev/null && "
            + $"sudo {RunAgent} -v {state}:/state "
            // The host's LAN address, which a container can't see for itself (HostAddressReader in the agent).
            + "-e RIGGING_HOST_ADDRESS=\"$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \\([0-9.]*\\).*/\\1/p')\" "
            + $"{image} run --url '{url}' --code {code}";
        return $"sudo docker pull {image} && sudo docker pull {SocketProxyRules.Image} && "
            + Shell("sudo ", run, url, code, $"sudo install -d -o {PairingCodes.AgentUid} -m 700 {state}");
    }

    /// <summary>
    /// For Docker Desktop: Windows PowerShell (5.1 has no <c>&amp;&amp;</c>) or a Mac's terminal. A loopback address becomes
    /// <c>host.docker.internal</c>, which is how a container there reaches the computer; null for an https one, whose
    /// certificate wouldn't match it.
    /// </summary>
    public static string? DockerDesktop(string image, string url, string code, bool windows, bool allowChanges = false)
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
        var proxy = RunProxy(allowChanges, "/" + Socket);
        var agent = $"{RunAgent} -v {DesktopVolume}:/state {image} run --url '{url}' --code {code}";
        return windows
            ? $"docker pull {image}; if ($LASTEXITCODE -eq 0) {{ docker pull {SocketProxyRules.Image} }}; "
                + $"if ($LASTEXITCODE -eq 0) {{ $composed = {FindComposed}; if ($LASTEXITCODE -eq 0) {{ "
                + $"if ($composed) {{ Write-Host '{LeftToCompose(url, code)}' }} else {{ docker rm -f {Container} {Proxy} 2>$null; "
                + $"{Volume}; {proxy}; if ($LASTEXITCODE -eq 0) {{ {agent}; "
                + $"if ($LASTEXITCODE -eq 0) {{ docker logs -f {Container} }} }} }} }} }}"
            : $"docker pull {image} && docker pull {SocketProxyRules.Image} && "
                + Shell("", $"{Volume} >/dev/null && {proxy} >/dev/null && {agent}", url, code);
    }

    /// <summary>
    /// For a host already added, on Linux, a NAS or a Mac: the script that adds the start and stop rules to its proxy,
    /// all of it in the paste so it can be read first (allow-start-stop.sh).
    /// </summary>
    public static string AllowChanges(bool sudo) => $"{(sudo ? "sudo " : "")}sh <<'RIGGING'\n{AllowScript}RIGGING\n";

    /// <summary>
    /// The same for Docker Desktop on Windows, where Rigging's proxy is replaced by one with every rule. The old one is
    /// only removed once the new one is up, and an earlier run that was cut off is put right first.
    /// </summary>
    public static string AllowChangesWindows()
    {
        const string old = Proxy + "-before";
        const string current = $"docker ps -aq --filter 'name=^/{Proxy}$'";
        return $"if ((docker ps -aq --filter 'name=^/{old}$') -and -not ({current})) {{ docker rename {old} {Proxy}; docker start {Proxy} }}; "
            + $"if ({current} --filter label={SocketProxyRules.Label}) {{ "
            + $"docker rm -f {old} 2>$null; docker rename {Proxy} {old}; if ($LASTEXITCODE -eq 0) {{ docker stop {old}; "
            + $"{RunProxy(allowChanges: true, "/" + Socket)}; Start-Sleep 5; "
            + $"if ((docker inspect -f '{{{{.State.Running}}}} {{{{.State.Restarting}}}} {{{{.RestartCount}}}}' {Proxy}) -eq 'true false 0') "
            + $"{{ docker rm -f {old}; Write-Host 'Done. In Rigging, press Check again.' }} "
            + $"else {{ docker rm -f {Proxy} 2>$null; docker rename {old} {Proxy}; docker start {Proxy}; "
            + "Write-Host 'Nothing was changed: the proxy did not start with the new rules, so the old one is back.' } } } "
            + "else { Write-Host 'Nothing was changed: there is no proxy made by Rigging here.' }";
    }

    private static readonly string AllowScript = ReadScript();

    private static string ReadScript()
    {
        using var stream = typeof(PairingCommands).Assembly.GetManifestResourceStream("Rigging.Web.Agents.allow-start-stop.sh")!;
        using var reader = new StreamReader(stream);
        // A checkout with Windows line ends would paste a script no shell can run.
        return reader.ReadToEnd().Replace("\r", "", StringComparison.Ordinal);
    }

    // The proxy: no network, nothing writable but its socket's volume, and only the calls its rules name. Every
    // argument is quoted, or PowerShell would split some at a dot.
    private static string RunProxy(bool allowChanges, string socketSource)
    {
        IEnumerable<string> rules = allowChanges ? [.. SocketProxyRules.Read, .. SocketProxyRules.Write] : SocketProxyRules.Read;
        return $"docker run -d --name {Proxy} --restart unless-stopped --user 0:0 --network none --read-only --cap-drop ALL "
            + $"--security-opt no-new-privileges --label {SocketProxyRules.Label}=1 -v {socketSource}:{Socket}:ro -v {Proxy}:/proxy "
            + $"{SocketProxyRules.Image} '-proxysocketendpoint={ProxySocket}' '-proxysocketendpointfilemode=0666' "
            + string.Join(" ", rules.Select(rule => $"'{rule}'"));
    }

    private const string RunAgent = $"docker run -d --name {Container} --restart unless-stopped -v {Proxy}:/proxy:ro "
        + $"-e DOCKER_HOST=unix://{ProxySocket}";

    // What follows a successful pull in a POSIX shell. Each step runs only if the one before it worked.
    private static string Shell(string sudo, string run, string url, string code, string? prepare = null)
    {
        var replace = $"{sudo}docker rm -f {Container} {Proxy} >/dev/null 2>&1; {run} && {sudo}docker logs -f {Container}";
        return $"composed=$({sudo}{FindComposed}) && if [ -n \"$composed\" ]; then echo '{LeftToCompose(url, code)}'; "
            + $"else {(prepare is null ? replace : $"{prepare} && {{ {replace}; }}")}; fi";
    }

    // Printed by the command itself, inside single quotes: the address has none (PairingCodes.CommandUrl).
    private static string LeftToCompose(string url, string code) =>
        $"Nothing was changed: Docker Compose runs the {Container} here. In its Compose folder run: "
        + $"docker compose run --rm {Container} pair --url {url} --code {code}   and then: docker compose restart {Container}";
}
