using System.Security.Cryptography;
using Rigging.Agent.Alerts;
using Rigging.Agent.Secrets;
using Rigging.Contracts;

namespace Rigging.Agent.Library;

/// <summary>
/// <c>tunnel.deploy</c>: installs Cloudflare's connector with an admin's tunnel token. The compose text is this agent's
/// own; the control plane only chooses the project's name and sends the token, sealed.
/// </summary>
internal sealed partial class LibraryInstaller
{
    /// <summary>Opens a token sealed to this agent; throws when it can't.</summary>
    public Func<string, string>? UnsealTunnel { get; init; }

    private static AgentAlert WayIn(string text) => new("a way in from the internet is being added", text);

    /// <summary>Removes the token copies an earlier agent kept in its secret store: nothing reads them.</summary>
    internal static void DropTunnelTokens(SecretStore store)
    {
        var copies = store.List($"{SecretStore.ReservedPrefix}tunnel/");
        if (copies.Count == 0)
        {
            return;
        }

        try
        {
            store.ChangeReserved(copies.ToDictionary(c => c.Name, _ => (SecretPut?)null));
        }
        catch (Exception e) when (e is AgentRefusal or IOException or UnauthorizedAccessException or CryptographicException)
        {
            // Tried again when the agent next starts.
        }
    }

    public async Task<LibraryDeployResult?> TunnelAsync(TunnelArgs args, CancellationToken ct)
    {
        if (!LibraryRules.IsProjectName(args.Project) || args.Sealed is not { Length: > 0 and <= 2 * TunnelRules.MaxPasted })
        {
            return null;
        }

        var settings = arcane();
        LibraryDeployResult Refused(string message) => new(settings.Problem() is null, LibraryStates.Refused, Message: message);
        if (settings.Problem() is { } problem)
        {
            return Refused(problem);
        }

        if (!AlertsWorking())
        {
            return Refused(NoAlerts);
        }

        string? token;
        try
        {
            token = UnsealTunnel is null ? null : TunnelRules.ReadToken(UnsealTunnel(args.Sealed));
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException or FormatException or IOException
            or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            token = null;
        }

        if (token is null)
        {
            return Refused("The agent couldn't read a tunnel token. Copy it from Cloudflare again.");
        }

        if ((await ContainersAsync(args.Project, ct)).Count > 0)
        {
            return Refused($"This computer already has an app called {args.Project}. Pick another name.");
        }

        var compose = TunnelRules.Compose(args.Project);
        // The token goes to Arcane with the app and nowhere else, so removing the app is the end of it here.
        var env = DotEnv.Write(
        [
            new("RIGGING_ENV_TUNNEL_TOKEN", token),
            new("RIGGING_NETWORK_SUFFIX", Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3))),
        ]);
        var job = jobs.Start($"install {args.Project}", $"library:{args.Project}", DeployLimit,
            ct => DeployOwnAsync(settings, args.Project, compose, env, ct));
        if (job.State == JobStates.Running)
        {
            Alert?.Invoke(WayIn(
                $"Rigging is installing a Cloudflare Tunnel ({args.Project}) on this host. Whoever controls that tunnel's Cloudflare account can publish what this host can reach. If that wasn't you, stop it in Arcane."));
        }

        return Status(job, true);
    }
}
