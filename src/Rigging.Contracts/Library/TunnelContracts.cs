using System.Text;
using System.Text.Json;

namespace Rigging.Contracts;

/// <summary><c>tunnel.deploy</c>'s arguments: the Cloudflare Tunnel token, sealed to the agent.</summary>
public sealed record TunnelArgs(string Project, string Sealed)
{
    public static string Context(string hostId) => $"{hostId}|tunnel";
}

/// <summary>What both sides know about a Cloudflare Tunnel.</summary>
public static class TunnelRules
{
    public const int MaxPasted = 8192;

    private const int MaxToken = 4096;

    /// <summary>
    /// The token in what was pasted: the token itself, or the last word of the <c>docker run</c> or
    /// <c>cloudflared service install</c> command Cloudflare shows. Null when that isn't a tunnel token.
    /// </summary>
    public static string? ReadToken(string? pasted)
    {
        if (pasted is not { Length: <= MaxPasted }
            || pasted.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries) is not [.., var last]
            || last.Length > MaxToken)
        {
            return null;
        }

        var token = last[(last.LastIndexOf("--token=", StringComparison.Ordinal) is var at and >= 0 ? at + 8 : 0)..];
        var bytes = new byte[token.Length];
        if (!Convert.TryFromBase64String(token, bytes, out var length))
        {
            return null;
        }

        try
        {
            using var document = JsonDocument.Parse(Encoding.UTF8.GetString(bytes, 0, length));
            var root = document.RootElement;
            return root.ValueKind == JsonValueKind.Object
                && ((string[])["a", "t", "s"]).All(key => root.TryGetProperty(key, out var value) && value.ValueKind == JsonValueKind.String)
                    ? token
                    : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>The compose file Rigging installs: the connector alone, with no ports of its own.</summary>
    public static string Compose(string project) => LibraryRules.IsProjectName(project)
        ? $$"""
            name: "{{project}}"
            services:
              cloudflared:
                image: cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4
                restart: unless-stopped
                command: ["tunnel", "--no-autoupdate", "run"]
                environment:
                  TUNNEL_TOKEN: ${RIGGING_ENV_TUNNEL_TOKEN}
                security_opt:
                  - no-new-privileges:true
                labels:
                  com.getarcaneapp.arcane.updater: "false"
            networks:
              default:
                name: "{{project}}_default_${RIGGING_NETWORK_SUFFIX}"

            """.ReplaceLineEndings("\n")
        : throw new ArgumentException("Not a project name.", nameof(project));
}
