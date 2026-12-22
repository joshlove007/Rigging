using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>A pairing code the admin just made. The code is shown once and never stored.</summary>
/// <param name="Code">For example <c>K7QX-M2PD</c>.</param>
/// <param name="Command">The exact <c>docker run ... pair</c> command to run on the host.</param>
/// <param name="RePairsHostId">Set when the code re-pairs the existing host with that name, replacing its key.</param>
public sealed record NewPairingCode(string Code, string Command, DateTimeOffset ExpiresAt, string? RePairsHostId);

/// <summary>
/// One-time pairing codes (docs/design.md §4.1): 8 characters of Crockford base32 (40 bits) from the system RNG, valid
/// 10 minutes, single use, stored only as a SHA-256. A code can't be guessed for a particular host, so every wrong
/// guess counts against all live codes and each is burned after <see cref="MaxFailedAttempts"/>; the pair endpoint is
/// also rate-limited per address.
/// </summary>
public sealed partial class PairingCodes(TimeProvider time, IOptions<AgentOptions> options)
{
    public const int MaxFailedAttempts = 5;

    /// <summary>The uid the agent image runs as.</summary>
    public const int AgentUid = 1654;

    /// <summary>The default state folder on the host (docs/design.md §3).</summary>
    public const string StateFolder = "/var/lib/rigging-agent";
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    // Crockford base32: no I, L, O or U. Codes are read back case-insensitively, with O as 0 and I or L as 1.
    private const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>Makes a code for <paramref name="hostName"/>, using <c>Rigging:PublicUrl</c> in the command.</summary>
    /// <exception cref="ArgumentException">The host name isn't valid.</exception>
    /// <exception cref="InvalidOperationException">No public URL is configured.</exception>
    public Task<NewPairingCode> CreateAsync(RiggingDb db, int adminId, string hostName, CancellationToken ct) =>
        CreateAsync(db, adminId, hostName, null, ct);

    /// <summary>
    /// Makes a code for <paramref name="hostName"/>. When an active host already has that name, the code re-pairs it.
    /// <paramref name="publicUrl"/> overrides the configured URL in the command.
    /// </summary>
    /// <exception cref="ArgumentException">The host name or URL isn't valid.</exception>
    /// <exception cref="InvalidOperationException">No public URL is given or configured.</exception>
    public async Task<NewPairingCode> CreateAsync(
        RiggingDb db, int adminId, string hostName, Uri? publicUrl, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        hostName = hostName?.Trim() ?? "";
        if (!HostNamePattern().IsMatch(hostName))
        {
            throw new ArgumentException(
                "A host name is 1 to 64 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit.",
                nameof(hostName));
        }

        var url = CommandUrl(publicUrl ?? (options.Value.PublicUrl is { Length: > 0 } configured
            ? new Uri(configured, UriKind.Absolute)
            : throw new InvalidOperationException("Set Rigging:PublicUrl to the address agents use to reach Rigging.")));

        var existing = await db.Hosts.Where(h => h.Name == hostName && !h.Removed).Select(h => h.Id).FirstOrDefaultAsync(ct);
        var code = RandomNumberGenerator.GetString(Alphabet, 8);
        var now = time.GetUtcNow();
        db.PairingCodes.Add(new PairingCode
        {
            CodeHash = Hash(code),
            HostName = hostName,
            HostId = existing,
            CreatedByAdminId = adminId,
            CreatedAt = now,
            ExpiresAt = now + Lifetime,
        });
        var admin = await db.Admins.Where(a => a.Id == adminId).Select(a => a.UserName).FirstOrDefaultAsync(ct);
        AgentAudit.Add(db, time, $"admin {admin ?? adminId.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
            "pairing.created", existing is null ? $"host {hostName}" : $"host {hostName}, re-pairs {existing}", null);
        await db.SaveChangesAsync(ct);

        var display = $"{code[..4]}-{code[4..]}";
        // Docker would create a missing state folder owned by root, which the agent (not root) can't write to, so
        // the command creates it first with the agent's owner.
        var command = $"sudo install -d -o {AgentUid} -m 700 {StateFolder} && "
            + $"docker run --rm -v {StateFolder}:/state {options.Value.AgentImage} pair --url {url} --code {display}";
        return new NewPairingCode(display, command, now + Lifetime, existing);
    }

    /// <summary>
    /// Claims a code for pairing, or returns the reason it can't be used (audited as <c>pairing.refused</c>). Call in
    /// a transaction with the host change, so a code is only used up when pairing succeeds.
    /// </summary>
    internal async Task<(PairingCode? Code, string? Refusal)> RedeemAsync(
        RiggingDb db, string code, string? address, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var normalized = Normalize(code);
        var hash = normalized is null ? null : Hash(normalized);
        var found = hash is null ? null : await db.PairingCodes.FirstOrDefaultAsync(c => c.CodeHash == hash, ct);

        string? refusal = null;
        if (found is null)
        {
            refusal = "unknown";
            await db.PairingCodes
                .Where(c => c.UsedAt == null && c.ExpiresAt > now)
                .ExecuteUpdateAsync(s => s.SetProperty(c => c.FailedAttempts, c => c.FailedAttempts + 1), ct);
        }
        else if (found.UsedAt is not null)
        {
            refusal = "used";
        }
        else if (found.ExpiresAt <= now)
        {
            refusal = "expired";
        }
        else if (found.FailedAttempts >= MaxFailedAttempts)
        {
            refusal = "burned";
        }
        else if (await db.PairingCodes
            .Where(c => c.Id == found.Id && c.UsedAt == null)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedAt, now), ct) != 1)
        {
            refusal = "used";
        }

        if (refusal is not null)
        {
            await RefuseAsync(db, refusal, found?.HostName, address, ct);
            return (null, refusal);
        }

        found!.UsedAt = now;
        return (found, null);
    }

    /// <summary>The existing host a code re-pairs, or null for a new host or an unknown code. Doesn't use the code.</summary>
    internal static async Task<string?> TargetHostIdAsync(RiggingDb db, string code, CancellationToken ct)
    {
        var normalized = Normalize(code);
        if (normalized is null)
        {
            return null;
        }

        var hash = Hash(normalized);
        return await db.PairingCodes.Where(c => c.CodeHash == hash).Select(c => c.HostId).FirstOrDefaultAsync(ct);
    }

    /// <summary>Audits a refused pairing attempt. Never records the code itself.</summary>
    internal async Task RefuseAsync(RiggingDb db, string reason, string? hostName, string? address, CancellationToken ct)
    {
        AgentAudit.Add(db, time, "system", "pairing.refused",
            hostName is null ? reason : $"{reason} (host {hostName})", address);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>Upper case, no dashes or spaces, O read as 0 and I or L as 1. Null when it can't be a code.</summary>
    internal static string? Normalize(string? code)
    {
        if (code is null || code.Length > 32)
        {
            return null;
        }

        var builder = new StringBuilder(8);
        foreach (var c in code.ToUpperInvariant())
        {
            var mapped = c switch { 'O' => '0', 'I' or 'L' => '1', _ => c };
            if (mapped is '-' or ' ')
            {
                continue;
            }

            if (!Alphabet.Contains(mapped, StringComparison.Ordinal))
            {
                return null;
            }

            builder.Append(mapped);
        }

        return builder.Length == 8 ? builder.ToString() : null;
    }

    /// <summary>Base64url SHA-256 of the normalized code.</summary>
    internal static string Hash(string normalized) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)));

    /// <summary>The URL as it goes in a shell command: http(s), no user info, query or fragment, no shell characters.</summary>
    private static string CommandUrl(Uri url)
    {
        var text = url.IsAbsoluteUri ? url.GetLeftPart(UriPartial.Path).TrimEnd('/') : "";
        if (!url.IsAbsoluteUri || url.Scheme is not ("http" or "https") || url.UserInfo.Length > 0
            || url.Query.Length > 0 || url.Fragment.Length > 0 || !SafeUrlPattern().IsMatch(text))
        {
            throw new ArgumentException("The public URL must be a plain http or https address.", nameof(url));
        }

        return text;
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")]
    private static partial Regex HostNamePattern();

    [GeneratedRegex(@"^https?://[A-Za-z0-9.\-\[\]:]+(/[A-Za-z0-9._~%/\-]*)?$")]
    private static partial Regex SafeUrlPattern();
}
