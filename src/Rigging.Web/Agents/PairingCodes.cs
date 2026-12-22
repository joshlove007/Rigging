using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>A pairing code the admin just made. The code is shown once and never stored.</summary>
/// <param name="Code">For example <c>7KQ2-K7QX-M2PD</c>: a public id, then the secret.</param>
/// <param name="Command">The exact <c>docker run ... pair</c> command to run on the host.</param>
/// <param name="RePairsHostId">Set when the code re-pairs the existing host with that name, replacing its key.</param>
public sealed record NewPairingCode(string Code, string Command, DateTimeOffset ExpiresAt, string? RePairsHostId);

/// <summary>
/// One-time pairing codes (docs/design.md §4.1), valid 10 minutes and single use. A code is a public id (4 characters
/// of Crockford base32, 20 bits) and a secret (8 characters, 40 bits), both from the system RNG, shown as
/// <c>ID-SECR-ETXX</c>. Only the id and a SHA-256 of the secret are stored. A submission is matched by its id and the
/// secret compared in constant time; a wrong secret counts against that code only, which is burned after
/// <see cref="MaxFailedAttempts"/>. A submission with an unknown id burns nothing, so junk can't use up live codes;
/// the pair endpoint's per-address rate limit covers those.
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
    private const int IdLength = 4;
    private const int SecretLength = 8;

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
        var now = time.GetUtcNow();

        // A fresh id that no live code has, so a submission's id names at most one code that can still be used.
        string id;
        do
        {
            id = RandomNumberGenerator.GetString(Alphabet, IdLength);
        }
        while (await db.PairingCodes.AnyAsync(
            c => c.CodeHash.StartsWith(id + ":") && c.UsedAt == null && c.ExpiresAt > now, ct));

        var secret = RandomNumberGenerator.GetString(Alphabet, SecretLength);
        db.PairingCodes.Add(new PairingCode
        {
            CodeHash = Stored(id, secret),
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

        var display = $"{id}-{secret[..4]}-{secret[4..]}";
        // Docker would create a missing state folder owned by root, which the agent (not root) can't write to, so
        // the command creates it first with the agent's owner.
        var command = $"sudo install -d -o {AgentUid} -m 700 {StateFolder} && "
            + $"docker run --rm -v {StateFolder}:/state {options.Value.AgentImage} pair --url {url} --code {display}";
        return new NewPairingCode(display, command, now + Lifetime, existing);
    }

    /// <summary>
    /// Claims a code for pairing, or returns the reason it can't be used (audited as <c>pairing.refused</c>). Call in
    /// a transaction with the host change, so a code is only used up when pairing succeeds. "unknown" and
    /// "wrong-secret" mean the submission didn't match a code; only the latter counts against a code (the one its id
    /// names, while it can still be used).
    /// </summary>
    internal async Task<(PairingCode? Code, string? Refusal)> RedeemAsync(
        RiggingDb db, string code, string? address, CancellationToken ct)
    {
        var now = time.GetUtcNow();
        var parts = Split(code);
        var found = parts is null ? null : await FindAsync(db, parts.Value.Id, ct);

        string? refusal = null;
        if (found is null)
        {
            refusal = "unknown";
        }
        else if (!SecretMatches(found.CodeHash, parts!.Value.Secret))
        {
            refusal = "wrong-secret";
            await db.PairingCodes
                .Where(c => c.Id == found.Id && c.UsedAt == null && c.ExpiresAt > now)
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
        // Claim it only if it's still usable as stored right now, whatever happened since it was read.
        else if (await db.PairingCodes
            .Where(c => c.Id == found.Id && c.UsedAt == null && c.ExpiresAt > now && c.FailedAttempts < MaxFailedAttempts)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.UsedAt, now), ct) != 1)
        {
            refusal = "no-longer-usable";
        }

        if (refusal is not null)
        {
            await RefuseAsync(db, refusal, found?.HostName, address, ct);
            return (null, refusal);
        }

        found!.UsedAt = now;
        return (found, null);
    }

    /// <summary>
    /// The existing host a code would re-pair, by its id alone, or null. Doesn't use the code or check its secret;
    /// it's only for choosing which host's lock to take.
    /// </summary>
    internal static async Task<string?> TargetHostIdAsync(RiggingDb db, string code, CancellationToken ct) =>
        Split(code) is { } parts ? (await FindAsync(db, parts.Id, ct))?.HostId : null;

    /// <summary>Audits a refused pairing attempt. Never records the code itself.</summary>
    internal async Task RefuseAsync(RiggingDb db, string reason, string? hostName, string? address, CancellationToken ct)
    {
        AgentAudit.Add(db, time, "system", "pairing.refused",
            hostName is null ? reason : $"{reason} (host {hostName})", address);
        await db.SaveChangesAsync(ct);
    }

    /// <summary>
    /// Reads a typed code as its id and secret: upper case, dashes and spaces dropped, O read as 0 and I or L as 1.
    /// Null when it can't be a code.
    /// </summary>
    internal static (string Id, string Secret)? Split(string? code)
    {
        if (code is null || code.Length > 32)
        {
            return null;
        }

        var builder = new StringBuilder(IdLength + SecretLength);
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

        if (builder.Length != IdLength + SecretLength)
        {
            return null;
        }

        var text = builder.ToString();
        return (text[..IdLength], text[IdLength..]);
    }

    /// <summary>
    /// What's stored for a code: <c>id:hash</c>, the public id and the base64url SHA-256 of the secret. (It's kept in
    /// <see cref="PairingCode.CodeHash"/> for now; a separate indexed id column would be cleaner but needs a migration.)
    /// </summary>
    internal static string Stored(string id, string secret) =>
        $"{id}:{Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)))}";

    /// <summary>
    /// The newest code with this id, read fresh from the database and not tracked: ids are only reused once the older
    /// code can't be used, and a tracked copy from an earlier lookup would hide failures or use by other requests.
    /// </summary>
    private static Task<PairingCode?> FindAsync(RiggingDb db, string id, CancellationToken ct) =>
        db.PairingCodes.AsNoTracking()
            .Where(c => c.CodeHash.StartsWith(id + ":")).OrderByDescending(c => c.Id).FirstOrDefaultAsync(ct);

    private static bool SecretMatches(string stored, string secret)
    {
        var expected = Encoding.ASCII.GetBytes(stored);
        var actual = Encoding.ASCII.GetBytes(Stored(stored[..IdLength], secret));
        return CryptographicOperations.FixedTimeEquals(expected, actual);
    }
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
