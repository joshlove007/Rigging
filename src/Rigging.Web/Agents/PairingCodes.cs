using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;

namespace Rigging.Web.Agents;

/// <summary>A pairing code the admin just made. The code is shown once and never stored.</summary>
/// <param name="Code">For example <c>7KQ2-K7QX-M2PD</c>: a public id, then the secret.</param>
/// <param name="Url">The address the command gives the agent.</param>
/// <param name="Command">
/// The command for a Linux or NAS host (<see cref="PairingCommands"/>); null when <paramref name="Url"/> is a loopback
/// address, which no agent container could use.
/// </param>
/// <param name="RePairsHostId">Set when the code re-pairs the existing host with that name, replacing its key.</param>
public sealed record NewPairingCode(string Code, string Url, string? Command, DateTimeOffset ExpiresAt, string? RePairsHostId);

/// <summary>
/// One-time pairing codes (docs/design.md §4.1), valid 10 minutes and single use. A code is a public id (4 characters
/// of Crockford base32, 20 bits) and a secret (8 characters, 40 bits), both from the system RNG, shown as
/// <c>ID-SECR-ETXX</c>. Only the id (in its own column, unique among unused codes) and a SHA-256 of the secret are stored. A submission is matched by its id and the
/// secret compared in constant time; a wrong secret counts against that code only, which is burned after
/// <see cref="MaxFailedAttempts"/>. A submission with an unknown id burns nothing, so junk can't use up live codes;
/// the pair endpoint's per-address rate limit covers those.
/// </summary>
public sealed partial class PairingCodes(TimeProvider time, IOptions<AgentOptions> options, Hosting.PublicUrl? riggingUrl = null)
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
    private const int MaxIdAttempts = 8;

    /// <summary>
    /// The address agents are told to use: the one saved on Settings › Address and framing, else
    /// <c>Rigging:Agents:PublicUrl</c>, else Rigging's public address in effect. Null when none is known.
    /// </summary>
    public static Uri? AgentUrl(AgentOptions options, Hosting.PublicUrl? riggingUrl) =>
        riggingUrl?.SavedForAgents
        ?? (options?.PublicUrl is { Length: > 0 } configured ? new Uri(configured, UriKind.Absolute) : riggingUrl?.Base);

    /// <summary>Picks a public id. Replaceable so tests can force a clash.</summary>
    internal Func<string> NewPublicId { get; set; } = () => RandomNumberGenerator.GetString(Alphabet, IdLength);

    /// <summary>Makes a code for <paramref name="hostName"/>, using <c>Rigging:PublicUrl</c> in the command.</summary>
    /// <exception cref="ArgumentException">The host name isn't valid.</exception>
    /// <exception cref="InvalidOperationException">No public URL is configured.</exception>
    public Task<NewPairingCode> CreateAsync(RiggingDb db, int adminId, string hostName, CancellationToken ct) =>
        CreateAsync(db, adminId, hostName, null, null, ct);

    /// <summary>
    /// Makes a code for <paramref name="hostName"/>. When an active host already has that name, the code re-pairs it.
    /// <paramref name="publicUrl"/> overrides the configured URL in the command. The audit entry carries
    /// <paramref name="address"/>, the admin's client address, when known.
    /// </summary>
    /// <exception cref="ArgumentException">The host name or URL isn't valid.</exception>
    /// <exception cref="InvalidOperationException">No public URL is given or configured.</exception>
    public async Task<NewPairingCode> CreateAsync(
        RiggingDb db, int adminId, string hostName, Uri? publicUrl, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        hostName = hostName?.Trim() ?? "";
        if (!HostNamePattern().IsMatch(hostName))
        {
            throw new ArgumentException(
                "A host name is 1 to 64 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit.",
                nameof(hostName));
        }

        var url = CommandUrl(publicUrl ?? AgentUrl(options.Value, riggingUrl)
            ?? throw new InvalidOperationException("Set Rigging:PublicUrl to the address agents use to reach Rigging."));

        var existing = await db.Hosts.Where(h => h.Name == hostName && !h.Removed).Select(h => h.Id).FirstOrDefaultAsync(ct);
        var now = time.GetUtcNow();

        // Ids of codes left unused a day past expiry are freed, so they don't use up the id space.
        var stale = now - TimeSpan.FromDays(1);
        await db.PairingCodes.Where(c => c.PublicId != null && c.UsedAt == null && c.ExpiresAt < stale)
            .ExecuteUpdateAsync(s => s.SetProperty(c => c.PublicId, (string?)null), ct);

        // The unique index on unused codes' ids decides: a clash (the same id picked twice, even at the same moment)
        // fails the insert, and a fresh id is tried.
        string? id = null, secret = null;
        for (var attempt = 0; attempt < MaxIdAttempts && id is null; attempt++)
        {
            var candidate = new PairingCode
            {
                PublicId = NewPublicId(),
                CodeHash = SecretHash(secret = RandomNumberGenerator.GetString(Alphabet, SecretLength)),
                HostName = hostName,
                HostId = existing,
                CreatedByAdminId = adminId,
                CreatedAt = now,
                ExpiresAt = now + Lifetime,
            };
            db.PairingCodes.Add(candidate);
            try
            {
                await db.SaveChangesAsync(ct);
                id = candidate.PublicId;
            }
            catch (DbUpdateException ex) when (ex.InnerException is SqliteException { SqliteErrorCode: 19 })
            {
                db.Entry(candidate).State = EntityState.Detached;
            }
        }

        if (id is null || secret is null)
        {
            throw new InvalidOperationException("Couldn't find a free pairing code id. Try again.");
        }
        var admin = await db.Admins.Where(a => a.Id == adminId).Select(a => a.UserName).FirstOrDefaultAsync(ct);
        AgentAudit.Add(db, time, $"admin {admin ?? adminId.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
            "pairing.created", existing is null ? $"host {hostName}" : $"host {hostName}, re-pairs {existing}", address);
        await db.SaveChangesAsync(ct);

        var display = $"{id}-{secret[..4]}-{secret[4..]}";
        var command = PairingCommands.Linux(options.Value.AgentImage, url, display);
        return new NewPairingCode(display, url, command, now + Lifetime, existing);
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

    /// <summary>What's stored for a code's secret: its base64url SHA-256.</summary>
    internal static string SecretHash(string secret) =>
        Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));

    /// <summary>
    /// The code with this id, read fresh from the database and not tracked (a tracked copy from an earlier lookup
    /// would hide failures or use by other requests): the unused one if there is one, else the newest.
    /// </summary>
    private static Task<PairingCode?> FindAsync(RiggingDb db, string id, CancellationToken ct) =>
        ById(db, id).FirstOrDefaultAsync(ct);

    /// <summary>Codes with this id, the unused one first, then newest first. Served by IX_PairingCodes_PublicId_Lookup.</summary>
    internal static IQueryable<PairingCode> ById(RiggingDb db, string id) =>
        db.PairingCodes.AsNoTracking()
            .Where(c => c.PublicId == id)
            .OrderByDescending(c => c.UsedAt == null).ThenByDescending(c => c.Id);

    private static bool SecretMatches(string stored, string secret) =>
        CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(stored), Encoding.ASCII.GetBytes(SecretHash(secret)));
    internal static string? TryCommandUrl(Uri url)
    {
        try
        {
            return CommandUrl(url);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The URL as it goes in a shell command: http(s), no user info, query or fragment, no shell characters.</summary>
    internal static string CommandUrl(Uri url)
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
