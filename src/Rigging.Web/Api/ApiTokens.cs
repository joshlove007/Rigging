using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Auth;
using Rigging.Web.Data;

namespace Rigging.Web.Api;

/// <summary>A token as the Settings page lists it: never the token itself, only its prefix.</summary>
public sealed record ApiTokenSummary(
    int Id,
    string Name,
    string Prefix,
    IReadOnlyList<string> Scopes,
    DateTimeOffset CreatedAt,
    DateTimeOffset ExpiresAt,
    DateTimeOffset? LastUsedAt,
    string? LastUsedAddress,
    DateTimeOffset? RevokedAt,
    IReadOnlyList<string> AllowedNetworks)
{
    public bool IsActive(DateTimeOffset now) => RevokedAt is null && ExpiresAt > now;
}

/// <summary>A token that checked out, and the admin it acts for.</summary>
internal sealed record ValidToken(ApiToken Token, Admin Admin);

/// <summary>
/// Makes, lists, revokes and checks API tokens (design §10). A token is <c>rg_</c> plus 32 random bytes in base64url.
/// Only its SHA-256 and its first 8 characters are stored, and neither the token nor its hash ever goes in a log line
/// or the audit trail, only the prefix.
/// </summary>
internal static class ApiTokens
{
    public const string TokenPrefix = "rg_";
    public const int PrefixLength = 8;
    public const int TokenLength = 46;
    public const int NameMaxLength = 80;
    public const int DefaultDays = 7;
    public const int MaxDays = 90;
    public const string ReadScope = "read";
    public const string NameRule = "Give the token a name of up to 80 characters, like \"Claude Code on my laptop\".";

    public static string Hash(string token) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    /// <summary>
    /// Makes a <c>read</c> token for <paramref name="adminId"/>, audits <c>apitoken.create</c> and returns the token,
    /// which can't be seen again. <paramref name="allowedNetworks"/> is what someone typed for the address limit
    /// (<see cref="TokenNetworks.Parse"/>); empty for none. Throws <see cref="ArgumentException"/> for a name, lifetime
    /// or address limit that isn't allowed.
    /// </summary>
    public static async Task<(string Token, ApiTokenSummary Summary)> CreateAsync(
        RiggingDb db, int adminId, string actor, string? address, string? name, int days, string? allowedNetworks, TimeProvider time,
        CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        var cleanName = CleanName(name) ?? throw new ArgumentException(NameRule, nameof(name));
        var networks = TokenNetworks.Format(TokenNetworks.Parse(allowedNetworks));
        if (days is < 1 or > MaxDays)
        {
            throw new ArgumentOutOfRangeException(nameof(days), $"A token lasts from 1 to {MaxDays} days.");
        }

        var token = TokenPrefix + Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var now = time.GetUtcNow();
        var row = new ApiToken
        {
            Name = cleanName,
            Prefix = token[..PrefixLength],
            Hash = Hash(token),
            Scopes = ReadScope,
            CreatedByAdminId = adminId,
            CreatedAt = now,
            ExpiresAt = now.AddDays(days),
            AllowedNetworks = networks,
        };
        db.ApiTokens.Add(row);
        AuditLog.Add(db, actor, "apitoken.create", string.Create(CultureInfo.InvariantCulture,
            $"'{cleanName}' ({row.Prefix}), scopes {row.Scopes}, expires {row.ExpiresAt.UtcDateTime:yyyy-MM-dd HH:mm} UTC, from {networks ?? "anywhere"}"),
            address);
        await db.SaveChangesAsync(ct);
        return (token, ToSummary(row));
    }

    /// <summary>
    /// For the Settings page: <see cref="CreateAsync"/> as <paramref name="user"/>, but only while that sign-in is still
    /// live in the database (<see cref="LiveSession"/>). A live page keeps the user it started with, so without this an
    /// open page could still make a token after "Sign out everywhere". Null when the session has ended; nothing is
    /// written then.
    /// </summary>
    public static async Task<(string Token, ApiTokenSummary Summary)?> CreateForSessionAsync(
        RiggingDb db, ClaimsPrincipal user, string? address, string? name, int days, string? allowedNetworks, TimeProvider time,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (await LiveSession.ActorAsync(db, user, ct) is not { } actor || user.AdminId() is not { } adminId)
        {
            return null;
        }

        return await CreateAsync(db, adminId, actor, address, name, days, allowedNetworks, time, ct);
    }

    /// <summary>
    /// For the Settings page: <see cref="RevokeAsync"/> as <paramref name="user"/>, only while that sign-in is still live.
    /// Null when the session has ended (nothing is written); otherwise whether a token was revoked.
    /// </summary>
    public static async Task<bool?> RevokeForSessionAsync(
        RiggingDb db, ClaimsPrincipal user, string? address, int tokenId, TimeProvider time, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(user);
        return await LiveSession.ActorAsync(db, user, ct) is { } actor
            ? await RevokeAsync(db, tokenId, actor, address, time, ct)
            : null;
    }

    /// <summary>The trimmed name, or null when it's empty, too long, or has control or invisible formatting characters.</summary>
    public static string? CleanName(string? name)
    {
        var trimmed = name?.Trim();
        return trimmed is { Length: > 0 and <= NameMaxLength } && !trimmed.Any(IsHidden) ? trimmed : null;
    }

    // Bidi overrides and zero-width characters could make a name read differently from what it is.
    private static bool IsHidden(char c) =>
        char.IsControl(c) || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.Format;

    /// <summary>Every token, newest first, including revoked and expired ones.</summary>
    public static async Task<IReadOnlyList<ApiTokenSummary>> ListAsync(RiggingDb db, CancellationToken ct)
    {
        var rows = await db.ApiTokens.AsNoTracking().OrderByDescending(t => t.Id).ToListAsync(ct);
        return [.. rows.Select(ToSummary)];
    }

    /// <summary>Revokes a token and audits <c>apitoken.revoke</c>. False when it's unknown or already revoked.</summary>
    public static async Task<bool> RevokeAsync(
        RiggingDb db, int tokenId, string actor, string? address, TimeProvider time, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        var row = await db.ApiTokens.FirstOrDefaultAsync(t => t.Id == tokenId && t.RevokedAt == null, ct);
        if (row is null)
        {
            return false;
        }

        row.RevokedAt = time.GetUtcNow();
        AuditLog.Add(db, actor, "apitoken.revoke", $"'{row.Name}' ({row.Prefix})", address);
        await db.SaveChangesAsync(ct);
        return true;
    }

    /// <summary>
    /// The token's row and admin when <paramref name="token"/> is a live token of an admin who may act now
    /// (<see cref="AdminAccess"/>: enabled, active and, if external, inside its authorization deadline), used from an
    /// address its limit allows (<paramref name="client"/>, the real client after trusted proxies); otherwise null and a
    /// reason code. A token with an address limit needs a verified client address. A local (break-glass) admin's token
    /// without its own limit works only from <c>LocalNetworks</c>. Rows are found by prefix, and every candidate's hash is
    /// compared in constant time. The prefix is returned only when it belongs to a stored token, so a log line never holds
    /// part of a stranger's secret.
    /// </summary>
    public static async Task<(ValidToken? Valid, string Reason, string? Prefix)> ValidateAsync(
        RiggingDb db, string? token, IPAddress? client, bool clientVerified, SignInSettings settings, DateTimeOffset now, CancellationToken ct)
    {
        if (token is not { Length: TokenLength } || !token.StartsWith(TokenPrefix, StringComparison.Ordinal) ||
            !Base64Url.IsValid(token.AsSpan(TokenPrefix.Length)))
        {
            return (null, "malformed", null);
        }

        var prefix = token[..PrefixLength];
        var candidates = await db.ApiTokens.AsNoTracking().Where(t => t.Prefix == prefix).ToListAsync(ct);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        ApiToken? match = null;
        foreach (var candidate in candidates)
        {
            if (CryptographicOperations.FixedTimeEquals(Base64Url.DecodeFromChars(candidate.Hash), hash))
            {
                match = candidate;
            }
        }

        if (match is null)
        {
            return (null, "unknown", null);
        }

        if (match.RevokedAt is not null)
        {
            return (null, "revoked", prefix);
        }

        if (match.ExpiresAt <= now)
        {
            return (null, "expired", prefix);
        }

        var admin = await db.Admins.AsNoTracking().FirstOrDefaultAsync(a => a.Id == match.CreatedByAdminId, ct);
        if (admin is null || admin.Disabled)
        {
            return (null, "admin-disabled", prefix);
        }

        var external = await db.AdminLinks.AnyAsync(l => l.AdminId == admin.Id, ct);
        if (!AdminAccess.IsAuthorized(admin, external, now))
        {
            return (null, "admin-not-authorized", prefix);
        }

        if (TokenNetworks.Read(match.AllowedNetworks) is { } networks)
        {
            return clientVerified && TokenNetworks.Allows(networks, client)
                ? (new ValidToken(match, admin), "ok", prefix)
                : (null, "address-not-allowed", prefix);
        }

        return external || settings.LocalNetworks is null || (clientVerified && LocalAccess.Contains(settings.LocalNetworks, client))
            ? (new ValidToken(match, admin), "ok", prefix)
            : (null, "outside-local-networks", prefix);
    }

    /// <summary>Notes when and from where a token was last used, at most once a minute per token.</summary>
    public static Task TouchAsync(RiggingDb db, ApiToken token, string? address, DateTimeOffset now, CancellationToken ct)
    {
        if (token.LastUsedAt is { } last && now - last < TimeSpan.FromMinutes(1) && token.LastUsedAddress == address)
        {
            return Task.CompletedTask;
        }

        return db.ApiTokens.Where(t => t.Id == token.Id).ExecuteUpdateAsync(
            s => s.SetProperty(t => t.LastUsedAt, now).SetProperty(t => t.LastUsedAddress, address), ct);
    }

    public static IReadOnlyList<string> ScopeList(string scopes) => scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    private static ApiTokenSummary ToSummary(ApiToken t) =>
        new(t.Id, t.Name, t.Prefix, ScopeList(t.Scopes), t.CreatedAt, t.ExpiresAt, t.LastUsedAt, t.LastUsedAddress, t.RevokedAt,
            t.AllowedNetworks?.Split(' ', StringSplitOptions.RemoveEmptyEntries) ?? []);
}
