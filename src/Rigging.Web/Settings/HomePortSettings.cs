using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;

namespace Rigging.Web.Settings;

/// <summary>
/// How to reach HomePort: its URL and the API token Rigging uses there. The token is write-only: it's stored encrypted
/// with Data Protection (<see cref="Setting.ProtectedValue"/>), and the UI only ever says whether one is set.
/// </summary>
public sealed record HomePortConnection(Uri? Url, string? Token)
{
    public bool IsConfigured => Url is not null && Token is not null;

    // A record would print the token; never let it reach a log line.
    public override string ToString() => $"HomePortConnection {{ Url = {Url}, Token = {(Token is null ? "not set" : "set")} }}";
}

public static class HomePortSettings
{
    public const string UrlKey = "homeport.url";
    public const string TokenKey = "homeport.token";
    private const string Purpose = "Rigging.Settings.HomePortToken";

    /// <summary>The URL and token, decrypted. The token is null when it isn't set or can't be decrypted any more.</summary>
    public static async Task<HomePortConnection> GetAsync(RiggingDb db, IDataProtectionProvider protection, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(protection);
        var url = await db.Settings.FindAsync([UrlKey], cancellationToken);
        var token = await db.Settings.FindAsync([TokenKey], cancellationToken);
        string? plain = null;
        if (token?.ProtectedValue is { Length: > 0 } stored)
        {
            try
            {
                plain = protection.CreateProtector(Purpose).Unprotect(stored);
            }
            catch (CryptographicException)
            {
                // The Data Protection keys were lost or replaced: the token has to be entered again.
            }
        }

        return new HomePortConnection(TryParseUrl(url?.Value, out var uri) ? uri : null, plain);
    }

    public static async Task<string?> GetUrlTextAsync(RiggingDb db, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        return (await db.Settings.FindAsync([UrlKey], cancellationToken))?.Value;
    }

    /// <summary>Whether a token is stored, without decrypting it.</summary>
    public static async Task<bool> HasTokenAsync(RiggingDb db, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(db);
        return (await db.Settings.FindAsync([TokenKey], cancellationToken))?.ProtectedValue is { Length: > 0 };
    }

    /// <summary>An absolute http(s) URL without a query, user name or fragment.</summary>
    public static bool TryParseUrl(string? text, out Uri? url)
    {
        url = Uri.TryCreate(text?.Trim(), UriKind.Absolute, out var uri) &&
              (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp) &&
              uri.Query.Length == 0 && uri.Fragment.Length == 0 && uri.UserInfo.Length == 0
            ? uri
            : null;
        return url is not null;
    }

    /// <summary>
    /// Saves the URL (null clears it) and audits the change, from <paramref name="address"/> when known. Throws for a URL
    /// <see cref="TryParseUrl"/> refuses.
    /// </summary>
    public static async Task SetUrlAsync(
        RiggingDb db, string? url, string actor, string? address, CancellationToken cancellationToken = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        Uri? parsed = null;
        if (!string.IsNullOrWhiteSpace(url) && !TryParseUrl(url, out parsed))
        {
            throw new ArgumentException("Not an http(s) address.", nameof(url));
        }

        await WriteAsync(db, UrlKey, setting => setting.Value = parsed?.AbsoluteUri,
            actor, address, "settings.homeport.url", parsed is null ? "cleared" : $"set to {parsed.AbsoluteUri}", cancellationToken);
    }

    /// <summary>Replaces the token (null or blank removes it) and audits that it changed, never its value.</summary>
    public static async Task SetTokenAsync(
        RiggingDb db, IDataProtectionProvider protection, string? token, string actor, string? address,
        CancellationToken cancellationToken = default)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(protection);
        var clear = string.IsNullOrWhiteSpace(token);
        var protectedValue = clear ? null : protection.CreateProtector(Purpose).Protect(token!.Trim());
        await WriteAsync(db, TokenKey, setting =>
        {
            setting.ProtectedValue = protectedValue;
            setting.Value = null;
        }, actor, address, "settings.homeport.token", clear ? "removed" : "replaced", cancellationToken);
    }

    /// <summary>
    /// Looks the setting up, changes it and audits the change in one write transaction (SQLite's BEGIN IMMEDIATE), so two
    /// first saves of the same key, from two tabs, run one after the other instead of both inserting it.
    /// </summary>
    internal static Task WriteAsync(
        RiggingDb db, string key, Action<Setting> change, string actor, string? address, string action, string details,
        CancellationToken cancellationToken) =>
        WriteAsync(db, key, change, actor, address, action, () => details, cancellationToken);

    /// <summary>As above, with the audit's detail put together after the change, which may have looked at what was there.</summary>
    internal static async Task WriteAsync(
        RiggingDb db, string key, Action<Setting> change, string actor, string? address, string action, Func<string> details,
        CancellationToken cancellationToken)
    {
        // On SQLite this is BEGIN IMMEDIATE: the write lock is taken now, before the read, so a second writer waits here.
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);
        // Read inside the transaction, not from what this context may have cached before it.
        var setting = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, cancellationToken);
        if (setting is null)
        {
            setting = new Setting { Key = key };
            db.Settings.Add(setting);
        }

        change(setting);
        setting.UpdatedAt = DateTimeOffset.UtcNow;
        AuditLog.Add(db, actor, action, details(), address);
        await db.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
    }
}
