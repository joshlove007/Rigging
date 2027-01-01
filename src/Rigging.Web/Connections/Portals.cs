using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Connections;

/// <summary>A portal (HomePort) Rigging reads and wires. The token is write-only.</summary>
public sealed record Portal(string Id, string Name, Uri? Url, string? Token, bool TokenSet)
{
    public override string ToString() => $"Portal {{ {Id} {Url} }}";
}

/// <summary>
/// The portals. The first one is the HomePort of <see cref="HomePortSettings"/>; others are settings
/// <c>portal:&lt;id&gt;</c> with the token encrypted.
/// </summary>
public static class Portals
{
    public const string DefaultId = ProviderCatalog.HomePort;
    private const string Prefix = "portal:";
    private const string Purpose = "Rigging.Settings.PortalToken";

    private sealed record Saved(string Name, string? Url);

    public static async Task<IReadOnlyList<Portal>> ListAsync(RiggingDb db, IDataProtectionProvider protection, CancellationToken ct)
    {
        var portals = new List<Portal>();
        var first = await HomePortSettings.GetAsync(db, protection, ct);
        var tokenSet = await HomePortSettings.HasTokenAsync(db, ct);
        if (first.Url is not null || tokenSet)
        {
            portals.Add(new(DefaultId, "HomePort", first.Url, first.Token, tokenSet));
        }

        var others = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix)).OrderBy(s => s.Key).ToListAsync(ct);
        portals.AddRange(others.Select(s => Read(s, protection)).OfType<Portal>());
        return portals;
    }

    public static async Task<Portal?> GetAsync(RiggingDb db, IDataProtectionProvider protection, string id, CancellationToken ct) =>
        (await ListAsync(db, protection, ct)).FirstOrDefault(p => p.Id == id);

    public static string NewId() => $"homeport-{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(3))}";

    /// <summary>
    /// Saves a portal other than the first. A null token keeps the saved one; false, saving nothing, when that would move
    /// it to another address.
    /// </summary>
    internal static async Task<bool> SaveAsync(
        RiggingDb db, IDataProtectionProvider protection, string id, string name, Uri url, string? token, bool clearToken,
        string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        var protectedToken = string.IsNullOrWhiteSpace(token) ? null : Protector(protection, id).Protect(token.Trim());
        var kept = "";
        try
        {
            await HomePortSettings.WriteAsync(db, Prefix + id, setting =>
            {
                // Checked inside the write, against what's saved now, not what the caller read.
                if (protectedToken is null && !clearToken && setting.ProtectedValue is { Length: > 0 }
                    && Read(setting, protection)?.Url?.GetLeftPart(UriPartial.Authority) != url.GetLeftPart(UriPartial.Authority))
                {
                    throw new TokenAddressChanged();
                }

                kept = setting.Value is not null && Read(setting, protection)?.Url?.AbsoluteUri == url.AbsoluteUri ? ", address kept" : "";
                setting.Value = JsonSerializer.Serialize(new Saved(name, url.AbsoluteUri), RiggingJson.Options);
                setting.ProtectedValue = protectedToken ?? (clearToken ? null : setting.ProtectedValue);
            }, actor, address, "settings.portal",
                () => $"{name} at {url.GetLeftPart(UriPartial.Authority)}{kept}{(protectedToken is not null ? ", token replaced" : clearToken ? ", token removed" : "")}", ct);
            return true;
        }
        catch (TokenAddressChanged)
        {
            db.ChangeTracker.Clear();
            return false;
        }
    }

    private sealed class TokenAddressChanged : Exception;

    internal static async Task<bool> DeleteAsync(RiggingDb db, string id, string actor, string? address, CancellationToken ct)
    {
        Rigging.Web.Framing.FramedSubmit.Demand();
        var key = Prefix + id;
        if (await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == key, ct) is not { } setting)
        {
            return false;
        }

        db.Settings.Remove(setting);
        AuditLog.Add(db, actor, "settings.portal.removed", id, address);
        await db.SaveChangesAsync(ct);
        return true;
    }

    private static IDataProtector Protector(IDataProtectionProvider protection, string id) => protection.CreateProtector(Purpose, id);

    private static Portal? Read(Setting setting, IDataProtectionProvider protection)
    {
        var id = setting.Key[Prefix.Length..];
        Saved? saved;
        try
        {
            saved = setting.Value is null ? null : JsonSerializer.Deserialize<Saved>(setting.Value, RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }

        if (saved is null)
        {
            return null;
        }

        string? token = null;
        if (setting.ProtectedValue is { Length: > 0 } stored)
        {
            try
            {
                token = Protector(protection, id).Unprotect(stored);
            }
            catch (CryptographicException)
            {
                // Keys lost: the token has to be entered again.
            }
        }

        return new(id, saved.Name, HomePortSettings.TryParseUrl(saved.Url, out var url) ? url : null, token,
            setting.ProtectedValue is { Length: > 0 });
    }
}
