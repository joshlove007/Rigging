using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Data;

namespace Rigging.Web.Auth;

/// <summary>
/// The emergency switch for external sign-in (<c>admin sso off</c> / <c>on</c>) and its generation counter, kept as
/// settings. Every external sign-in attempt records the generation it started under; an attempt that finishes after the
/// switch moved (either way) is refused, even a first sign-in that has no admin row to carry a deadline.
/// </summary>
internal static class SsoSwitch
{
    public const string OffKey = "signin.sso-off";
    public const string GenerationKey = "signin.sso-generation";

    public sealed record State(bool Off, long Generation);

    public static async Task<State> ReadAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key == OffKey || s.Key == GenerationKey).ToListAsync(ct);
        var off = rows.FirstOrDefault(s => s.Key == OffKey)?.Value == "true";
        var generation = long.TryParse(rows.FirstOrDefault(s => s.Key == GenerationKey)?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var g) ? g : 0;
        return new State(off, generation);
    }

    /// <summary>Turns the switch and moves the generation on; the caller saves, in its transaction.</summary>
    public static async Task<State> SetAsync(RiggingDb db, bool off, DateTimeOffset now, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var current = await ReadAsync(db, ct);
        var next = new State(off, current.Generation + 1);
        await UpsertAsync(db, OffKey, off ? "true" : "false", now, ct);
        await UpsertAsync(db, GenerationKey, next.Generation.ToString(CultureInfo.InvariantCulture), now, ct);
        return next;
    }

    private static async Task UpsertAsync(RiggingDb db, string key, string value, DateTimeOffset now, CancellationToken ct)
    {
        if (await db.Settings.FindAsync([key], ct) is { } row)
        {
            row.Value = value;
            row.UpdatedAt = now;
        }
        else
        {
            db.Settings.Add(new Setting { Key = key, Value = value, UpdatedAt = now });
        }
    }
}
