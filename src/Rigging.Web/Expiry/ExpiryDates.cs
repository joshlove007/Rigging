using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Audit;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Expiry;

/// <summary>
/// A date an admin set by hand for something whose expiry Rigging can't know (an API key, a token), with what the item
/// was called then, so it still shows when its source can't be read. Metadata only.
/// </summary>
public sealed record ManualDate(DateOnly Date, ExpiryDateKind Kind, string Name, string ItemKind, IReadOnlyList<string> UsedBy)
{
    /// <summary>The end of that day, UTC: "expires on 13 Jan" still works on 13 Jan.</summary>
    public DateTimeOffset At => EndOf(Date);

    public static DateTimeOffset EndOf(DateOnly date) =>
        new(date.ToDateTime(new TimeOnly(23, 59, 59), DateTimeKind.Utc));
}

/// <summary>Stored as settings, <c>expiry:date:&lt;item key&gt;</c>, so it needs no schema of its own.</summary>
public static class ExpiryDates
{
    public const string Prefix = "expiry:date:";

    /// <summary>The earliest and latest dates that can be set.</summary>
    public static readonly DateOnly Earliest = new(2000, 1, 1);
    public static readonly DateOnly Latest = new(2100, 12, 31);

    public static async Task<IReadOnlyDictionary<string, ManualDate>> GetAllAsync(RiggingDb db, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var rows = await db.Settings.AsNoTracking().Where(s => s.Key.StartsWith(Prefix)).Select(s => new { s.Key, s.Value }).ToListAsync(ct);
        var dates = new Dictionary<string, ManualDate>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            if (Read(row.Value) is { } date)
            {
                dates[row.Key[Prefix.Length..]] = date;
            }
        }

        return dates;
    }

    /// <summary>Sets the date for <paramref name="item"/> and audits it.</summary>
    public static Task SetAsync(
        RiggingDb db, ExpiryItem item, DateOnly date, ExpiryDateKind kind, string actor, string? address, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(item);
        if (date < Earliest || date > Latest)
        {
            throw new ArgumentOutOfRangeException(nameof(date), "Choose a date between 2000 and 2100.");
        }

        var value = JsonSerializer.Serialize(new ManualDate(date, kind, item.Name, item.Kind, [.. item.UsedBy.Select(u => u.Text)]));
        var what = kind == ExpiryDateKind.RotateBy ? "rotate by" : "expires on";
        return HomePortSettings.WriteAsync(db, Prefix + item.Key, setting => setting.Value = value, actor, address,
            "expiry.date.set", $"{item.Kind} {item.Name}: {what} {date:yyyy-MM-dd}", ct);
    }

    /// <summary>Removes the date set by hand, if any, and audits it.</summary>
    public static async Task<bool> ClearAsync(RiggingDb db, ExpiryItem item, string actor, string? address, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(item);
        await using var transaction = await db.Database.BeginTransactionAsync(ct);
        var setting = await db.Settings.AsTracking().FirstOrDefaultAsync(s => s.Key == Prefix + item.Key, ct);
        if (setting is null)
        {
            return false;
        }

        db.Settings.Remove(setting);
        AuditLog.Add(db, actor, "expiry.date.cleared", $"{item.Kind} {item.Name}", address);
        await db.SaveChangesAsync(ct);
        await transaction.CommitAsync(ct);
        return true;
    }

    // A hand-edited or damaged row is ignored rather than trusted.
    private static ManualDate? Read(string? value)
    {
        if (value is null)
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<ManualDate>(value) is { Name: not null, ItemKind: not null, UsedBy: not null } date
                && date.Date >= Earliest && date.Date <= Latest && Enum.IsDefined(date.Kind)
                ? date
                : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
