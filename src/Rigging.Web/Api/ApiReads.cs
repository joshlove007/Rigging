using System.Buffers.Text;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Rigging.Contracts;
using Rigging.Web.Agents;
using Rigging.Web.Data;
using Rigging.Web.Status;

namespace Rigging.Web.Api;

/// <summary>One page of a list. <see cref="Next"/> is an opaque cursor for the following page, absent on the last.</summary>
public sealed record Page<T>(IReadOnlyList<T> Items, string? Next);

/// <param name="Facts">What the agent last said about its host, when it has reported.</param>
public sealed record HostView(
    string Id,
    string Name,
    string Fingerprint,
    DateTimeOffset PairedAt,
    DateTimeOffset? LastSeenAt,
    string? AgentVersion,
    bool Connected,
    HostFacts? Facts);

public sealed record InventoryView(string HostId, string HostName, DateTimeOffset TakenAt, InventorySnapshot Snapshot);

public sealed record AuditView(long Id, DateTimeOffset At, string Actor, string Action, string? Details, string? Address);

/// <summary>Either a value or an <see cref="ApiError"/>.</summary>
internal readonly record struct ApiResult<T>(T? Value, ApiError? Error)
{
    public static implicit operator ApiResult<T>(T value) => new(value, null);

    public static implicit operator ApiResult<T>(ApiError error) => new(default, error);
}

/// <summary>
/// Every read the API and the MCP tools offer, in one place, so both answer the same. Lists are ordered by a stable key
/// and paged with an opaque cursor (base64url of that key).
/// </summary>
internal sealed class ApiReads(RiggingDb db, Hosts hosts, IAppStatusSource statuses, TimeProvider time)
{
    public const int DefaultLimit = 100;
    public const int MaxLimit = 500;

    public async Task<ApiResult<Page<HostView>>> HostsAsync(string? limit, string? cursor, CancellationToken ct)
    {
        if (Limit(limit) is not { } take)
        {
            return ApiError.BadLimit;
        }

        var after = cursor is null ? null : Decode(cursor, "h");
        if (cursor is not null && after is null)
        {
            return ApiError.BadCursor;
        }

        var all = (await hosts.ListAsync(db, ct)).OrderBy(h => h.Id, StringComparer.Ordinal).ToList();
        var page = all.Where(h => after is null || string.CompareOrdinal(h.Id, after) > 0).Take(take + 1).ToList();
        var facts = await FactsAsync([.. page.Select(h => h.Id)], ct);
        var items = page.Take(take).Select(h => View(h, facts.GetValueOrDefault(h.Id))).ToList();
        return new Page<HostView>(items, page.Count > take ? Encode("h", items[^1].Id) : null);
    }

    public async Task<ApiResult<HostView>> HostAsync(string hostId, CancellationToken ct)
    {
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return ApiError.HostNotFound;
        }

        return View(host, (await FactsAsync([hostId], ct)).GetValueOrDefault(hostId));
    }

    public async Task<ApiResult<InventoryView>> InventoryAsync(string hostId, CancellationToken ct)
    {
        if (await hosts.GetAsync(db, hostId, ct) is not { } host)
        {
            return ApiError.HostNotFound;
        }

        var record = await db.Inventories.AsNoTracking().FirstOrDefaultAsync(i => i.HostId == hostId, ct);
        var snapshot = record is null ? null : Parse<InventorySnapshot>(record.SnapshotJson);
        return snapshot is null ? ApiError.InventoryNotFound : new InventoryView(hostId, host.Name, record!.TakenAt, snapshot);
    }

    public async Task<ApiResult<Page<AppStatus>>> AppsAsync(string? limit, string? cursor, CancellationToken ct)
    {
        if (Limit(limit) is not { } take)
        {
            return ApiError.BadLimit;
        }

        var after = cursor is null ? null : Decode(cursor, "a");
        if (cursor is not null && after is null)
        {
            return ApiError.BadCursor;
        }

        var apps = (await statuses.GetAsync(ct)).Apps.Select(r => r.Status)
            .Select(a => (Key: AppKey(a), App: a))
            .Where(a => after is null || string.CompareOrdinal(a.Key, after) > 0)
            .OrderBy(a => a.Key, StringComparer.Ordinal)
            .Take(take + 1)
            .ToList();
        var items = apps.Take(take).Select(a => a.App).ToList();
        return new Page<AppStatus>(items, apps.Count > take ? Encode("a", AppKey(items[^1])) : null);
    }

    public async Task<ApiResult<AppStatus>> AppAsync(string hostId, string appId, CancellationToken ct)
    {
        var app = (await statuses.GetAsync(ct)).Apps.Select(r => r.Status)
            .FirstOrDefault(a => string.Equals(a.HostId, hostId, StringComparison.Ordinal) && string.Equals(a.AppId, appId, StringComparison.Ordinal));
        return app is null ? ApiError.AppNotFound : app;
    }

    /// <summary>Audit entries, newest first, from <paramref name="since"/> (a time or a duration back from now) on.</summary>
    public async Task<ApiResult<Page<AuditView>>> AuditAsync(string? since, string? limit, string? cursor, CancellationToken ct)
    {
        if (Limit(limit) is not { } take)
        {
            return ApiError.BadLimit;
        }

        DateTimeOffset? from = null;
        if (since is not null)
        {
            from = Since(since, time.GetUtcNow());
            if (from is null)
            {
                return ApiError.BadSince;
            }
        }

        long? before = null;
        if (cursor is not null)
        {
            if (!long.TryParse(Decode(cursor, "u"), NumberStyles.None, CultureInfo.InvariantCulture, out var id))
            {
                return ApiError.BadCursor;
            }

            before = id;
        }

        var query = db.Audit.AsNoTracking();
        if (from is { } f)
        {
            query = query.Where(a => a.At >= f);
        }

        if (before is { } b)
        {
            query = query.Where(a => a.Id < b);
        }

        var rows = await query.OrderByDescending(a => a.Id).Take(take + 1).ToListAsync(ct);
        var items = rows.Take(take).Select(a => new AuditView(a.Id, a.At, a.Actor, a.Action, a.Details, a.Address)).ToList();
        return new Page<AuditView>(items,
            rows.Count > take ? Encode("u", items[^1].Id.ToString(CultureInfo.InvariantCulture)) : null);
    }

    /// <summary>An ISO 8601 time, or a duration back from <paramref name="now"/>: <c>45s</c>, <c>30m</c>, <c>1h</c>, <c>7d</c>.</summary>
    internal static DateTimeOffset? Since(string text, DateTimeOffset now)
    {
        text = text.Trim();
        if (text.Length is >= 2 and <= 8 &&
            int.TryParse(text.AsSpan(0, text.Length - 1), NumberStyles.None, CultureInfo.InvariantCulture, out var amount))
        {
            TimeSpan? back = text[^1] switch
            {
                's' => TimeSpan.FromSeconds(amount),
                'm' => TimeSpan.FromMinutes(amount),
                'h' => TimeSpan.FromHours(amount),
                'd' => TimeSpan.FromDays(amount),
                _ => null,
            };
            return back is { } b && b <= TimeSpan.FromDays(3650) ? now - b : null;
        }

        return DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) ? at : null;
    }

    private static int? Limit(string? text)
    {
        if (text is null)
        {
            return DefaultLimit;
        }

        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var limit) && limit is >= 1 and <= MaxLimit
            ? limit
            : null;
    }

    private static string AppKey(AppStatus app) => app.HostId + "\n" + app.AppId;

    private static string Encode(string kind, string key) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(kind + ":" + key));

    private static string? Decode(string cursor, string kind)
    {
        if (cursor.Length is 0 or > 1024 || !Base64Url.IsValid(cursor))
        {
            return null;
        }

        var text = Encoding.UTF8.GetString(Base64Url.DecodeFromChars(cursor));
        return text.StartsWith(kind + ":", StringComparison.Ordinal) ? text[(kind.Length + 1)..] : null;
    }

    private async Task<Dictionary<string, HostFacts?>> FactsAsync(IReadOnlyList<string> hostIds, CancellationToken ct)
    {
        var rows = await db.Inventories.AsNoTracking()
            .Where(i => hostIds.Contains(i.HostId))
            .Select(i => new { i.HostId, i.HostFactsJson })
            .ToListAsync(ct);
        return rows.ToDictionary(r => r.HostId, r => r.HostFactsJson is null ? null : Parse<HostFacts>(r.HostFactsJson), StringComparer.Ordinal);
    }

    private static T? Parse<T>(string json) where T : class
    {
        try
        {
            return JsonSerializer.Deserialize<T>(json, RiggingJson.Options);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static HostView View(HostSummary h, HostFacts? facts) =>
        new(h.Id, h.Name, h.Fingerprint, h.PairedAt, h.LastSeenAt, h.AgentVersion, h.Connected, facts);
}
