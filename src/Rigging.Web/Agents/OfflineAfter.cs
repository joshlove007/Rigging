using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Rigging.Web.Data;
using Rigging.Web.Settings;

namespace Rigging.Web.Agents;

/// <summary>
/// How long a disconnected host shows as "Reconnecting" before it's "Offline" and needs someone to look. Saved on the
/// Hosts page; <c>Rigging:Agents:ReconnectingFor</c> in Compose is the floor used while nothing is saved (as with
/// Rigging's public address, #120), and one hour when neither is set.
/// </summary>
public sealed class OfflineAfter(IServiceScopeFactory scopes, IOptions<AgentOptions> options)
{
    public const string Key = "hosts.reconnecting-for";
    public const string SavedAction = "settings.hosts.reconnecting-for";
    public static readonly TimeSpan Default = TimeSpan.FromHours(1);
    public static readonly TimeSpan Min = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan Max = TimeSpan.FromDays(7);
    public const string Rule = "Pick between 5 minutes and 7 days.";

    /// <summary>From Compose, clamped into range; <see cref="Default"/> when it isn't set.</summary>
    public TimeSpan Compose => options.Value.ReconnectingFor is { } set ? Clamp(set) : Default;

    /// <summary>The one in effect, and whether it was saved here (rather than coming from Compose or the default).</summary>
    public async Task<(TimeSpan Value, bool Saved)> GetAsync(CancellationToken ct)
    {
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        var stored = await db.Settings.AsNoTracking().Where(s => s.Key == Key).Select(s => s.Value).FirstOrDefaultAsync(ct);
        return long.TryParse(stored, NumberStyles.None, CultureInfo.InvariantCulture, out var minutes)
            && Check(TimeSpan.FromMinutes(minutes)) is null
            ? (TimeSpan.FromMinutes(minutes), true)
            : (Compose, false);
    }

    /// <summary>Null when <paramref name="value"/> is in range, else <see cref="Rule"/>.</summary>
    public static string? Check(TimeSpan value) => value >= Min && value <= Max ? null : Rule;

    /// <summary>Saves it in whole minutes, or with null goes back to Compose's; audited. Returns the problem, or null.</summary>
    public async Task<string?> SetAsync(TimeSpan? value, string actor, string? address, CancellationToken ct)
    {
        if (value is { } set && Check(set) is { } problem)
        {
            return problem;
        }

        var minutes = value is { } chosen ? ((long)chosen.TotalMinutes).ToString(CultureInfo.InvariantCulture) : null;
        await using var scope = scopes.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<RiggingDb>();
        await HomePortSettings.WriteAsync(db, Key, s => s.Value = minutes, actor, address, SavedAction,
            minutes is null ? $"back to the server's setting ({Describe(Compose)})" : $"set to {Describe(value!.Value)}", ct);
        return null;
    }

    public static string Describe(TimeSpan value) =>
        value.TotalDays >= 1 && value.TotalDays % 1 == 0 ? Plural((int)value.TotalDays, "day")
        : value.TotalHours >= 1 && value.TotalHours % 1 == 0 ? Plural((int)value.TotalHours, "hour")
        : Plural((int)value.TotalMinutes, "minute");

    private static string Plural(int n, string unit) => $"{n} {unit}{(n == 1 ? "" : "s")}";

    private static TimeSpan Clamp(TimeSpan value) => value < Min ? Min : value > Max ? Max : value;
}
