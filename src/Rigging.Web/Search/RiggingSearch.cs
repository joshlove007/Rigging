using System.Text;
using Microsoft.EntityFrameworkCore;
using Rigging.Web.Components.Layout;
using Rigging.Web.Components.Parts;
using Rigging.Web.Data;
using Rigging.Web.Status;

namespace Rigging.Web.Search;

/// <summary>One thing search found: a page to open. <see cref="Kind"/> groups results ("Rigging · App" in HomePort): <c>page</c> is the protocol's registered kind, the rest are Rigging's own tokens in the same singular form.</summary>
public sealed record SearchResult(string Kind, string Label, string? Detail, string Path);

/// <summary>How much search covers: Rigging's pages only, or its apps, containers and hosts too.</summary>
public enum SearchCoverage { PagesOnly, Everything }

/// <summary>
/// Rigging's search, for HomePort's Ctrl+K while docked (Dock <c>search</c>) and Rigging's own palette. It reads what
/// Rigging already stored: the menus, the paired hosts and the containers they reported last. It never asks a host, so
/// it answers in milliseconds. Ranking is HomePort's quick switcher's (HomePort <c>wwwroot/js/palette.js</c> at
/// ae4644a4): the start of the name, the start of a word in it, anywhere in it, the detail, then the letters in order.
/// Names come from containers and hosts and are untrusted text: callers show them as text only. Queries are never
/// logged or stored.
/// </summary>
public static class RiggingSearch
{
    public const int MinQueryLength = 2;
    public const int MaxQueryLength = 100;

    public static class Kinds
    {
        public const string Pages = "page";
        public const string Apps = "app";
        public const string Containers = "container";
        public const string Hosts = "host";

        public static readonly string[] Ordered = [Pages, Apps, Containers, Hosts];
    }

    /// <summary>Pages that aren't in a menu but are worth finding.</summary>
    private static readonly NavEntry[] ExtraPages =
    [
        new("Install an app", "/library", "", 0),
        new("Your account", "/account", "", 0),
    ];

    public static async Task<IReadOnlyList<SearchResult>> SearchAsync(
        RiggingDb db, string? query, SearchCoverage coverage, int max, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(db);
        var folded = Fold(query?.Trim() ?? string.Empty);
        if (folded.Length < MinQueryLength || folded.Length > MaxQueryLength || max <= 0)
        {
            return [];
        }

        var candidates = new List<SearchResult>(Pages());
        if (coverage == SearchCoverage.Everything)
        {
            candidates.AddRange(await StoredAsync(db, ct));
        }

        return
        [
            .. candidates
                .Select((result, index) => (result, index, rank: Score(result, folded)))
                .Where(c => c.rank >= 0)
                .OrderBy(c => c.rank)
                .ThenBy(c => Array.IndexOf(Kinds.Ordered, c.result.Kind))
                .ThenBy(c => c.index)
                .Select(c => c.result)
                .DistinctBy(r => (r.Kind, r.Path, r.Label))
                .Take(max),
        ];
    }

    /// <summary>The main menu, then Settings with its group as the detail, then a few pages outside the menus.</summary>
    public static IEnumerable<SearchResult> Pages() =>
        Nav.Main.Select(e => new SearchResult(Kinds.Pages, e.Label, null, e.Href))
            .Concat(Nav.Settings.Select(e => new SearchResult(Kinds.Pages, e.Label,
                e.Group.Length == 0 ? "Settings" : $"Settings › {e.Group}", e.Href)))
            .Concat(ExtraPages.Select(e => new SearchResult(Kinds.Pages, e.Label, null, e.Href)));

    private static async Task<List<SearchResult>> StoredAsync(RiggingDb db, CancellationToken ct)
    {
        var hosts = await db.Hosts.AsNoTracking().Where(h => !h.Removed).OrderBy(h => h.Name)
            .Select(h => new { h.Id, h.Name }).ToListAsync(ct);
        var ids = hosts.Select(h => h.Id).ToList();
        var snapshots = await db.Inventories.AsNoTracking().Where(i => ids.Contains(i.HostId))
            .ToDictionaryAsync(i => i.HostId, i => i.SnapshotJson, StringComparer.Ordinal, ct);

        var results = new List<SearchResult>();
        foreach (var host in hosts)
        {
            results.Add(new SearchResult(Kinds.Hosts, host.Name, "Host", Links.Host(host.Id)));
            if (!snapshots.TryGetValue(host.Id, out var json) || StatusService.ReadSnapshot(json) is not { } snapshot)
            {
                continue;
            }

            foreach (var app in AppGrouping.Group(snapshot))
            {
                results.Add(new SearchResult(Kinds.Apps, app.Name,
                    app.Kind == AppKind.Compose ? $"App on {host.Name}" : $"Container on {host.Name}", Links.App(host.Id, app.Id)));
                if (app.Kind != AppKind.Compose)
                {
                    continue;
                }

                foreach (var container in app.Containers)
                {
                    results.Add(new SearchResult(Kinds.Containers, AppGrouping.ContainerName(container),
                        $"In {app.Name} on {host.Name}", Links.App(host.Id, app.Id, "containers")));
                }
            }
        }

        return results;
    }

    /// <summary>Lower is better; -1 is no match. As HomePort's palette.js <c>score</c>.</summary>
    internal static int Score(SearchResult result, string foldedQuery)
    {
        var name = Fold(result.Label);
        if (name.StartsWith(foldedQuery, StringComparison.Ordinal))
        {
            return 1;
        }

        if (name.Split(WordBreaks, StringSplitOptions.RemoveEmptyEntries).Any(w => w.StartsWith(foldedQuery, StringComparison.Ordinal)))
        {
            return 2;
        }

        if (name.Contains(foldedQuery, StringComparison.Ordinal))
        {
            return 3;
        }

        if (result.Detail is { } detail && Fold(detail).Contains(foldedQuery, StringComparison.Ordinal))
        {
            return 4;
        }

        var letters = foldedQuery.Replace(" ", string.Empty, StringComparison.Ordinal);
        var next = 0;
        foreach (var c in name)
        {
            if (next < letters.Length && c == letters[next] && ++next == letters.Length)
            {
                return 5;
            }
        }

        return -1;
    }

    private static readonly char[] WordBreaks = [' ', '\t', '.', '_', '-', '/', '(', ')'];

    /// <summary>
    /// Lower case without accents, as palette.js's <c>fold</c>. Rigging runs with invariant globalization, where
    /// <c>Normalize</c> doesn't decompose, so the common Latin letters are folded from a table.
    /// </summary>
    internal static string Fold(string text)
    {
        var lower = text.ToLowerInvariant();
        var folded = new StringBuilder(lower.Length);
        foreach (var c in lower)
        {
            var at = Accented.IndexOf(c, StringComparison.Ordinal);
            if (at >= 0)
            {
                folded.Append(Plain[at]);
            }
            else if (c == 'ß')
            {
                folded.Append("ss");
            }
            else
            {
                folded.Append(c);
            }
        }

        return folded.ToString();
    }

    private const string Accented = "àáâãäåāăąçćĉċčďđèéêëēĕėęěĝğġģĥħìíîïĩīĭįıĵķĺļľŀłñńņňòóôõöøōŏőŕŗřśŝşšţťŧùúûüũūŭůűųŵýÿŷźżž";
    private const string Plain = "aaaaaaaaacccccddeeeeeeeeegggghhiiiiiiiiijklllllnnnnooooooooorrrsssstttuuuuuuuuuuwyyyzzz";
}
