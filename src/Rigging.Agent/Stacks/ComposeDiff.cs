using System.Text;
using System.Text.RegularExpressions;
using Rigging.Contracts;

namespace Rigging.Agent.Stacks;

/// <summary>
/// What changed in an adopted project's files since its copy was kept (docs/design-host-control.md A.5, drift), with
/// values blanked. Compose files are blanked first (<see cref="ComposeRedactor"/>, as for the recovery export) and the
/// blanked texts compared line by line, so a value that alone changed shows as a note, never as text. Every other file is
/// an environment file, compared by variable name only. Nothing of either file leaves here unblanked.
/// </summary>
internal static partial class ComposeDiff
{
    private const int Context = 2;

    // The table the comparison needs; past it a file is too different to show line by line.
    private const long MaxCells = 4_000_000;

    // One reply has to fit in one channel message.
    private const int MaxText = 200_000;

    private const string HiddenOnly = "Only blanked values, comments or layout changed.";

    private const string Unnamed = "Something changed that Rigging can't name. Compare the file yourself.";

    /// <param name="kept">The files as they were kept, by path.</param>
    /// <param name="now">The files as they are, by path.</param>
    /// <param name="compose">The paths that are compose files; every other file is an environment file.</param>
    public static IReadOnlyList<StackFileDiff> Of(
        IReadOnlyDictionary<string, string> kept, IReadOnlyDictionary<string, string> now, IReadOnlySet<string> compose)
    {
        // Secrets of either side are blanked in both, so one that was taken out doesn't show in the old text.
        var secrets = kept.Concat(now).Where(f => !compose.Contains(f.Key))
            .SelectMany(f => ComposeRedactor.Env(f.Value).Secrets).Distinct().ToList();

        // Every compose file of both sides together, changed or not: what one of them shows to be secret is blanked in all.
        var files = kept.Where(f => compose.Contains(f.Key)).Select(f => (Old: true, f.Key, f.Value))
            .Concat(now.Where(f => compose.Contains(f.Key)).Select(f => (Old: false, f.Key, f.Value))).ToList();
        var blanked = ComposeRedactor.RedactAll([.. files.Select(f => f.Value)], secrets);
        var redacted = files.Select((f, i) => (f.Old, f.Key, Text: blanked[i])).ToDictionary(f => (f.Old, f.Key), f => f.Text);

        var diffs = new List<StackFileDiff>();
        var size = 0;
        foreach (var path in kept.Keys.Union(now.Keys).Order(StringComparer.Ordinal))
        {
            var (before, after) = (kept.GetValueOrDefault(path), now.GetValueOrDefault(path));
            if (before == after)
            {
                continue;
            }

            var diff = compose.Contains(path)
                ? Compose(path, before is null ? "" : redacted[(true, path)], after is null ? "" : redacted[(false, path)],
                    before is null ? "This file is new." : after is null ? "This file is gone." : null)
                : Variables(path, before, after);
            size += diff.Lines.Sum(l => l.Length);
            diffs.Add(size <= MaxText ? diff : new(path, [], "Too much changed to show it here. Compare the file yourself."));
        }

        return diffs;
    }

    private static StackFileDiff Compose(string path, string? old, string? current, string? whole)
    {
        if (old is null || current is null)
        {
            return new(path, [], "Rigging couldn't read this file well enough to be sure nothing secret would show, so compare it yourself.");
        }

        if (old == current)
        {
            return new(path, [], whole ?? HiddenOnly);
        }

        return Lines(Split(old), Split(current)) is { } lines
            ? new(path, lines, whole ?? "Values are blanked, so a value that changed on its own doesn't show.")
            : new(path, [], "Too much changed to show it here. Compare the file yourself.");
    }

    private static StackFileDiff Variables(string path, string? before, string? after)
    {
        var (old, oldRest) = ComposeRedactor.EnvValues(before ?? "");
        var (current, currentRest) = ComposeRedactor.EnvValues(after ?? "");
        var lines = current.Keys.Except(old.Keys).Order(StringComparer.Ordinal).Select(n => $"+ {n}")
            .Concat(old.Keys.Except(current.Keys).Order(StringComparer.Ordinal).Select(n => $"- {n}"))
            .Concat(old.Keys.Intersect(current.Keys).Where(n => old[n] != current[n]).Order(StringComparer.Ordinal).Select(n => $"~ {n} has a new value"))
            .ToList();
        var whole = before is null ? "This file is new. " : after is null ? "This file is gone. " : "";

        // A line that isn't a variable is never shown, only that it changed. And "only comments" is said only when the
        // lines that mean something are the same.
        var unnamed = !oldRest.SequenceEqual(currentRest, StringComparer.Ordinal)
            || (lines.Count == 0 && !Meaningful(before).SequenceEqual(Meaningful(after), StringComparer.Ordinal));
        var note = unnamed ? whole + (lines.Count == 0 ? Unnamed : "Only variable names are shown. " + Unnamed)
            : whole.Length > 0 ? whole + "Only variable names are shown."
            : lines.Count == 0 ? "Only comments or layout changed."
            : "Only variable names are shown.";
        return new(path, lines, note);

        // A comment at the end of a line isn't meaning either. Only one with no quote in it: otherwise the "#" may be
        // inside a quoted value, with something after it.
        static IEnumerable<string> Meaningful(string? text) =>
            (text ?? "").Split('\n').Select(l => EndComment().Replace(l.TrimStart('\uFEFF').Trim(), ""))
                .Where(l => l.Length > 0 && l[0] != '#');
    }

    [GeneratedRegex(@"\s+#[^""']*\z")]
    private static partial Regex EndComment();

    // "- " and "+ " for what differs, "  " for a little around it, "…" between parts. Null when too big to compare.
    private static List<string>? Lines(string[] old, string[] current)
    {
        var start = 0;
        while (start < old.Length && start < current.Length && old[start] == current[start])
        {
            start++;
        }

        var end = 0;
        while (end < old.Length - start && end < current.Length - start && old[^(end + 1)] == current[^(end + 1)])
        {
            end++;
        }

        int n = old.Length - start - end, m = current.Length - start - end;
        if ((long)(n + 1) * (m + 1) > MaxCells)
        {
            return null;
        }

        // The longest run of lines the two middles share.
        var same = new int[n + 1, m + 1];
        for (var i = n - 1; i >= 0; i--)
        {
            for (var j = m - 1; j >= 0; j--)
            {
                same[i, j] = old[start + i] == current[start + j] ? same[i + 1, j + 1] + 1 : Math.Max(same[i + 1, j], same[i, j + 1]);
            }
        }

        var all = old.Take(start).Select(l => "  " + l).ToList();
        for (int i = 0, j = 0; i < n || j < m;)
        {
            if (i < n && j < m && old[start + i] == current[start + j])
            {
                all.Add("  " + old[start + i]);
                (i, j) = (i + 1, j + 1);
            }
            else if (i < n && (j == m || same[i + 1, j] >= same[i, j + 1]))
            {
                all.Add("- " + old[start + i++]);
            }
            else
            {
                all.Add("+ " + current[start + j++]);
            }
        }

        all.AddRange(old.Skip(old.Length - end).Select(l => "  " + l));

        var shown = new List<string>();
        var last = -1;
        for (var i = 0; i < all.Count; i++)
        {
            var near = Enumerable.Range(Math.Max(0, i - Context), Math.Min(all.Count - 1, i + Context) - Math.Max(0, i - Context) + 1)
                .Any(k => all[k][0] != ' ');
            if (near)
            {
                if (i > last + 1)
                {
                    shown.Add("…");
                }

                // What a terminal or a page would act on is shown as it is written.
                shown.Add(ReadCommands.TerminalSafe(all[i]));
                last = i;
            }
        }

        return shown;
    }

    private static string[] Split(string text) =>
        text.Length == 0 ? [] : text.Replace("\r\n", "\n", StringComparison.Ordinal).TrimEnd('\n').Split('\n');
}
