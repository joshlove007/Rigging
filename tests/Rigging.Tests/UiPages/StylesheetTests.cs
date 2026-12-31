namespace Rigging.Tests.UiPages;

/// <summary>
/// A brace left open in a stylesheet makes every rule after it apply only inside that block (a phone-only media
/// query, say) without any error, so each of Rigging's stylesheets must balance (review on #115).
/// </summary>
public sealed class StylesheetTests
{
    public static TheoryData<string> Stylesheets()
    {
        var data = new TheoryData<string>();
        foreach (var file in Directory.EnumerateFiles(Path.Combine(RepoRoot(), "src", "Rigging.Web", "wwwroot"), "*.css", SearchOption.AllDirectories)
            .Where(f => !f.Contains($"{Path.DirectorySeparatorChar}lib{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
            .Order(StringComparer.Ordinal))
        {
            data.Add(Path.GetRelativePath(RepoRoot(), file));
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Stylesheets))]
    public void Braces_balance(string stylesheet)
    {
        var (depth, problem) = Check(File.ReadAllText(Path.Combine(RepoRoot(), stylesheet)));
        Assert.Null(problem);
        Assert.Equal(0, depth);
    }

    [Theory]
    [InlineData("a { b: c; }", 0)]
    [InlineData("@media (x) { a { b: c; } }", 0)]
    [InlineData("@media (x) { a { b: c; }", 1)]
    [InlineData("a { content: \"}\"; } /* { */", 0)]
    [InlineData("a { content: '{'; }", 0)]
    public void The_check_ignores_comments_and_strings(string css, int depth) => Assert.Equal(depth, Check(css).Depth);

    [Fact]
    public void The_check_finds_a_stray_closing_brace() => Assert.NotNull(Check("a { } }").Problem);

    /// <summary>How deep the text ends, and the line of a closing brace with nothing open, if any.</summary>
    internal static (int Depth, string? Problem) Check(string css)
    {
        var depth = 0;
        var line = 1;
        for (var i = 0; i < css.Length; i++)
        {
            var c = css[i];
            if (c == '\n')
            {
                line++;
            }
            else if (c == '/' && i + 1 < css.Length && css[i + 1] == '*')
            {
                var end = css.IndexOf("*/", i + 2, StringComparison.Ordinal);
                end = end < 0 ? css.Length : end + 1;
                line += css.AsSpan(i, end - i).Count('\n');
                i = end;
            }
            else if (c is '"' or '\'')
            {
                var j = i + 1;
                while (j < css.Length && css[j] != c && css[j] != '\n')
                {
                    j += css[j] == '\\' ? 2 : 1;
                }

                i = Math.Min(j, css.Length - 1);
            }
            else if (c == '{')
            {
                depth++;
            }
            else if (c == '}' && --depth < 0)
            {
                return (depth, $"line {line}: a closing brace with nothing open");
            }
        }

        return (depth, null);
    }

    private static string RepoRoot()
    {
        var root = new DirectoryInfo(AppContext.BaseDirectory);
        while (root is not null && !File.Exists(Path.Combine(root.FullName, "Rigging.slnx")))
        {
            root = root.Parent;
        }

        return root?.FullName ?? throw new InvalidOperationException("Rigging.slnx not found above the test folder.");
    }
}
