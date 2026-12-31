using System.Text.RegularExpressions;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Web.Library;

namespace Rigging.Tests.Library;

public sealed partial class RecipeTests
{
    public static TheoryData<string> Ids => [.. Recipe.All.Select(r => r.Id)];

    [Theory]
    [MemberData(nameof(Ids))]
    public void Every_image_is_pinned_and_the_file_passes_the_checks_a_pasted_one_gets(string id)
    {
        var recipe = Recipe.All.Single(r => r.Id == id);
        var compose = recipe.Compose("app", recipe.DefaultPort);

        var images = Image().Matches(compose);
        Assert.NotEmpty(images);
        Assert.All(images, m => Assert.Matches(@"^[^\s@]+:[^\s@:/]+@sha256:[0-9a-f]{64}$", m.Groups[1].Value));
        Assert.True(Recipe.IsBuiltIn("app", compose));

        // Only the recipes may name their volumes and carry the label the agent adds to a pasted file itself.
        var (document, problem) = ComposeYaml.ToDocument(OwnLines().Replace(compose, ""));
        Assert.Null(problem);
        var verdict = ComposePolicy.Check("app", document!, "RIGGING_ENV_DB_PASSWORD=x\n", [], [], _ => FolderState.Unseen);
        Assert.DoesNotContain(verdict.Findings, f => f.Refused);
        Assert.Equal(recipe.DefaultPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            Assert.Single(verdict.Services.SelectMany(s => s.Ports)).Split(':')[0]);
    }

    [Fact]
    public void No_two_recipes_start_on_the_same_port() =>
        Assert.Equal(Recipe.All.Count, Recipe.All.Select(r => r.DefaultPort).Distinct().Count());

    [GeneratedRegex(@"^\s+image: (.+)$", RegexOptions.Multiline)]
    private static partial Regex Image();

    [GeneratedRegex(@"^(    name: ""[^""]*\$\{RIGGING_VOLUME_SUFFIX\}""|    labels:|      com\.getarcaneapp\.arcane\.updater: ""false"")\n", RegexOptions.Multiline)]
    private static partial Regex OwnLines();
}
