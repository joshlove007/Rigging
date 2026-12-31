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

        // Its network never takes Compose's own name, which something else on the host could have.
        Assert.Contains("\nnetworks:\n  default:\n    name: \"app_default_${RIGGING_NETWORK_SUFFIX}\"\n", compose, StringComparison.Ordinal);

        // Only the recipes may name their volumes and network and carry the label the agent adds to a pasted file itself.
        var (document, problem) = ComposeYaml.ToDocument(OwnLines().Replace(compose, ""));
        Assert.Null(problem);
        var verdict = ComposePolicy.Check("app", document!, "RIGGING_ENV_DB_PASSWORD=x\n", [], [], _ => FolderState.Unseen);
        Assert.DoesNotContain(verdict.Findings, f => f.Refused);
        Assert.Equal(recipe.DefaultPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            Assert.Single(verdict.Services.SelectMany(s => s.Ports)).Split(':')[0]);
    }

    [Fact]
    public void Vaultwarden_says_sign_ups_are_on_and_how_to_turn_them_off()
    {
        var recipe = Recipe.All.Single(r => r.Id == "vaultwarden");
        Assert.StartsWith("It installs with sign-ups on:", recipe.Warning, StringComparison.Ordinal);

        // The lines it gives really are settings of the service when added under it.
        var compose = recipe.Compose("app", recipe.DefaultPort)
            .Replace("    restart: unless-stopped\n", $"    restart: unless-stopped\n{recipe.WarningFix}\n", StringComparison.Ordinal);
        var (document, problem) = ComposeYaml.ToDocument(compose);
        Assert.Null(problem);
        using var read = System.Text.Json.JsonDocument.Parse(document!);
        Assert.Equal("false", read.RootElement.GetProperty("services").GetProperty("vaultwarden").GetProperty("environment")
            .GetProperty("SIGNUPS_ALLOWED").GetString());
    }

    // Installed under the name of an app that was removed, a recipe mustn't mount another app's old data.
    [Fact]
    public void No_two_recipes_name_a_volume_alike()
    {
        var volumes = Recipe.All.SelectMany(r =>
        {
            var compose = r.Compose("app", r.DefaultPort);
            var at = compose.IndexOf("\nvolumes:\n", StringComparison.Ordinal);
            return at < 0 ? [] : TopVolume().Matches(compose[at..]).Select(m => m.Groups[1].Value);
        }).ToList();

        Assert.Equal(volumes.Count, volumes.Distinct(StringComparer.Ordinal).Count());
    }

    [Fact]
    public void No_two_recipes_start_on_the_same_port() =>
        Assert.Equal(Recipe.All.Count, Recipe.All.Select(r => r.DefaultPort).Distinct().Count());

    [GeneratedRegex(@"^  ([\w-]+):$", RegexOptions.Multiline)]
    private static partial Regex TopVolume();

    [GeneratedRegex(@"^\s+image: (.+)$", RegexOptions.Multiline)]
    private static partial Regex Image();

    [GeneratedRegex(@"^(    name: ""[^""]*\$\{RIGGING_(VOLUME|NETWORK)_SUFFIX\}""|    labels:|      com\.getarcaneapp\.arcane\.updater: ""false"")\n", RegexOptions.Multiline)]
    private static partial Regex OwnLines();
}
