using System.Text;
using Rigging.Web.Status.Catalog;

namespace Rigging.Tests.Status;

public sealed class KnownAppIndexTests
{
    [Fact]
    public void The_built_in_index_loads_with_unique_ids()
    {
        var apps = KnownAppIndex.Default.Apps;

        Assert.True(apps.Count >= 40, $"only {apps.Count} apps");
        Assert.Equal(apps.Count, apps.Select(a => a.Id).Distinct().Count());
        Assert.All(apps, a => Assert.NotEqual(SignInSupport.Unknown, a.SignIn));
    }

    [Theory]
    [InlineData("ghcr.io/immich-app/immich-server:v2.1.0", "immich")]
    [InlineData("ghcr.io/immich-app/immich-server@sha256:0123abcd", "immich")]
    [InlineData("GHCR.IO/Immich-App/Immich-Server:release", "immich")]
    [InlineData("lscr.io/linuxserver/sonarr:latest", "sonarr")]
    [InlineData("docker.io/linuxserver/sonarr", "sonarr")]
    [InlineData("linuxserver/sonarr:4.0.0@sha256:feed", "sonarr")]
    [InlineData("localhost:5000/linuxserver/sonarr:1", "sonarr")]
    [InlineData("traefik:v3.1", "traefik")]
    [InlineData("docker.io/library/traefik:v3", "traefik")]
    [InlineData("codeberg.org/forgejo/forgejo:9", "forgejo")]
    [InlineData("joshlove007/homeport:0.4", "homeport")]
    [InlineData("ghcr.io/joshlove007/ship:latest", "ship")]
    public void Images_match_regardless_of_registry_spelling_tag_and_digest(string image, string id) =>
        Assert.Equal(id, KnownAppIndex.Default.Match(image)?.Id);

    [Theory]
    [InlineData("ghcr.io/immich-app/immich-machine-learning:v2")]
    [InlineData("someone/traefik")]
    [InlineData("forgejo/forgejo")]
    [InlineData("postgres:16")]
    [InlineData("")]
    public void Other_images_are_not_recognised(string image) => Assert.Null(KnownAppIndex.Default.Match(image));

    [Fact]
    public void The_longest_matching_pattern_wins()
    {
        var index = Load("""
            { "version": 1, "apps": [
              { "id": "any", "name": "Any registry", "category": "x", "images": ["linuxserver/sonarr"], "icon": "a", "suggest": "a", "signIn": "own" },
              { "id": "ghcr", "name": "From GHCR", "category": "x", "images": ["ghcr.io/linuxserver/sonarr"], "icon": "b", "suggest": "b", "signIn": "gate-only" }
            ] }
            """);

        Assert.Equal("ghcr", index.Match("ghcr.io/linuxserver/sonarr:4")?.Id);
        Assert.Equal("any", index.Match("lscr.io/linuxserver/sonarr:4")?.Id);
        Assert.Equal(SignInSupport.GateOnly, index.Match("ghcr.io/linuxserver/sonarr")?.SignIn);
    }

    [Theory]
    [InlineData("""{ "version": 1, "apps": [ { "id": "a", "name": "A", "category": "x", "images": ["a/a"], "icon": "a", "suggest": "a", "signIn": "own", "surprise": 1 } ] }""")]
    [InlineData("""{ "version": 1, "apps": [ { "id": "a", "name": "A", "category": "x", "images": ["a/a"], "icon": "a", "suggest": "a", "signIn": "sso" } ] }""")]
    [InlineData("""{ "version": 1, "apps": [ { "id": "a", "name": "A", "category": "x", "images": [], "icon": "a", "suggest": "a", "signIn": "own" } ] }""")]
    [InlineData("""{ "version": 1, "apps": [ { "id": "a", "name": "A", "category": "x", "images": ["a/a"], "icon": "a", "suggest": "a", "signIn": "own" }, { "id": "a", "name": "B", "category": "x", "images": ["b/b"], "icon": "b", "suggest": "b", "signIn": "own" } ] }""")]
    [InlineData("""{ "version": 2, "apps": [] }""")]
    [InlineData("""{ "version": 1, "apps": [ { "id": "a", "name": "A", "category": "x", "images": [null], "icon": "a", "suggest": "a", "signIn": "own" } ] }""")]
    [InlineData("""{ "version": 1, "apps": [ { "id": "a", "name": "A", "category": "x", "images": ["a/a", null], "icon": "a", "suggest": "a", "signIn": "own" } ] }""")]
    public void An_invalid_index_is_refused(string json) => Assert.Throws<InvalidDataException>(() => Load(json));

    [Fact]
    public void Image_names_keep_a_private_registry_with_a_port()
    {
        var name = ImageName.TryParse("localhost:5000/team/app:1.2@sha256:00");

        Assert.Equal(new ImageName("localhost:5000", "team/app", true), name);
    }

    private static KnownAppIndex Load(string json) => KnownAppIndex.Load(new MemoryStream(Encoding.UTF8.GetBytes(json)));
}
