using Rigging.Agent.Inventory;

namespace Rigging.Tests.AgentInventory;

public sealed class LabelPolicyTests
{
    [Theory]
    [InlineData("com.docker.compose.project", "arr")]
    [InlineData("com.docker.compose.project", "my_stack.v2-test")]
    [InlineData("com.docker.compose.service", "sonarr")]
    [InlineData("com.docker.compose.config-hash", "9c1d5e2f3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5")]
    [InlineData("com.docker.compose.project.working_dir", "/volume1/docker/arr")]
    [InlineData("com.docker.compose.project.working_dir", @"C:\Labs\cosmos")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/My Apps/photos")]
    [InlineData("com.docker.compose.project.config_files", "/srv/a/compose.yaml,/srv/a/override.yaml")]
    [InlineData("org.opencontainers.image.title", "Sonarr")]
    [InlineData("org.opencontainers.image.title", "Home Assistant Core")]
    [InlineData("org.opencontainers.image.version", "4.0.11.2680-ls263")]
    [InlineData("io.rigging.managed", "true")]
    [InlineData("io.rigging.app", "immich")]
    [InlineData("io.rigging.plan", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    public void Accepts_well_formed_values(string key, string value) => Assert.True(LabelPolicy.Passes(key, value));

    [Theory]
    [InlineData("com.docker.compose.project", "Arr")]
    [InlineData("com.docker.compose.project", "-arr")]
    [InlineData("com.docker.compose.project", "arr\n")]
    [InlineData("com.docker.compose.service", "a b")]
    [InlineData("com.docker.compose.config-hash", "9C1D5E2F3A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5")]
    [InlineData("com.docker.compose.config-hash", "abc123")]
    [InlineData("com.docker.compose.project.working_dir", "relative/path")]
    [InlineData("com.docker.compose.project.working_dir", "https://user:tok3n@example.com/x")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/user@host")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/\u202Eevil")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/\u001b[31mred")]
    [InlineData("com.docker.compose.project.config_files", "/srv/a/compose.yaml,relative.yaml")]
    [InlineData("com.docker.compose.project.config_files", "/srv/a/compose.yaml,")]
    [InlineData("org.opencontainers.image.title", "ghp_0123456789abcdefghijklmnopqrstuvwxyz")]
    [InlineData("org.opencontainers.image.title", "token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc")]
    [InlineData("org.opencontainers.image.version", "1.0 https://example.com")]
    [InlineData("org.opencontainers.image.version", "admin@example.com")]
    [InlineData("org.opencontainers.image.version", "")]
    [InlineData("io.rigging.managed", "True")]
    [InlineData("io.rigging.app", "ghp_abc")]
    [InlineData("io.rigging.app", "Immich")]
    [InlineData("io.rigging.plan", "sha256:abc")]
    [InlineData("org.opencontainers.image.source", "https://github.com/joshlove007/Rigging")]
    [InlineData("maintainer", "josh")]
    public void Drops_values_that_fail_their_check_or_arent_on_the_list(string key, string value) =>
        Assert.False(LabelPolicy.Passes(key, value));

    [Fact]
    public void Long_paths_and_titles_are_dropped()
    {
        Assert.False(LabelPolicy.Passes(LabelPolicy.ComposeWorkingDir, "/" + new string('a', 512)));
        Assert.False(LabelPolicy.Passes(LabelPolicy.ImageTitle, string.Join(' ', Enumerable.Repeat("word", 30))));
    }
}
