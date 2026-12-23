using System.Text.Json;
using Rigging.Contracts;

namespace Rigging.Tests;

public sealed class ContractsTests
{
    [Fact]
    public void Inventory_round_trips_with_camelCase_and_string_enums()
    {
        var container = new ContainerInfo(
            "abc", "sonarr", ContainerState.Running, HealthState.Healthy, "unless-stopped", DateTimeOffset.UnixEpoch,
            new ImageInfo("lscr.io/linuxserver/sonarr:latest", "sha256:01"),
            new ComposeInfo("arr", "sonarr", "/volume1/docker/arr", ["/volume1/docker/arr/compose.yaml"], new string('a', 64)),
            [new PortBinding("0.0.0.0", 8989, 8989, "tcp")],
            [new NetworkAttachment("bridge", "172.17.0.2", [])],
            [new MountInfo(MountKind.Bind, "/config", "/volume1/docker/sonarr", null, null, null, false)],
            ["com.docker.compose.project"],
            new Dictionary<string, string> { ["com.docker.compose.project"] = "arr" },
            new RiskFlags(false, false, false, false, false, []));

        var json = JsonSerializer.Serialize(container, RiggingJson.Options);
        var back = JsonSerializer.Deserialize<ContainerInfo>(json, RiggingJson.Options);

        Assert.Contains("\"state\":\"running\"", json, StringComparison.Ordinal);
        Assert.Contains("\"kind\":\"bind\"", json, StringComparison.Ordinal);
        Assert.Equal("sonarr", back!.Name);
        Assert.False(back.Ports[0].IsLoopback);
        Assert.True(back.Networks[0].IsDefaultBridge);
    }

    [Fact]
    public void Exposed_ports_round_trip_and_an_older_agents_snapshot_reads_as_none()
    {
        var container = new ContainerInfo(
            "abc", "sonarr", ContainerState.Running, HealthState.None, "no", DateTimeOffset.UnixEpoch, new ImageInfo("sonarr", null),
            null, [], [], [], [], new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []),
            ExposedPorts: [new ExposedPort(8989, "tcp")]);
        var json = JsonSerializer.Serialize(container, RiggingJson.Options);
        var older = System.Text.Json.Nodes.JsonNode.Parse(json)!.AsObject();
        older.Remove("exposedPorts");

        Assert.Equal([new ExposedPort(8989, "tcp")], JsonSerializer.Deserialize<ContainerInfo>(json, RiggingJson.Options)!.ExposedPorts);
        Assert.Empty(JsonSerializer.Deserialize<ContainerInfo>(older.ToJsonString(), RiggingJson.Options)!.ExposedPorts);
    }

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.0.0.53", true)]
    [InlineData("::1", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::", false)]
    [InlineData("192.168.0.113", false)]
    [InlineData("0:0:0:0:0:0:0:1", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("", false)]
    [InlineData("not-an-ip", false)]
    public void Loopback_bindings_are_recognised(string hostIp, bool loopback) =>
        Assert.Equal(loopback, new PortBinding(hostIp, 1, 1, "tcp").IsLoopback);

    [Fact]
    public void Only_allow_listed_label_values_that_pass_their_check_survive()
    {
        var labels = new Dictionary<string, string>
        {
            ["com.docker.compose.project"] = "arr",
            ["com.docker.compose.service"] = "Bad Service!",
            ["com.docker.compose.project.working_dir"] = "/volume1/docker/arr",
            ["com.docker.compose.project.config_files"] = "https://user:CANARY-tok@host/compose.yaml",
            ["org.opencontainers.image.title"] = "Sonarr",
            ["org.opencontainers.image.version"] = "CANARYghp_0123456789abcdefghijklmnopqrstuv",
            ["org.opencontainers.image.source"] = "https://user:CANARY-src@github.com/x",
            ["io.rigging.app"] = "sonarr",
            ["secret.token"] = "CANARY-other",
        };
        var c = new ContainerInfo(
            "id", "n", ContainerState.Running, HealthState.None, "no", DateTimeOffset.UnixEpoch, new ImageInfo("x", null),
            null, [], [], [], [.. labels.Keys], labels, new RiskFlags(false, false, false, false, false, []));

        var json = JsonSerializer.Serialize(c, RiggingJson.Options);

        Assert.Equal(["com.docker.compose.project", "com.docker.compose.project.working_dir", "io.rigging.app", "org.opencontainers.image.title"],
            c.AllowedLabels.Keys.Order(StringComparer.Ordinal));
        Assert.DoesNotContain("CANARY", json, StringComparison.Ordinal);
        // Filtering also happens when JSON is read back, so a forged message can't smuggle values in either.
        var forged = json.Replace("\"allowedLabels\":{", "\"allowedLabels\":{\"secret.token\":\"CANARY-in\",", StringComparison.Ordinal);
        var back = JsonSerializer.Deserialize<ContainerInfo>(forged, RiggingJson.Options)!;
        Assert.Contains("CANARY-in", forged, StringComparison.Ordinal);
        Assert.False(back.AllowedLabels.ContainsKey("secret.token"));
        Assert.Equal("arr", back.AllowedLabels["com.docker.compose.project"]);
    }

    [Fact]
    public void Compose_values_go_through_the_same_checks()
    {
        var good = new ComposeInfo("arr", "sonarr", "https://u:CANARY@h/x", ["/ok.yaml", "https://u:CANARY@h/c.yaml"], "not-a-hash");
        var badName = new ComposeInfo("arr\n", "sonarr", null, [], null);

        Assert.Null(good.WorkingDir);
        Assert.Equal(["/ok.yaml"], good.ConfigFiles);
        Assert.Null(good.ConfigHash);
        Assert.False(badName.IsValid);
        Assert.True(new ComposeInfo("arr", "Sonarr_2.x", null, [], null).IsValid);
        Assert.False(LabelPolicy.Allows("io.rigging.plan", "sha256:" + new string('a', 64) + "\n"));

        var c = new ContainerInfo("id", "n", ContainerState.Running, HealthState.None, "no", DateTimeOffset.UnixEpoch,
            new ImageInfo("x", null), badName, [], [], [], [], new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []));
        Assert.Null(c.Compose);
        Assert.DoesNotContain("CANARY", JsonSerializer.Serialize(good, RiggingJson.Options), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Sonarr", true)]
    [InlineData("", false)]
    [InlineData("line\u2028break", false)]
    [InlineData("para\u2029graph", false)]
    [InlineData("private\uE000use", false)]
    [InlineData("bidi\u202Eoverride", false)]
    [InlineData("emoji \U0001F680 ok", true)]
    public void Title_values_must_be_plain_printable_text(string value, bool allowed) =>
        Assert.Equal(allowed, LabelPolicy.Allows("org.opencontainers.image.title", value));

    [Fact]
    public void A_lone_surrogate_is_not_printable_text() =>
        Assert.False(LabelPolicy.Allows("org.opencontainers.image.title", "lone" + (char)0xD800 + "surrogate"));

    [Theory]
    [InlineData("sonarr", true)]
    [InlineData("home-assistant", true)]
    [InlineData("paperless-ngx", true)]
    [InlineData("xoxb-000000000000-000000000000-aaaaaaaaaaaaaaaaaaaaaaaa", false)]
    [InlineData("ghp0123456789abcdefghijklmnop", false)]
    [InlineData("a-b-c-d-e", false)]
    public void Rigging_app_ids_are_short_words_not_tokens(string value, bool allowed) =>
        Assert.Equal(allowed, LabelPolicy.Allows("io.rigging.app", value));

    [Theory]
    [InlineData("org.opencontainers.image.title", "glpat-0123456789abcdefghij")]
    [InlineData("org.opencontainers.image.version", "ghp_abcdefghij0123456789ABCD")]
    [InlineData("org.opencontainers.image.title", "token xoxb-1234-5678-abcdef")]
    [InlineData("org.opencontainers.image.title", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIi.x")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/sk-abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuv")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/AKIAABCDEFGHIJKLMNOP/app")]
    [InlineData("com.docker.compose.project.config_files", "/ok/compose.yaml,/srv/glpat-0123456789abcdefghij/c.yaml")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/0123456789abcdef0123456789abcdef01/app")]
    [InlineData("com.docker.compose.project", "glpat-0123456789abcdefghij")]
    [InlineData("com.docker.compose.service", "glpat-0123456789abcdefghij")]
    [InlineData("io.rigging.app", "glpat-0123456789abcdefghij")]
    public void Credential_shaped_values_are_dropped(string key, string value) =>
        Assert.False(LabelPolicy.Allows(key, value));

    [Theory]
    [InlineData("com.docker.compose.project.working_dir", "/volume1/docker/sk8board")]
    [InlineData("org.opencontainers.image.title", "Home Assistant")]
    [InlineData("org.opencontainers.image.version", "2026.12.1")]
    [InlineData("com.docker.compose.project.working_dir", "/mnt/disk-1/appdata")]
    [InlineData("com.docker.compose.project.working_dir", "/opt/stacks/flask-app")]
    [InlineData("org.opencontainers.image.title", "task-runner")]
    [InlineData("com.docker.compose.project.working_dir", "/srv/asiapacific01")]
    [InlineData("com.docker.compose.project.working_dir", "/mnt/user/appdata/npm_registry")]
    [InlineData("com.docker.compose.project.working_dir", "/opt/laughs_and_jokes")]
    public void Ordinary_values_still_pass(string key, string value) =>
        Assert.True(LabelPolicy.Allows(key, value));
}
