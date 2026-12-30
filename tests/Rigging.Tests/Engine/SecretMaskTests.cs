using Rigging.Agent.Library;
using Rigging.Contracts;

namespace Rigging.Tests.Engine;

public sealed class SecretMaskTests
{
    [Theory]
    [InlineData("      - POSTGRES_PASSWORD=hunter2", "hunter2")]
    [InlineData("      API_KEY: \"sk-live-abc\"", "sk-live-abc")]
    [InlineData("    command: redis-server --requirepass s3cr3t", "s3cr3t")]
    [InlineData("    command: [\"--api-token\", \"qqq111\"]", "qqq111")]
    [InlineData("      DATABASE_URL: postgres://app:pa55word@db:5432/app", "pa55word")]
    [InlineData("      VALUE: aZ3kP9qL2mX8vB1nC7dF4gH6jK0sT5wR", "aZ3kP9qL2mX8vB1nC7dF4gH6jK0sT5wR")]
    [InlineData("      CLIENT_SECRET: |\n        line-one-of-it\n        line-two", "line-two")]
    [InlineData("    command:\n      - --password\n      - letmein", "letmein")]
    [InlineData("      - JAVA_OPTS=-Djavax.net.ssl.trustStorePassword=changeit", "changeit")]
    [InlineData("    environment: [DB_PASSWORD=hunter2]", "hunter2")]
    [InlineData("API=https://x/api?apikey=hunter2", "hunter2")]
    [InlineData("PRIVATE_KEY=\"abc\ndef123\"", "def123")]
    [InlineData("      CLIENT_SECRET: |2- # it\n        hunter2", "hunter2")]
    [InlineData("      API_KEYS:\n      - hunter2\n      - swordfish", "swordfish")]
    [InlineData("      PASSWORD: correct\n        horse battery", "battery")]
    [InlineData("    command: run --requirepass \"my secret phrase\"", "phrase")]
    [InlineData("    test: [\"CMD\", \"redis-cli\", \"-a\", \"hunter2\", \"ping\"]", "hunter2")]
    [InlineData("      test: mysqladmin ping -u root -phunter2", "hunter2")]
    [InlineData("    command: [\n      \"--requirepass\",\n      \"hunter2\"\n    ]", "hunter2")]
    [InlineData("    command: >\n      redis-server\n      --requirepass\n      hunter2", "hunter2")]
    [InlineData("URL=postgres://app:pa@55word@db/x", "55word")]
    [InlineData("REPO=https://ghp_short123@github.com/x/y", "ghp_short123")]
    [InlineData("DB_PW=hunter2", "hunter2")]
    [InlineData("DB_PASSWORD='$ecret'", "ecret")]
    [InlineData("DB_PASSWORD=\"first\nmiddle \\\"quoted\\\" text\nhunter2\"", "hunter2")]
    [InlineData("secrets:\n  db_password:\n    content: hunter2", "hunter2")]
    [InlineData("    command: curl --user alice:hunter2 https://example.com/health", "hunter2")]
    [InlineData("    healthcheck: {test: [\"CMD\", \"redis-cli\", \"-a\", \"hunter2\", \"ping\"]}", "hunter2")]
    [InlineData("    healthcheck: {test: [\"CMD\", \"redis-cli\",\n      \"-a\",\n      \"hunter2\"]}", "hunter2")]
    [InlineData("services:\n  secrets:\n    environment:\n      DB_PASSWORD: hunter2", "hunter2")]
    [InlineData("services:\n  volumes:\n    environment:\n      - DB_PASSWORD=hunter2", "hunter2")]
    [InlineData("secrets:\n  db:\n    content: x\n# note\n  smtp:\n    content: hunter2", "hunter2")]
    [InlineData("    command:\n      - redis-server\n# note\n      - --requirepass\n      - hunter2", "hunter2")]
    [InlineData("DATABASE_URL=postgres://app:hun'ter2@db/app", "ter2")]
    public void Secret_looking_values_are_hidden(string text, string secret)
    {
        var masked = SecretMask.Apply(text);

        Assert.DoesNotContain(secret, masked, StringComparison.Ordinal);
        Assert.Contains(SettingValue.Masked, masked, StringComparison.Ordinal);
    }

    [Fact]
    public void Everything_after_an_oversized_line_is_hidden()
    {
        var masked = SecretMask.Apply($"DB_PASSWORD=\"{new string('x', 2001)}\nhunter2\"\nTZ=UTC");

        Assert.DoesNotContain("hunter2", masked, StringComparison.Ordinal);
        Assert.DoesNotContain("UTC", masked, StringComparison.Ordinal);
    }

    [Fact]
    public void Ordinary_settings_references_and_image_digests_stay()
    {
        const string compose = """
            services:
              app:
                image: nginx@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
                environment:
                  TZ: Europe/Paris
                  DB_PASSWORD: ${DB_PASSWORD}
                  DB_PASSWORD_FILE: /run/secrets/db
                ports:
                  - "8080:80"
                volumes:
                  - ./keys:/keys
                healthcheck:
                  test: ["CMD", "curl", "-f", "http://localhost/health"]
                secrets:
                  - db_password
            """;

        Assert.Equal(compose.ReplaceLineEndings("\n"), SecretMask.Apply(compose));
    }
}
