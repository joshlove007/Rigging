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
    public void Secret_looking_values_are_hidden(string text, string secret)
    {
        var masked = SecretMask.Apply(text);

        Assert.DoesNotContain(secret, masked, StringComparison.Ordinal);
        Assert.Contains(SettingValue.Masked, masked, StringComparison.Ordinal);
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
                secrets:
                  - db_password
            """;

        Assert.Equal(compose.ReplaceLineEndings("\n"), SecretMask.Apply(compose));
    }
}
