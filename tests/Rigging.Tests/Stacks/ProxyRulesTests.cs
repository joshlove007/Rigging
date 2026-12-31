using Rigging.Agent.Docker;

namespace Rigging.Tests.Stacks;

public sealed class ProxyRulesTests
{
    // CI proves tests/proxy-rules/stage2.rules against the real proxy; the lines the UI shows must be those.
    [Fact]
    public void The_lines_Settings_shows_are_the_ones_CI_proves()
    {
        var proved = File.ReadAllLines(Path.Combine(AppContext.BaseDirectory, "proxy-rules", "stage2.rules"))
            .Where(l => l.StartsWith("-allow", StringComparison.Ordinal));
        Assert.Equal(proved, DockerWriteClient.ProxyLines.Select(l => l.TrimStart('-', ' ').Trim('\'')));
    }
}
