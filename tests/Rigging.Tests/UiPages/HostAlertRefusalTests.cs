using Rigging.Contracts;
using Rigging.Web.Components.Parts;

namespace Rigging.Tests.UiPages;

public sealed class HostAlertRefusalTests
{
    [Theory]
    [InlineData("Set up this host's own alerts first (on the host's page), so it can tell you when a way in from the internet is opened.")]
    [InlineData("Set up this host's alert target and test it first (Settings > Alerts): a change like this is only made after a warning there.")]
    [InlineData("This host has no working alert target, so Rigging won't change containers. Set one up in Settings > Alerts.")]
    public void A_refusal_for_want_of_the_hosts_alerts_is_recognised_from_old_agents_too(string message)
    {
        Assert.True(HostAlertRefusal.IsAbout(message));
        Assert.DoesNotContain("host's page", HostAlertRefusal.Words(message), StringComparison.Ordinal);
    }

    [Fact]
    public void Other_messages_get_no_link_and_the_link_picks_the_host()
    {
        Assert.False(HostAlertRefusal.IsAbout("Arcane isn't reachable."));
        Assert.False(HostAlertRefusal.IsAbout(null));
        Assert.Equal("(Settings > Alerts, under Alerts from each host's agent)",
            HostAlertRefusal.Words($"({AgentAlertWords.Where})"));
        Assert.Equal("/settings/alerts?host=abc123#agent-alerts", Links.AgentAlerts("abc123"));
        Assert.Equal("/settings/alerts#agent-alerts", Links.AgentAlerts(null));
    }
}
