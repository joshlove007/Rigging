using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.UiPages;

public sealed class AppIconTests
{
    [Theory]
    [InlineData("linuxserver/sonarr", "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/sonarr.svg")]
    [InlineData("organizr/organizr", "https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/png/organizr.png")]
    [InlineData("joshlove007/homeport", null)]
    public void Icons_come_as_svg_or_as_png_where_the_cdn_only_has_that(string image, string? url)
    {
        var app = Compute(null, Host("h1", Snapshot(Container("a", image)))).App("container:a");

        Assert.Equal(url, StatusChips.IconUrl(app)?.AbsoluteUri);
    }
}
