using System.Net;
using Rigging.Contracts;
using Rigging.Web.Status;
using static Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Status;

public sealed class PublicSubnetTests
{
    private static NetworkInfo Network(string name, params string[] subnets) => new(name, subnets);

    private static InventorySnapshot WithNetworks(NetworkInfo[] networks, params ContainerInfo[] containers) =>
        new(Now, containers, networks);

    [Fact]
    public void A_public_16_is_exposure_for_the_apps_on_it_with_a_free_private_range()
    {
        var snapshot = WithNetworks(
            [
                Network("bridge", "172.17.0.0/16"),
                Network("vpn_bridge", "172.10.0.0/16"),
                Network("psrunner_bridge", "172.72.0.0/16"),
                Network("host"),
                Network("none"),
            ],
            Container("gluetun", networks: [Net("vpn_bridge")]),
            Container("web", networks: [Net("bridge")]));

        var statuses = Compute(null, Host("h1", snapshot, ["192.168.0.10"]));

        var warning = Assert.Single(statuses.App("container:gluetun").Exposure, w => w.Kind == ExposureKind.PublicSubnet);
        Assert.Equal(("vpn_bridge", "172.10.0.0/16"), (warning.Network, warning.Subnet));
        // psrunner_bridge sorts first and takes 172.16.0.0/16; 172.17.0.0/16 is the default bridge's.
        Assert.Equal("172.18.0.0/16", warning.SuggestedSubnet);
        Assert.StartsWith("gluetun is on Docker network vpn_bridge, whose subnet 172.10.0.0/16 is public internet address space. ", warning.Text, StringComparison.Ordinal);
        Assert.Contains("can't reach real internet servers in that range", warning.Text, StringComparison.Ordinal);
        Assert.Contains("such as 172.18.0.0/16", warning.Text, StringComparison.Ordinal);
        var chip = Assert.Single(StatusChips.Exposure(statuses.App("container:gluetun")), c => c.Label == "public subnet");
        Assert.Equal(ChipTone.Warning, chip.Tone);
        Assert.DoesNotContain(statuses.App("container:web").Exposure, w => w.Kind == ExposureKind.PublicSubnet);
    }

    [Theory]
    [InlineData("172.10.0.0/16", true)]
    [InlineData("172.72.0.0/16", true)]
    [InlineData("8.8.8.0/24", true)]
    [InlineData("172.0.0.0/8", true)] // holds 172.16.0.0/12, but most of it is public
    [InlineData("10.5.0.0/16", false)]
    [InlineData("172.20.0.0/16", false)]
    [InlineData("192.168.50.0/24", false)]
    [InlineData("100.64.0.0/16", false)]
    [InlineData("127.0.0.0/8", false)]
    [InlineData("169.254.0.0/16", false)]
    [InlineData("2001:db8:1::/64", true)]
    [InlineData("2a01:4f8::/64", true)]
    [InlineData("fd00:1::/64", false)]
    [InlineData("fc00::/7", false)]
    [InlineData("fe80::/64", false)]
    public void Only_subnets_outside_private_and_special_use_space_are_public(string subnet, bool isPublic)
    {
        Assert.Equal(isPublic, !PublicSubnets.IsPrivate(IPNetwork.Parse(subnet)));
        Assert.Equal(isPublic ? 1 : 0, PublicSubnets.Find([Network("n", subnet)], []).Count);
    }

    [Fact]
    public void Global_ipv6_gets_ula_advice_instead_of_a_range()
    {
        var found = PublicSubnets.Find([Network("v6", "fd12:3456:789a::/64", "2001:db8:1::/64")], []);

        var finding = Assert.Single(found);
        Assert.Equal("2001:db8:1::/64", finding.Subnet);
        Assert.Null(finding.Suggestion);
        Assert.Contains("unique local prefix from fd00::/8", PublicSubnets.Impact(finding), StringComparison.Ordinal);
    }

    [Fact]
    public void The_host_and_none_networks_are_never_flagged() =>
        Assert.Empty(PublicSubnets.Find([Network("host", "172.10.0.0/16"), Network("none", "172.72.0.0/16")], []));

    [Fact]
    public void The_suggestion_avoids_every_docker_subnet_the_hosts_addresses_and_earlier_suggestions()
    {
        var found = PublicSubnets.Find(
            [
                Network("wide", "172.16.0.0/12"),
                Network("a_vpn", "172.10.0.0/16"),
                Network("b_vpn", "172.11.0.0/16"),
                Network("small", "10.1.0.0/24"),
                Network("c_tiny", "203.0.113.0/24"),
            ],
            ["10.0.7.20", "nas.local", "fe80::1"]);

        // 172.16.0.0/12 is all taken, 10.0.0.0/16 holds the host's address, 10.1.0.0/16 overlaps "small".
        Assert.Equal(["10.2.0.0/16", "10.3.0.0/16", "10.1.1.0/24"], found.Select(f => f.Suggestion));
    }

    [Fact]
    public void Without_a_free_range_the_advice_is_generic()
    {
        var finding = Assert.Single(PublicSubnets.Find([Network("huge", "64.0.0.0/4")], []));

        Assert.Null(finding.Suggestion);
        Assert.Contains("(10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16) that no other network or your LAN uses", PublicSubnets.Impact(finding), StringComparison.Ordinal);
    }

    [Fact]
    public void An_inventory_from_an_older_agent_has_no_networks_and_no_finding()
    {
        var old = System.Text.Json.JsonSerializer.Deserialize<InventorySnapshot>(
            """{ "at": "2026-12-22T08:00:00Z", "containers": [] }""", RiggingJson.Options)!;

        Assert.Null(old.Networks);
        Assert.True(SnapshotCheck.IsComplete(old));
        Assert.Empty(PublicSubnets.Find(old.Networks, []));
    }
}
