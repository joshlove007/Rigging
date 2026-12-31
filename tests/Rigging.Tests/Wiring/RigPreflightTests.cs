using Rigging.Contracts;
using Rigging.Web.Status;
using Rigging.Web.Wiring;

namespace Rigging.Tests.Wiring;

/// <summary>Rig is only pressable when it can do something (UX-006, UX-007, UX-036, UX-038).</summary>
public sealed class RigPreflightTests
{
    private static readonly UpstreamChoice Found = new("http://192.168.1.10:8080", "Port 8080 is published.");

    private static RigForm Form() => new(
        "h1", "photos.example.com", "Photos", null, NewCategory: false, HomePort: true, HomePortProblem: null,
        Gate: true, Tab: true, Dns: true, Zones: ["example.com"], Proxies: 0, Proxy: null, ProxyKnowsGate: false,
        Upstream: Found.Upstream, Suggested: Found, HealthPath: null, Record: null, Taken: new HashSet<string>());

    [Fact]
    public void A_form_that_can_work_is_not_blocked() => Assert.Null(RigPreflight.Check(Form()));

    [Fact]
    public void With_nothing_connected_it_offers_what_to_connect_before_anything_is_typed()
    {
        var block = RigPreflight.Check(Form() with { Host = "", HomePort = false, Zones = [] });

        Assert.True(block?.Major);
        Assert.Equal(["/settings/portals", "/settings/dns", "/settings/proxies"], block!.Fixes.Select(f => f.Href));
    }

    [Fact]
    public void A_DNS_provider_alone_is_enough_for_a_name_in_its_zone()
    {
        var dnsOnly = Form() with { HomePort = false };

        Assert.Null(RigPreflight.Check(dnsOnly));
        Assert.Contains("make nothing", RigPreflight.Check(dnsOnly with { Host = "photos.other.net" })!.Text, StringComparison.Ordinal);
        Assert.Contains("make nothing", RigPreflight.Check(dnsOnly with { Dns = false })!.Text, StringComparison.Ordinal);
        // An earlier attempt is finished by rigging again, even if it makes nothing new.
        var record = new WiringRecord("Photos", "photos.example.com", "rigging-dns-1", new PlanRef("rigging-dns-1", Direct: true));
        Assert.Null(RigPreflight.Check(dnsOnly with { Dns = false, Record = record }));
    }

    [Theory]
    [InlineData("", "Type a web address first.")]
    [InlineData("photos", "Enter a full web address like app.example.com.")]
    [InlineData(" Photos.Example.com. ", null)]
    [InlineData("taken.example.com", "Another app is rigged at taken.example.com. Choose another name.")]
    public void The_address_is_checked_as_it_is_typed(string host, string? says) =>
        Assert.Equal(says, RigPreflight.Check(Form() with { Host = host, Taken = new HashSet<string> { "taken.example.com" } })?.Text);

    [Fact]
    public void An_app_only_on_the_loopback_address_is_blocked_with_the_reason_until_an_address_is_typed()
    {
        var suggested = UpstreamPicker.Pick([Container(new PortBinding("127.0.0.1", 18081, 80, "tcp"), new PortBinding("127.0.0.1", 18082, 81, "tcp"))],
            [], new HostWiring(false, null, ["192.168.1.10"]), [], null);
        Assert.Equal(UpstreamGap.LoopbackOnly, suggested.Gap);
        var form = Form() with { Suggested = suggested, Upstream = null };

        var block = RigPreflight.Check(form)!;
        Assert.True(block.Major);
        Assert.True(block.AboutListening);
        Assert.Contains("Ports 18081 and 18082 are published on 127.0.0.1 only", block.Text, StringComparison.Ordinal);
        Assert.Equal("/hosts/h1#network", Assert.Single(block.Fixes).Href);

        Assert.Null(RigPreflight.Check(form with { Upstream = "http://192.168.1.10:9000" }));
        Assert.NotNull(RigPreflight.Check(form with { Upstream = "192.168.1.10:9000" }));
        // Without a gate or a reverse proxy nothing needs to know where it listens.
        Assert.Null(RigPreflight.Check(form with { Gate = false }));
    }

    [Fact]
    public void A_cleared_address_falls_back_to_the_one_Rigging_picked() =>
        Assert.Null(RigPreflight.Check(Form() with { Upstream = "" }));

    [Fact]
    public void A_HomePort_that_cant_be_read_blocks_only_a_rig_that_needs_it()
    {
        var down = Form() with { HomePortProblem = "Couldn't reach HomePort." };

        Assert.Contains("Couldn't reach HomePort.", RigPreflight.Check(down)!.Text, StringComparison.Ordinal);
        Assert.Null(RigPreflight.Check(down with { Gate = false, Tab = false }));
    }

    [Fact]
    public void A_reverse_proxy_needs_somewhere_it_can_reach()
    {
        var proxy = new WireProxy("h1", "dsm");
        var form = Form() with { Proxies = 1, Proxy = proxy };

        Assert.Contains("HomePort's gate listens", RigPreflight.Check(form)!.Text, StringComparison.Ordinal);
        Assert.Null(RigPreflight.Check(form with { ProxyKnowsGate = true }));
        Assert.Null(RigPreflight.Check(form with { Proxy = proxy with { Target = "http://192.168.1.10:8443" } }));
        Assert.Contains("DSM sends to", RigPreflight.Check(form with { Proxy = proxy with { Target = "nas/path" } })!.Text, StringComparison.Ordinal);
        var inside = new UpstreamChoice("http://photos:8080", "Shared network.");
        var direct = form with { Gate = false, Suggested = inside, Upstream = inside.Upstream };
        Assert.Contains("only works inside Docker", RigPreflight.Check(direct)!.Text, StringComparison.Ordinal);
        // Cleared, Rigging picks the same one again.
        Assert.NotNull(RigPreflight.Check(direct with { Upstream = "" }));
    }

    // DSM's proxy runs on the host, so localhost and a plain LAN name are ordinary destinations when typed.
    [Theory]
    [InlineData("http://localhost:8080")]
    [InlineData("http://nas:5000")]
    public void A_typed_destination_is_sent_as_it_is(string typed)
    {
        var form = Form() with { Gate = false, Proxies = 1, Proxy = new WireProxy("h1", "dsm"), Upstream = typed };

        Assert.Null(RigPreflight.Check(form));
    }

    [Theory]
    [InlineData(true, WireAccess.SignIn, "Who gets in after signing in")]
    [InlineData(true, WireAccess.LanOpen, "Who gets in after signing in")]
    [InlineData(true, WireAccess.LanOnly, "Who sees the tab")]
    [InlineData(true, WireAccess.Public, "Who sees the tab")]
    [InlineData(false, WireAccess.SignIn, "Who sees the tab")]
    public void The_group_is_about_getting_in_only_when_people_sign_in(bool gate, string access, string label) =>
        Assert.Equal(label, WirePanel.GroupLabel(gate, access));

    [Fact]
    public void A_rule_from_before_isnt_silently_dropped()
    {
        var record = new WiringRecord("Photos", "photos.example.com", "rigging-dns-1", new PlanRef("rigging-dns-1", Direct: true),
            Proxy: new WiringProxy("h1", "dsm", "r1", ToGate: false));

        Assert.Contains("Unrig it first", RigPreflight.Check(Form() with { Record = record })!.Text, StringComparison.Ordinal);
        Assert.Null(RigPreflight.Check(Form() with { Record = record, Gate = false, Proxy = new WireProxy("h1", "dsm") }));
    }

    [Theory]
    [InlineData(WireAccess.SignIn, 0, "Admins only", "Everyone has to sign in, and only admins get in.")]
    [InlineData(WireAccess.SignIn, 2, "Family and above", "Everyone has to sign in, and only Family and above get in.")]
    [InlineData(WireAccess.LanOpen, 0, null, "At home anyone gets in without signing in. From outside people sign in, and only admins get in.")]
    [InlineData(WireAccess.Public, 2, "Family and above", "Anyone on the internet gets in, without signing in.")]
    public void The_two_access_choices_are_said_as_one_sentence(string access, int group, string? name, string says) =>
        Assert.Equal(says, WirePanel.WhoGetsIn(access, group, name));

    private static ContainerInfo Container(params PortBinding[] ports) => new(
        "c1", "/photos", ContainerState.Running, HealthState.None, "unless-stopped", DateTimeOffset.UnixEpoch,
        new ImageInfo("example/photos:1", null), null, ports, [], [], [], new Dictionary<string, string>(),
        new RiskFlags(false, false, false, false, false, []));
}
