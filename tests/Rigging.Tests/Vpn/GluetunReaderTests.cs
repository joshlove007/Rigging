using Rigging.Agent.Dns;
using Rigging.Agent.Settings;
using Rigging.Agent.Vpn;
using Rigging.Contracts;
using Rigging.Tests.Engine;
using Inv = Rigging.Tests.Status.Inv;

namespace Rigging.Tests.Vpn;

public sealed class GluetunReaderTests : IDisposable
{
    private const string Home = "203.0.113.7";

    private readonly FakeDocker _docker = new();
    private readonly FakeGluetun _gluetun = new();
    private readonly List<ConnectionValues> _saved = [];
    private readonly AddressServices _services = new();
    private readonly GluetunReader _reader;

    public GluetunReaderTests()
    {
        // The example home address is a documentation one.
        DnsRecords.AllowDocumentationAddresses = true;
        var home = new HomeAddress(_services, TimeProvider.System);
        _reader = new(() => _docker, () => _saved, home, () => ["192.168.1.10"], _gluetun, TimeProvider.System);
    }

    public void Dispose() => _reader.Dispose();

    [Fact]
    public async Task The_published_control_server_says_where_the_tunnel_goes_out()
    {
        _docker.Containers = () => [Gluetun("gluetun", new PortBinding("0.0.0.0", 8001, 8000, "tcp"))];
        _gluetun.Servers["192.168.1.10:8001"] = new() { Ports = """{"port":41234,"ports":[41234]}""" };

        var report = await _reader.ReadAsync(Ct);

        Assert.Equal((Home, null), (report.HomeAddress, report.HomeProblem));
        var vpn = Assert.Single(report.Vpns);
        Assert.Equal(("gluetun", null, "198.51.100.20", "Netherlands", "Amsterdam", "running"),
            (vpn.Container, vpn.Problem, vpn.PublicIp, vpn.Country, vpn.City, vpn.Status));
        Assert.Equal([41234], vpn.Ports);
        Assert.All(_gluetun.Requests, r =>
        {
            Assert.StartsWith("GET ", r.Line, StringComparison.Ordinal);
            Assert.Null(r.Key);
        });
    }

    [Fact]
    public async Task An_older_gluetun_has_its_forwarded_port_on_the_old_path_and_none_is_an_empty_list()
    {
        _docker.Containers = () => [Gluetun("gluetun", new PortBinding("192.168.1.20", 8000, 8000, "tcp"))];
        _gluetun.Servers["192.168.1.20:8000"] = new() { Old = true, Ports = """{"port":0}""" };

        var vpn = Assert.Single((await _reader.ReadAsync(Ct)).Vpns);

        Assert.Empty(vpn.Ports!);
    }

    [Fact]
    public async Task A_saved_key_goes_only_to_the_address_it_was_saved_for()
    {
        _docker.Containers = () =>
        [
            Gluetun("gluetun", new PortBinding("0.0.0.0", 8000, 8000, "tcp")),
            Gluetun("gluetun2", new PortBinding("0.0.0.0", 8002, 8000, "tcp")),
        ];
        _gluetun.Servers["192.168.1.10:8000"] = new() { ApiKey = "example-key" };
        _gluetun.Servers["192.168.1.10:8002"] = new() { ApiKey = "other-key" };
        _saved.Add(Saved("gluetun", "http://192.168.1.10:8000", "example-key"));

        var vpns = (await _reader.ReadAsync(Ct)).Vpns;

        Assert.Null(vpns.Single(v => v.Container == "gluetun").Problem);
        Assert.Contains("asks for a key", vpns.Single(v => v.Container == "gluetun2").Problem, StringComparison.Ordinal);
        Assert.All(_gluetun.Requests, r => Assert.Equal(r.Line.Contains(":8000/", StringComparison.Ordinal) ? "example-key" : null, r.Key));
    }

    [Fact]
    public async Task Without_a_published_port_or_an_answer_it_says_what_to_do()
    {
        _docker.Containers = () => [Gluetun("gluetun"), Gluetun("gluetun2", state: ContainerState.Exited)];

        var vpns = (await _reader.ReadAsync(Ct)).Vpns;

        Assert.Contains("Publish port 8000", vpns[0].Problem, StringComparison.Ordinal);
        Assert.Equal("The container isn't running.", vpns[1].Problem);
    }

    [Fact]
    public async Task What_gluetun_says_is_kept_only_when_it_looks_right()
    {
        _docker.Containers = () => [Gluetun("gluetun", new PortBinding("0.0.0.0", 8000, 8000, "tcp"))];
        _gluetun.Servers["192.168.1.10:8000"] = new()
        {
            PublicIp = "<b>nope</b>",
            Country = "https://example.com/",
            City = new string('a', 200),
            Status = "running; rm -rf",
            Ports = """{"ports":[70000,-1,"x",22,22]}""",
        };

        var vpn = Assert.Single((await _reader.ReadAsync(Ct)).Vpns);

        Assert.Equal((null, null, null, null, null), (vpn.Problem, vpn.PublicIp, vpn.Country, vpn.City, vpn.Status));
        Assert.Equal([22], vpn.Ports);
    }

    [Fact]
    public async Task With_no_gluetun_nothing_is_asked_not_even_the_home_address()
    {
        _docker.Containers = () => [FakeDocker.Container("web", "example.com/web:1")];

        var report = await _reader.ReadAsync(Ct);

        Assert.Empty(report.Vpns);
        Assert.Equal(0, _services.Asked);
        Assert.Empty(_gluetun.Requests);
    }

    [Fact]
    public async Task The_saved_connections_test_says_where_it_goes_out()
    {
        _gluetun.Servers["192.168.1.10:8000"] = new() { ApiKey = "example-key" };

        Assert.Equal((true, "Connected: it goes out from 198.51.100.20 (Netherlands)."),
            await _reader.TestAsync(Saved("gluetun", "http://192.168.1.10:8000", "example-key"), Ct));
        Assert.False((await _reader.TestAsync(Saved("gluetun", "http://192.168.1.10:8000", "wrong"), Ct)).Ok);
        Assert.False((await _reader.TestAsync(Saved("gluetun", "http://192.168.1.11:8000", null), Ct)).Ok);
        Assert.False((await _reader.TestAsync(Saved("gluetun", "http://user:pass@192.168.1.10:8000", null), Ct)).Ok);
    }

    [Fact]
    public void Where_the_control_server_may_be_is_the_published_port_then_the_containers_own_addresses()
    {
        var vpn = Gluetun("gluetun", new PortBinding("0.0.0.0", 8001, 8000, "tcp"), new PortBinding("::", 8001, 8000, "tcp"))
            with { Networks = [new NetworkAttachment("media", "172.20.0.4", [])] };

        Assert.Equal(["http://192.168.1.10:8001/", "http://172.20.0.4:8000/"],
            GluetunReader.Candidates(vpn, ["192.168.1.10"]).Select(u => u.AbsoluteUri));
    }

    [Theory]
    [InlineData("qmcgaw/gluetun", true)]
    [InlineData("ghcr.io/qdm12/gluetun:v3.41.4", true)]
    [InlineData("registry.example.com:5000/gluetun@sha256:abc", true)]
    [InlineData("example.com/gluetun-exporter:1", false)]
    [InlineData("example.com/gluetun/web:1", false)]
    public void A_gluetun_is_told_by_its_image(string image, bool gluetun) => Assert.Equal(gluetun, VpnContainers.IsGluetun(image));

    internal static ContainerInfo Gluetun(string name, params PortBinding[] ports) => Gluetun(name, ContainerState.Running, ports);

    private static ContainerInfo Gluetun(string name, ContainerState state) => Gluetun(name, state, []);

    private static ContainerInfo Gluetun(string name, ContainerState state, PortBinding[] ports) => Inv.Container(
        name, "qmcgaw/gluetun:v3", state: state, ports: ports, risk: Inv.NoRisk with { CapAdd = ["NET_ADMIN"] });

    private static ConnectionValues Saved(string container, string url, string? key) => new(
        "vpn-" + container, ProviderCatalog.Gluetun, container,
        new Dictionary<string, string> { ["url"] = url, ["container"] = container },
        field => field == "apiKey" ? key : null);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class AddressServices : HttpMessageHandler
    {
        public int Asked { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Asked++;
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(Home + "\n") });
        }
    }
}
