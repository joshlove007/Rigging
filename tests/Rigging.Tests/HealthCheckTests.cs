using Rigging.Web;

namespace Rigging.Tests;

public sealed class HealthCheckTests
{
    [Theory]
    [InlineData(null, null, "http://127.0.0.1:8080/healthz")]
    [InlineData(null, " 9001 ; 9002", "http://127.0.0.1:9001/healthz")]
    [InlineData("http://+:9000", "8080", "http://127.0.0.1:9000/healthz")]
    [InlineData("https://+:9443;http://[::]:9080", null, "http://127.0.0.1:9080/healthz")]
    [InlineData("http://localhost/", null, "http://127.0.0.1:80/healthz")]
    [InlineData("http://[::]", null, "http://127.0.0.1:80/healthz")]
    [InlineData("https://+:9443", "8081", null)]
    public void Probes_the_port_Kestrel_listens_on(string? urls, string? httpPorts, string? expected) =>
        Assert.Equal(expected, HealthCheck.LocalUrl(urls, httpPorts));

    [Fact]
    public async Task Bad_url_reports_unhealthy_instead_of_crashing() =>
        Assert.Equal(1, await HealthCheck.RunAsync(["--healthcheck", "http://127.0.0.1:not-a-port/healthz"]));
}
