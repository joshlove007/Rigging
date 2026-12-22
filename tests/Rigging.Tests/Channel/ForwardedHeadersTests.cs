using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Rigging.Contracts;
using Rigging.Contracts.Channel;

namespace Rigging.Tests.Channel;

public sealed class ForwardedHeadersTests
{
    [Fact]
    public async Task Forwarded_headers_are_ignored_when_no_proxy_is_trusted()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory, pairPermits: 2);

        // Spoofed headers don't buy a fresh rate limit: all three count against 10.0.0.5.
        Assert.Equal(400, await PairFromAsync(app, "10.0.0.5", "1.1.1.1"));
        Assert.Equal(400, await PairFromAsync(app, "10.0.0.5", "2.2.2.2"));
        Assert.Equal(429, await PairFromAsync(app, "10.0.0.5", "3.3.3.3"));
    }

    [Fact]
    public async Task Behind_a_trusted_proxy_each_client_has_its_own_limit()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory, pairPermits: 2)
            .WithWebHostBuilder(b => b.UseSetting("Rigging:TrustedProxies", "10.0.0.0/8, 192.0.2.7"));

        Assert.Equal(400, await PairFromAsync(app, "10.0.0.5", "1.1.1.1"));
        Assert.Equal(400, await PairFromAsync(app, "10.0.0.6", "2.2.2.2"));
        Assert.Equal(400, await PairFromAsync(app, "192.0.2.7", "1.1.1.1"));
        Assert.Equal(429, await PairFromAsync(app, "10.0.0.5", "1.1.1.1"));
        Assert.Equal(400, await PairFromAsync(app, "10.0.0.5", "3.3.3.3"));

        // A sender that isn't a trusted proxy can't borrow someone else's address, or escape its own limit.
        Assert.Equal(400, await PairFromAsync(app, "198.51.100.9", "2.2.2.2"));
        Assert.Equal(400, await PairFromAsync(app, "198.51.100.9", "4.4.4.4"));
        Assert.Equal(429, await PairFromAsync(app, "198.51.100.9", "5.5.5.5"));
    }

    private static async Task<int> PairFromAsync(WebApplicationFactory<Program> app, string remote, string forwardedFor)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(AgentTestHost.NewRequest("ZZZZ-ZZZZ-ZZZZ"), RiggingJson.Options);
        var context = await app.Server.SendAsync(c =>
        {
            c.Connection.RemoteIpAddress = IPAddress.Parse(remote);
            c.Request.Method = HttpMethods.Post;
            c.Request.Path = ChannelPaths.Pair;
            c.Request.ContentType = "application/json";
            c.Request.Headers["X-Forwarded-For"] = forwardedFor;
            c.Request.Body = new MemoryStream(body);
        }, TestContext.Current.CancellationToken);
        return context.Response.StatusCode;
    }
}
