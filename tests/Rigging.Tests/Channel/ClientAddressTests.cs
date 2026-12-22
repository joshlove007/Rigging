using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Web.Hosting;

namespace Rigging.Tests.Channel;

public sealed class ClientAddressTests
{
    [Theory]
    [InlineData("192.0.2.7", "192.0.2.7")]
    [InlineData("::ffff:192.0.2.7", "192.0.2.7")]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2::/64")]
    [InlineData("2001:0db8:0001:0002:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64")]
    [InlineData("2001:db8::1", "2001:db8:0:0::/64")]
    [InlineData("::1", "0:0:0:0::/64")]
    public void Addresses_are_keyed_by_IPv4_address_or_IPv6_64(string address, string key) =>
        Assert.Equal(key, ClientAddress.Key(IPAddress.Parse(address)));

    [Fact]
    public void No_address_is_unknown() => Assert.Equal("unknown", ClientAddress.Key(null));

    [Fact]
    public async Task Rotating_addresses_in_one_IPv6_64_share_a_rate_limit()
    {
        await using var factory = new RiggingFactory();
        var app = AgentTestHost.Create(factory, pairPermits: 2);
        var body = JsonSerializer.SerializeToUtf8Bytes(AgentTestHost.NewRequest("ZZZZ-ZZZZ-ZZZZ"), RiggingJson.Options);

        async Task<int> PairFromAsync(string remote)
        {
            var context = await app.Server.SendAsync(c =>
            {
                c.Connection.RemoteIpAddress = IPAddress.Parse(remote);
                c.Request.Method = HttpMethods.Post;
                c.Request.Path = ChannelPaths.Pair;
                c.Request.ContentType = "application/json";
                c.Request.Body = new MemoryStream(body);
            }, TestContext.Current.CancellationToken);
            return context.Response.StatusCode;
        }

        Assert.Equal(400, await PairFromAsync("2001:db8:1:2::1"));
        Assert.Equal(400, await PairFromAsync("2001:db8:1:2::2"));
        Assert.Equal(429, await PairFromAsync("2001:db8:1:2:aaaa::3"));
        Assert.Equal(400, await PairFromAsync("2001:db8:1:3::1"));
    }
}
