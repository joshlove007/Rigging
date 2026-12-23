using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Rigging.Web.Auth;
using Rigging.Web.Hosting;

namespace Rigging.Tests.SignInR1;

/// <summary>The single pass that finds the client address (docs/design-signin.md §7), and the sign-in settings' limits.</summary>
public sealed class ClientAddressPassTests
{
    private static readonly IReadOnlyList<IPNetwork> Proxies = [IPNetwork.Parse("10.0.0.0/8")];

    [Fact]
    public void Without_trusted_proxies_the_peer_is_the_client_and_headers_are_ignored()
    {
        var http = Request("203.0.113.9", "198.51.100.1");

        TrustedProxies.Resolve(http, []);

        Assert.Equal(IPAddress.Parse("203.0.113.9"), http.Connection.RemoteIpAddress);
        Assert.True(ClientAddress.IsVerified(http));
    }

    [Fact]
    public void A_peer_that_is_not_a_trusted_proxy_cannot_borrow_an_address()
    {
        var http = Request("203.0.113.9", "192.168.1.5");

        TrustedProxies.Resolve(http, Proxies);

        Assert.Equal(IPAddress.Parse("203.0.113.9"), http.Connection.RemoteIpAddress);
        Assert.True(ClientAddress.IsVerified(http));
    }

    [Fact]
    public void A_spoofed_private_prefix_through_a_trusted_proxy_resolves_to_the_real_client()
    {
        // The client sent "192.168.1.5" itself; the proxy appended the address it saw.
        var http = Request("10.0.0.2", "192.168.1.5, 203.0.113.7", "http, https");

        TrustedProxies.Resolve(http, Proxies);

        Assert.Equal(IPAddress.Parse("203.0.113.7"), http.Connection.RemoteIpAddress);
        Assert.True(ClientAddress.IsVerified(http));
        Assert.Equal("https", http.Request.Scheme);
    }

    [Theory]
    [InlineData("203.0.113.7:4711", "203.0.113.7")]
    [InlineData("[2001:db8::7]:443", "2001:db8::7")]
    [InlineData("[2001:db8::7]", "2001:db8::7")]
    [InlineData("2001:db8::7", "2001:db8::7")]
    public void Forwarded_entries_with_ports_are_read(string entry, string client)
    {
        var http = Request("10.0.0.2", entry);

        TrustedProxies.Resolve(http, Proxies);

        Assert.Equal(IPAddress.Parse(client), http.Connection.RemoteIpAddress);
        Assert.True(ClientAddress.IsVerified(http));
    }

    [Fact]
    public void A_chain_of_trusted_proxies_is_walked_from_the_right()
    {
        var http = Request("10.0.0.2", "198.51.100.4, 10.0.0.9", "https, http");

        TrustedProxies.Resolve(http, Proxies);

        Assert.Equal(IPAddress.Parse("198.51.100.4"), http.Connection.RemoteIpAddress);
        Assert.Equal("https", http.Request.Scheme);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-an-address")]
    [InlineData("203.0.113.7, banana, 10.0.0.9")]
    [InlineData("10.0.0.3, 10.0.0.4")]
    [InlineData("192.168.1.5:garbage")]
    [InlineData("[::1]:not-a-port")]
    [InlineData("192.168.1.5:70000")]
    [InlineData("192.168.1.5 trailing")]
    [InlineData("10")]
    [InlineData("203.0.113.7,10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5,10.0.0.6,10.0.0.7,10.0.0.8,10.0.0.9,10.0.0.10,10.0.0.11")]
    public void Missing_malformed_long_or_proxy_only_chains_leave_the_address_unverified(string? forwardedFor)
    {
        var http = Request("10.0.0.2", forwardedFor);

        TrustedProxies.Resolve(http, Proxies);

        Assert.False(ClientAddress.IsVerified(http));
        // The proxy's own address stays, and is never taken for a local client.
        Assert.Equal(IPAddress.Parse("10.0.0.2"), http.Connection.RemoteIpAddress);
        Assert.False(LocalAccess.Allows(http, SignInSettings.Read(Config())));
    }

    [Fact]
    public void Padding_on_the_left_does_not_hide_the_client_the_proxy_saw()
    {
        var padding = string.Join(",", Enumerable.Range(1, 40).Select(i => $"198.51.100.{i}"));
        var http = Request("10.0.0.2", padding + ", garbage, 203.0.113.7");

        TrustedProxies.Resolve(http, Proxies);

        Assert.Equal(IPAddress.Parse("203.0.113.7"), http.Connection.RemoteIpAddress);
        Assert.True(ClientAddress.IsVerified(http));
    }

    [Theory]
    [InlineData(9, true)]
    [InlineData(10, false)]
    public void At_most_ten_proxies_count_the_peer_included(int proxiesInHeader, bool verified)
    {
        var chain = string.Join(",", Enumerable.Range(1, proxiesInHeader).Select(i => $"10.0.1.{i}"));
        var http = Request("10.0.0.2", "203.0.113.7," + chain);

        TrustedProxies.Resolve(http, Proxies);

        Assert.Equal(verified, ClientAddress.IsVerified(http));
    }

    [Fact]
    public void An_ipv4_mapped_proxy_range_stops_the_start() =>
        Assert.Throws<InvalidOperationException>(() => TrustedProxies.Networks(Config((TrustedProxies.Setting, "::ffff:192.168.1.10/128"))));

    [Fact]
    public void Overflow_markers_only_count_for_the_claim_being_mapped()
    {
        var claims = new Dictionary<string, System.Text.Json.JsonElement>
        {
            ["roles"] = System.Text.Json.JsonElement.Parse("[\"Rigging.Admin\"]"),
            ["hasgroups"] = System.Text.Json.JsonElement.Parse("true"),
            ["_claim_names"] = System.Text.Json.JsonElement.Parse("{\"groups\": \"src1\"}"),
        };

        Assert.False(GroupMapping.FromClaims(claims, "roles").Incomplete);
        Assert.True(GroupMapping.FromClaims(claims, "groups").Incomplete);
    }

    [Fact]
    public void Without_the_pass_nothing_is_verified()
    {
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Loopback;

        Assert.False(ClientAddress.IsVerified(http));
    }

    [Theory]
    [InlineData("Rigging:SignIn:Providers:entra:RecheckHours", "9")]
    [InlineData("Rigging:SignIn:OutageGraceMinutes", "61")]
    [InlineData("Rigging:SignIn:ClientAddressFrom", "proxy")]
    [InlineData("Rigging:SignIn:LocalNetworks", "any, 10.0.0.0/8")]
    [InlineData("Rigging:SignIn:Providers:entra:GroupMappings:Rigging.Admin", "viewer")]
    [InlineData("Rigging:SignIn:Providers:ldap:Enabled", "true")]
    public void Settings_beyond_the_limits_stop_the_start(string key, string value) =>
        Assert.Throws<InvalidOperationException>(() => SignInSettings.Read(Config((key, value))));

    [Fact]
    public void Connection_mode_with_trusted_proxies_stops_the_start() =>
        Assert.Throws<InvalidOperationException>(() =>
            SignInSettings.Read(Config(("Rigging:SignIn:ClientAddressFrom", "connection"), (TrustedProxies.Setting, "10.0.0.1"))));

    [Fact]
    public void The_sign_in_policy_changes_with_the_mapping_and_the_mfa_rule()
    {
        (string, string?)[] base_ = [("Rigging:SignIn:Providers:x:Enabled", "true"), ("Rigging:SignIn:Providers:x:GroupMappings:Admins", "admin"),
            ("Rigging:SignIn:Providers:x:Issuer", "https://x.test"), ("Rigging:SignIn:Providers:x:ClientId", "x"), ("Rigging:SignIn:Providers:x:ClientSecretFile", "/s")];
        var policy = SignInSettings.Read(Config(base_)).PolicyFor("x");

        Assert.Equal(policy, SignInSettings.Read(Config(base_)).PolicyFor("x"));
        Assert.NotEqual(policy, SignInSettings.Read(Config([.. base_, ("Rigging:SignIn:Providers:x:GroupMappings:Others", "admin")])).PolicyFor("x"));
        Assert.NotEqual(policy, SignInSettings.Read(Config([.. base_, ("Rigging:SignIn:Providers:x:TwoFactor", "provider-or-totp")])).PolicyFor("x"));
        Assert.NotEqual(policy, SignInSettings.Read(Config([.. base_.Where(s => !s.Item1.EndsWith(":Issuer", StringComparison.Ordinal)), ("Rigging:SignIn:Providers:x:Issuer", "https://other.example.com")])).PolicyFor("x"));
        Assert.NotEqual(policy, SignInSettings.Read(Config([.. base_, ("Rigging:SignIn:Providers:x:GroupClaim", "roles")])).PolicyFor("x"));
    }

    [Fact]
    public void The_entra_preset_fills_in_its_defaults()
    {
        var settings = SignInSettings.Read(Config(
            ("Rigging:SignIn:Providers:entra:Preset", "entra"),
            ("Rigging:SignIn:Providers:entra:TenantId", "00000000-0000-0000-0000-000000000001")));

        var entra = settings.Provider("entra")!;
        Assert.Equal(TwoFactorRule.ProviderOrTotp, entra.TwoFactor);
        Assert.Equal("roles", entra.GroupClaim);
        Assert.False(entra.DeniedMeansDeprovision);
        Assert.Equal("https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0", entra.Issuer);
        Assert.Equal(TimeSpan.FromHours(8), entra.Window);
        Assert.Equal(SignInSettings.DefaultLocalNetworks, settings.LocalNetworks);
        Assert.Equal(ClientAddressFrom.Connection, settings.ClientAddressFrom);
    }

    private static DefaultHttpContext Request(string peer, string? forwardedFor, string? proto = null)
    {
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Parse(peer);
        http.Request.Scheme = "http";
        if (forwardedFor is not null)
        {
            http.Request.Headers["X-Forwarded-For"] = forwardedFor;
        }

        if (proto is not null)
        {
            http.Request.Headers["X-Forwarded-Proto"] = proto;
        }

        return http;
    }

    private static IConfiguration Config(params (string Key, string? Value)[] values) =>
        new ConfigurationBuilder().AddInMemoryCollection(values.Select(v => new KeyValuePair<string, string?>(v.Key, v.Value))).Build();
}
