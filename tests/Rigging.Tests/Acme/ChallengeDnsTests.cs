using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Agent;
using Rigging.Agent.Acme;
using Rigging.Agent.Dns;
using Rigging.Agent.Settings;
using Rigging.Contracts;
using Rigging.Tests.Channel;
using Rigging.Tests.Engine;

namespace Rigging.Tests.Acme;

/// <summary>DNS-01 records: the one narrow path to underscore and TXT names in Azure, DuckDNS's one value, and the wire check.</summary>
public sealed class ChallengeDnsTests : IDisposable
{
    private const string Zone = "lab.example.com";

    private readonly string _state = Directory.CreateTempSubdirectory("rigging-acme-dns-").FullName;
    private readonly FakeAzure _azure = new();
    private readonly DnsRecords _dns;
    private readonly StringWriter _log = new();

    public ChallengeDnsTests()
    {
        var secret = Path.Combine(_state, "secret");
        File.WriteAllText(secret, "s3cret\n");
        var env = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["RIGGING_DNS_TENANT_ID"] = "tenant",
            ["RIGGING_DNS_SUBSCRIPTION_ID"] = Guid.NewGuid().ToString(),
            ["RIGGING_DNS_RESOURCE_GROUP"] = "dns-rg",
            ["RIGGING_DNS_ZONE"] = Zone,
            ["RIGGING_DNS_CLIENT_ID"] = Guid.NewGuid().ToString(),
            ["RIGGING_DNS_CLIENT_SECRET_FILE"] = secret,
        };
        _dns = new DnsRecords(new AgentSettings(_state, name => env.GetValueOrDefault(name)), _state, _azure, new ManualTime()) { Log = _log };
    }

    public void Dispose()
    {
        _dns.Dispose();
        Directory.Delete(_state, recursive: true);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_challenge_in_an_Azure_zone_writes_only_its_TXT_value_and_removes_it_after()
    {
        var solver = _dns.AcmeSolver();

        var apex = await solver.PresentAsync("app." + Zone, "value-one", Ct);
        var wildcard = await solver.PresentAsync("app." + Zone, "value-two", Ct);

        // One set at _acme-challenge.app, holding both values (a name and its wildcard), tagged as a challenge.
        Assert.Equal(["TXT/_acme-challenge.app"], _azure.Records.Keys);
        var set = _azure.Records["TXT/_acme-challenge.app"].Properties;
        Assert.Equal(["value-one", "value-two"], set["TXTRecords"]!.AsArray().Select(r => (string)r!["value"]![0]!));
        Assert.Equal(DnsRecords.AcmeTag, (string?)set["metadata"]!["rigging"]);
        Assert.Equal(60, (int)set["TTL"]!);

        await apex.DisposeAsync();
        Assert.Equal(["value-two"], _azure.Records["TXT/_acme-challenge.app"].Properties["TXTRecords"]!.AsArray().Select(r => (string)r!["value"]![0]!));
        await wildcard.DisposeAsync();
        Assert.Empty(_azure.Records);
        Assert.Contains("set the challenge TXT record _acme-challenge.app.lab.example.com", _log.ToString(), StringComparison.Ordinal);
        Assert.Contains("removed the challenge TXT record", _log.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_zones_own_name_gets_its_challenge_at_the_apex_label()
    {
        await using (await _dns.AcmeSolver().PresentAsync(Zone, "value", Ct))
        {
            Assert.Equal(["TXT/_acme-challenge"], _azure.Records.Keys);
        }

        Assert.Empty(_azure.Records);
    }

    [Fact]
    public async Task Someone_elses_challenge_values_are_kept()
    {
        _azure.Records["TXT/_acme-challenge.app"] = ("e0", new JsonObject
        {
            ["TTL"] = 300,
            ["TXTRecords"] = new JsonArray(new JsonObject { ["value"] = new JsonArray("theirs") }),
        });

        await using (await _dns.AcmeSolver().PresentAsync("app." + Zone, "ours", Ct))
        {
        }

        var left = _azure.Records["TXT/_acme-challenge.app"].Properties["TXTRecords"]!.AsArray().Select(r => (string)r!["value"]![0]!);
        Assert.Equal(["theirs"], left);
    }

    [Theory]
    [InlineData("*.app.lab.example.com", "dns.bad-name")]
    [InlineData("_acme-challenge.app.lab.example.com", "dns.bad-name")]
    [InlineData("a._dmarc.lab.example.com", "dns.bad-name")]
    [InlineData("app.other.example.net", "dns.no-zone")]
    [InlineData("app", "dns.bad-name")]
    public async Task Only_plain_names_in_a_managed_zone_get_a_challenge(string name, string code)
    {
        var failure = await Assert.ThrowsAsync<AcmeFailure>(() => _dns.AcmeSolver().PresentAsync(name, "value", Ct));

        Assert.Equal(code, failure.Code);
        Assert.Empty(_azure.Records);
    }

    [Theory]
    [InlineData("_acme-challenge")]
    [InlineData("_acme-challenge.app")]
    [InlineData("_dmarc")]
    [InlineData("_x.app")]
    [InlineData("*")]
    public void Every_other_path_still_refuses_underscore_names(string name) =>
        Assert.Throws<AgentRefusal>(() => DnsNames.Relative(name, Zone));

    [Theory]
    [InlineData("app.lab.example.com", "_acme-challenge.app")]
    [InlineData("a.b.lab.example.com", "_acme-challenge.a.b")]
    [InlineData("lab.example.com", "_acme-challenge")]
    public void The_challenge_name_is_the_only_underscore_name_made(string name, string relative) =>
        Assert.Equal(relative, DnsNames.AcmeChallenge(name, Zone));

    [Theory]
    [InlineData("_acme-challenge", true)]
    [InlineData("_acme-challenge.app", true)]
    [InlineData("_acme-challenge._x", false)]
    [InlineData("_acme-challenge.", false)]
    [InlineData("_dmarc", false)]
    [InlineData("app", false)]
    [InlineData("_acme-challengex", false)]
    [InlineData("_acme-challenge.app/../../A/x", false)]
    [InlineData("_acme-challenge.*", false)]
    public void Azure_takes_TXT_writes_for_challenge_names_only(string name, bool allowed) =>
        Assert.Equal(allowed, AzureDnsClient.IsChallengeName(name));

    [Fact]
    public async Task The_normal_record_writes_still_refuse_TXT_and_underscore_names()
    {
        var underscore = await _dns.UpsertAsync(new DnsUpsertArgs("_acme-challenge.app", "edge.example.com"), Ct);
        var txt = await _dns.TextAsync(new DnsTxtArgs(Zone, "value"), Ct);

        Assert.Equal(DnsStates.Refused, underscore.State);
        Assert.Equal(DnsStates.Refused, txt.State);
        Assert.Empty(_azure.Records);
    }

    [Fact]
    public async Task DuckDNS_holds_one_challenge_value_so_a_second_is_refused_until_the_first_is_gone()
    {
        Assert.SkipUnless(Rigging.Contracts.Channel.SealedSecrets.IsSupported, "X25519 isn't available here.");
        await using var h = await EngineHarness.StartAsync();
        var draft = new Rigging.Web.Connections.ConnectionDraft(ProviderCatalog.DuckDns, "Free",
            new Dictionary<string, string> { ["names"] = "myhome.duckdns.org" },
            new Dictionary<string, string> { ["token"] = h.DuckDns.Token }, HostId: h.HostId);
        Assert.True((await h.Get<Rigging.Web.Connections.ConnectionsService>().SaveConnectionAsync(draft, EngineHarness.Admin, h.Ct)).Ok);
        var solver = h.Dns.AcmeSolver();

        var first = await solver.PresentAsync("myhome.duckdns.org", "value-one", h.Ct);
        // The wildcard's challenge is the same DuckDNS value: refused with a clear code, never overwritten.
        var second = await Assert.ThrowsAsync<AcmeFailure>(() => solver.PresentAsync("myhome.duckdns.org", "value-two", h.Ct));
        var under = await Assert.ThrowsAsync<AcmeFailure>(() => solver.PresentAsync("photos.myhome.duckdns.org", "value-three", h.Ct));
        Assert.Equal((DnsRecords.DuckOneTxt, DnsRecords.DuckOneTxt), (second.Code, under.Code));
        Assert.Single(h.DuckDns.Queries, q => q.Contains("txt=value-one", StringComparison.Ordinal));
        Assert.DoesNotContain(h.DuckDns.Queries, q => q.Contains("value-two", StringComparison.Ordinal));

        await first.DisposeAsync();
        Assert.Contains(h.DuckDns.Queries, q => q.Contains("txt=none&clear=true", StringComparison.Ordinal));
        await using (await solver.PresentAsync("myhome.duckdns.org", "value-two", h.Ct))
        {
        }
    }

    [Fact]
    public async Task The_wire_check_asks_the_zones_name_servers_directly_and_needs_the_value_on_each()
    {
        using var dns = new FakeDnsServer();
        dns.Ns["lab.example.com"] = ["ns1.example.net"];
        dns.Txt["_acme-challenge.app.lab.example.com"] = ["other", "the-value"];
        var log = new StringWriter();
        var check = new AuthoritativeDnsPropagation(() => [dns.EndPoint],
            (name, _) => Task.FromResult(name == "ns1.example.net" ? new[] { IPAddress.Loopback } : []), log, port: dns.EndPoint.Port);

        Assert.True(await check.VisibleAsync("_acme-challenge.app.lab.example.com", "the-value", Ct));
        Assert.False(await check.VisibleAsync("_acme-challenge.app.lab.example.com", "not-there", Ct));
        // The authoritative question goes without recursion; finding the zone goes through the resolver with it.
        Assert.Contains(dns.Asked, a => a == ("_acme-challenge.app.lab.example.com", DnsWire.Txt, false));
        Assert.Contains(dns.Asked, a => a == ("lab.example.com", DnsWire.Ns, true));
    }

    /// <summary>A UDP DNS server on 127.0.0.1 that answers NS and TXT from dictionaries.</summary>
    private sealed class FakeDnsServer : IDisposable
    {
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        private readonly CancellationTokenSource _stop = new();

        public FakeDnsServer() => _ = Task.Run(ServeAsync);

        public IPEndPoint EndPoint => (IPEndPoint)_udp.Client.LocalEndPoint!;

        public Dictionary<string, string[]> Ns { get; } = new(StringComparer.Ordinal);

        public Dictionary<string, string[]> Txt { get; } = new(StringComparer.Ordinal);

        public System.Collections.Concurrent.ConcurrentBag<(string Name, ushort Type, bool Recursive)> Asked { get; } = [];

        private async Task ServeAsync()
        {
            while (!_stop.IsCancellationRequested)
            {
                UdpReceiveResult query;
                try
                {
                    query = await _udp.ReceiveAsync(_stop.Token);
                }
                catch (Exception e) when (e is OperationCanceledException or ObjectDisposedException or SocketException)
                {
                    return;
                }

                var q = query.Buffer;
                var at = 12;
                var labels = new List<string>();
                while (q[at] != 0)
                {
                    labels.Add(Encoding.ASCII.GetString(q, at + 1, q[at]));
                    at += q[at] + 1;
                }

                var name = string.Join('.', labels);
                var type = (ushort)((q[at + 1] << 8) | q[at + 2]);
                var recursive = (q[2] & 0x01) != 0;
                Asked.Add((name, type, recursive));
                var question = q[12..(at + 5)];
                var answers = new List<byte[]>();
                var values = type == DnsWire.Txt ? Txt.GetValueOrDefault(name) : Ns.GetValueOrDefault(name);
                foreach (var value in values ?? [])
                {
                    byte[] data = type == DnsWire.Txt
                        ? [(byte)value.Length, .. Encoding.ASCII.GetBytes(value)]
                        : [.. value.Split('.').SelectMany(l => (byte[])[(byte)l.Length, .. Encoding.ASCII.GetBytes(l)]), 0];
                    answers.Add([0xC0, 12, (byte)(type >> 8), (byte)type, 0, 1, 0, 0, 0, 60, (byte)(data.Length >> 8), (byte)data.Length, .. data]);
                }

                byte[] reply = [q[0], q[1], 0x84, 0x00, 0, 1, 0, (byte)answers.Count, 0, 0, 0, 0, .. question, .. answers.SelectMany(a => a)];
                await _udp.SendAsync(reply, query.RemoteEndPoint);
            }
        }

        public void Dispose()
        {
            _stop.Cancel();
            _udp.Dispose();
            _stop.Dispose();
        }
    }
}
