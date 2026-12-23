using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Agent.Approvals;
using Rigging.Agent.Dns;
using Rigging.Contracts;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Dns;

public sealed class DnsPlanTests : IDisposable
{
    private const string Zone = "lab.example.com";

    private readonly string _state = Path.Combine(AppContext.BaseDirectory, "dns-" + Guid.NewGuid().ToString("N"));
    private readonly string _secret;
    private readonly FakeAzure _azure = new();
    private readonly ManualTime _time = new();
    private readonly PlanStore _store;
    private readonly DnsPlans _dns;

    public DnsPlanTests()
    {
        Directory.CreateDirectory(_state);
        _secret = Path.Combine(_state, "secret");
        File.WriteAllText(_secret, "s3cret\n");
        var settings = new DnsSettings("tenant", Guid.NewGuid().ToString(), "dns-rg", Zone, Guid.NewGuid().ToString(), _secret, null, 300);
        _store = new PlanStore(_state, _time);
        _dns = new DnsPlans(settings, null, new AzureDnsClient(settings, new HttpClient(_azure), _time), _store);
    }

    public void Dispose()
    {
        _dns.Dispose();
        Directory.Delete(_state, recursive: true);
    }

    [Fact]
    public async Task A_request_writes_nothing_until_it_is_approved_on_the_host()
    {
        var request = await RequestAsync("photos", "edge.example.com");

        Assert.Equal(PlanStates.Pending, request.State);
        Assert.Equal("photos." + Zone, request.Name);
        Assert.Empty(_azure.Records);

        await CliAsync("approve", request.Code!, "yes");
        Assert.Empty(_azure.Records);

        var output = await CliAsync("approve", request.Code!, "approve");

        Assert.Contains("photos." + Zone, output, StringComparison.Ordinal);
        var record = _azure.Records["CNAME/photos"];
        Assert.Equal("edge.example.com", (string?)record.Properties["CNAMERecord"]!["cname"]);
        Assert.Equal(request.Code, (string?)record.Properties["metadata"]!["rigging"]);
        Assert.Equal(PlanStates.Applied, _dns.Status().Requests[0].State);
    }

    [Fact]
    public async Task An_unapproved_request_expires()
    {
        var request = await RequestAsync("photos", "203.0.113.7");
        _time.Advance(PlanStore.PendingLifetime + TimeSpan.FromMinutes(1));

        await CliAsync("approve", request.Code!, "approve");

        Assert.Empty(_azure.Records);
        Assert.Equal(PlanStates.Expired, _dns.Status().Requests[0].State);
    }

    [Theory]
    [InlineData("photos.other.com")]
    [InlineData("lab.example.com")]
    [InlineData("example.com")]
    [InlineData("*")]
    [InlineData("_acme-challenge.photos.lab.example.com")]
    [InlineData("a/../b")]
    public async Task A_name_outside_the_zone_or_reserved_is_refused(string name)
    {
        var request = await RequestAsync(name, "edge.example.com");

        Assert.Null(request.Code);
        Assert.Equal("refused", request.State);
        Assert.Empty(_store.List());
        Assert.Equal(0, _azure.Calls);
    }

    [Fact]
    public async Task A_record_Rigging_did_not_create_is_never_overwritten()
    {
        _azure.Add("CNAME/photos", "someone-else.example.com");
        Assert.Null((await RequestAsync("photos", "edge.example.com")).Code);

        // One that appears between the request and the approval is just as safe.
        var request = await RequestAsync("music", "edge.example.com");
        _azure.Add("CNAME/music", "someone-else.example.com");
        await CliAsync("approve", request.Code!, "approve");

        Assert.All(_azure.Records.Values, r => Assert.Equal("someone-else.example.com", (string?)r.Properties["CNAMERecord"]!["cname"]));
        Assert.Equal(PlanStates.Pending, _store.Get(request.Code!)!.State);
    }

    [Fact]
    public async Task Undo_puts_back_an_earlier_value_then_deletes_what_Rigging_created()
    {
        var first = await RequestAsync("photos", "203.0.113.7");
        await CliAsync("approve", first.Code!, "approve");
        var second = await RequestAsync("photos", "203.0.113.8");
        await CliAsync("approve", second.Code!, "approve");

        await CliAsync("undo", second.Code!, "undo");
        Assert.Equal("203.0.113.7", (string?)_azure.Records["A/photos"].Properties["ARecords"]![0]!["ipv4Address"]);

        await CliAsync("undo", first.Code!, "undo");
        Assert.Empty(_azure.Records);
        Assert.Equal(PlanStates.Undone, _store.Get(first.Code!)!.State);
    }

    [Fact]
    public async Task A_record_edited_by_hand_is_neither_overwritten_nor_undone()
    {
        var request = await RequestAsync("photos", "edge.example.com");
        await CliAsync("approve", request.Code!, "approve");
        _azure.Records["CNAME/photos"].Properties["TTL"] = 30;

        Assert.Null((await RequestAsync("photos", "other.example.com")).Code);
        await CliAsync("undo", request.Code!, "undo");
        Assert.Single(_azure.Records);

        _azure.Records["CNAME/photos"].Properties["TTL"] = 300;
        _azure.Records["CNAME/photos"].Properties["CNAMERecord"]!["cname"] = "moved.example.com";
        await CliAsync("undo", request.Code!, "undo");

        Assert.Single(_azure.Records);
        Assert.Equal(PlanStates.Applied, _store.Get(request.Code!)!.State);
    }

    private Task<DnsRequest> RequestAsync(string name, string target) =>
        _dns.RequestAsync(new DnsUpsertArgs(name, target), CancellationToken.None);

    private async Task<string> CliAsync(string verb, string code, string answer)
    {
        using var input = new StringReader(answer + "\n");
        await using var output = new StringWriter();
        await PlanCommands.RunAsync([verb, code], _store, [_dns], input, output, CancellationToken.None);
        return output.ToString();
    }

    /// <summary>Azure's token endpoint and record sets, with its ETag preconditions.</summary>
    private sealed class FakeAzure : HttpMessageHandler
    {
        private int _etag;

        public Dictionary<string, (string ETag, JsonNode Properties)> Records { get; } = [];

        public int Calls { get; private set; }

        public void Add(string key, string cname) =>
            Records[key] = ($"e{++_etag}", new JsonObject { ["TTL"] = 60, ["CNAMERecord"] = new JsonObject { ["cname"] = cname } });

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            var uri = request.RequestUri!;
            if (uri.Host == "login.microsoftonline.com")
            {
                var form = await request.Content!.ReadAsStringAsync(cancellationToken);
                Assert.Contains("client_secret=s3cret", form, StringComparison.Ordinal);
                return Json(HttpStatusCode.OK, """{ "access_token": "token", "expires_in": 3600 }""");
            }

            Assert.Equal("management.azure.com", uri.Host);
            Assert.Equal("token", request.Headers.Authorization!.Parameter);
            var key = string.Join('/', uri.AbsolutePath.Split('/')[^2..]);
            var exists = Records.TryGetValue(key, out var record);
            var ifMatch = request.Headers.TryGetValues("If-Match", out var match) ? match.Single() : null;
            if ((ifMatch is not null && (!exists || record.ETag != ifMatch))
                || (request.Headers.Contains("If-None-Match") && exists))
            {
                return Json(HttpStatusCode.PreconditionFailed, """{ "code": "PreconditionFailed" }""");
            }

            if (request.Method == HttpMethod.Put)
            {
                var body = JsonNode.Parse(await request.Content!.ReadAsStringAsync(cancellationToken))!;
                Records[key] = ($"e{++_etag}", body["properties"]!.DeepClone());
                return Json(HttpStatusCode.OK, "{}");
            }

            if (request.Method == HttpMethod.Delete)
            {
                Records.Remove(key);
                return Json(HttpStatusCode.OK, "{}");
            }

            return exists
                ? Json(HttpStatusCode.OK, new JsonObject { ["etag"] = record.ETag, ["properties"] = record.Properties.DeepClone() }.ToJsonString())
                : Json(HttpStatusCode.NotFound, """{ "code": "NotFound" }""");
        }

        private static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }
}
