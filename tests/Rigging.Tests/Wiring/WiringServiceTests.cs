using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Rigging.Web.HomePort;
using Rigging.Web.Wiring;

namespace Rigging.Tests.Wiring;

public sealed class WiringServiceTests
{
    private const string Token = "hp_secret_token_0123456789";
    private static readonly Uri BaseUrl = new("https://home.example.com/");
    private static readonly WireForm Form =
        new("Uptime.example.com", "http://192.168.0.20:3001", 0, "Uptime", "Tools", "https://cdn.example.com/u.svg");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Wiring_creates_one_plan_with_the_route_the_category_and_the_tab()
    {
        var homePort = new FakeHomePort();
        var wiring = homePort.Service();

        var draft = (await wiring.DraftWireAsync(BaseUrl, Token, Form, Ct)).Draft!;
        var sent = await wiring.SendPlanAsync(BaseUrl, Token, draft, Ct);

        Assert.Equal(new PlanRef(draft.ClientRef, "pl_1", "https://home.example.com/admin/plans/pl_1"), sent.Plan);
        var body = JsonNode.Parse(Assert.Single(homePort.Posted))!;
        Assert.Equal(draft.ClientRef, (string?)body["clientRef"]);
        var steps = body["steps"]!.AsArray();
        Assert.Equal(["gate.import", "category.create", "tab.create"], steps.Select(s => (string?)s!["op"]));
        var app = steps[0]!["body"]!["apps"]![0]!;
        Assert.Equal("uptime.example.com", (string?)app["host"]);
        Assert.False((bool)app["identityHeaders"]!);
        Assert.Equal("allow-homeport", (string?)app["framing"]);
        Assert.Equal(0, (int)app["group"]!);
        Assert.Equal(draft.ClientRef, (string?)app["ownerRef"]);
        Assert.Equal("Tools", (string?)steps[2]!["category"]);
        Assert.Equal(draft.ClientRef, (string?)steps[2]!["body"]!["ownerRef"]);
    }

    [Fact]
    public async Task An_existing_category_is_used_and_a_taken_host_is_refused()
    {
        var homePort = new FakeHomePort { Categories = """{ "items": [ { "id": 1, "categoryId": 1, "name": "tools" } ] }""" };
        var wiring = homePort.Service();

        var draft = (await wiring.DraftWireAsync(BaseUrl, Token, Form, Ct)).Draft!;
        Assert.Equal(2, draft.Body["steps"]!.AsArray().Count);
        Assert.Equal("tools", (string?)draft.Body["steps"]![1]!["category"]);

        // An import would change the app that's already there.
        homePort.GateApps = GateApps("someone-else");
        var taken = await wiring.DraftWireAsync(BaseUrl, Token, Form, Ct);
        Assert.Null(taken.Draft);
        Assert.Contains("already has an app at uptime.example.com", taken.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_token_without_the_plan_or_gate_write_scope_is_told_which_to_add()
    {
        var noPlan = new FakeHomePort { PlanReads = (HttpStatusCode.Forbidden, """{ "code": "auth.scope" }""") };
        var drafted = await noPlan.Service().DraftWireAsync(BaseUrl, Token, Form, Ct);
        Assert.Equal(WiringService.ScopesProblem, drafted.Problem);

        var noGateWrite = new FakeHomePort { Post = (HttpStatusCode.Forbidden, """{ "code": "auth.scope", "step": 1 }""") };
        var wiring = noGateWrite.Service();
        var draft = (await wiring.DraftWireAsync(BaseUrl, Token, Form, Ct)).Draft!;
        var sent = await wiring.SendPlanAsync(BaseUrl, Token, draft, Ct);
        Assert.Equal(new Sent(null, WiringService.ScopesProblem), sent);
        Assert.Contains("config:plan and gate:write", sent.Problem, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Polling_follows_the_status_and_finds_a_plan_whose_answer_was_lost()
    {
        var homePort = new FakeHomePort { Post = (HttpStatusCode.BadGateway, "") };
        var wiring = homePort.Service();
        var draft = (await wiring.DraftWireAsync(BaseUrl, Token, Form, Ct)).Draft!;

        var lost = (await wiring.SendPlanAsync(BaseUrl, Token, draft, Ct)).Plan!;
        Assert.Null(lost.PlanId);
        Assert.Equal("missing", (await wiring.PollAsync(BaseUrl, Token, lost, Ct)).Status);

        homePort.PlanReads = (HttpStatusCode.OK, $$"""{ "items": [ {{Plan("pending")}} ] }""");
        var found = await wiring.PollAsync(BaseUrl, Token, lost, Ct);
        Assert.Equal("pl_1", found.Plan.PlanId);
        Assert.Equal("pending", found.Status);

        homePort.PlanReads = (HttpStatusCode.OK, Plan("applied", "javascript:alert(1)"));
        var applied = await wiring.PollAsync(BaseUrl, Token, found.Plan, Ct);
        Assert.Equal("applied", applied.Status);
        Assert.Equal("https://home.example.com/admin/plans/pl_1", applied.Plan.ApprovalUrl);
    }

    [Fact]
    public async Task Unwiring_deletes_only_what_carries_the_wirings_reference()
    {
        var homePort = new FakeHomePort
        {
            GateApps = GateApps("rigging-wire-abc"),
            // The second is Rigging's own tab whose address was edited into one the status can't match.
            Tabs = """
                { "items": [
                  { "id": 12, "name": "Uptime", "url": "https://uptime.example.com/", "enabled": true, "owner": "rigging", "ownerRef": "rigging-wire-abc" },
                  { "id": 14, "name": "Edited", "url": "smb://nas/share", "enabled": true, "owner": "rigging", "ownerRef": "rigging-wire-abc" },
                  { "id": 13, "name": "Other", "url": "https://other.example.com/", "enabled": true, "owner": "rigging", "ownerRef": "rigging-wire-def" }
                ] }
                """,
        };
        var wiring = homePort.Service();

        var draft = (await wiring.DraftUnwireAsync(BaseUrl, Token, "rigging-wire-abc", Ct)).Draft!;

        var steps = draft.Body["steps"]!.AsArray();
        Assert.Equal(["gate.app.delete:7", "tab.delete:12", "tab.delete:14"], steps.Select(s => $"{s!["op"]}:{s["id"]}"));
        Assert.Equal(new Drafted(null), await wiring.DraftUnwireAsync(BaseUrl, Token, "rigging-wire-gone", Ct));
    }

    [Theory]
    // Only the gate app's delete is refused; the tab's would have been allowed.
    [InlineData("DELETE gate/apps/7", "auth.high-risk", false)]
    [InlineData("DELETE gate/apps/7", "owner.not-yours", false)]
    // The gate app's delete would have been allowed, but not the tab's.
    [InlineData("DELETE tabs/", "auth.scope", false)]
    [InlineData(null, null, true)]
    public async Task An_unrig_that_needs_approval_for_either_part_deletes_neither(string? refused, string? code, bool docked)
    {
        var homePort = Rigged(docked);
        homePort.RefuseWrite = write => refused is not null && write.StartsWith(refused, StringComparison.Ordinal)
            ? (HttpStatusCode.Forbidden, code!)
            : null;
        var wiring = Service(homePort);
        var draft = (await wiring.DraftUnwireAsync(BaseUrl, Token, "rigging-wire-abc", Ct)).Draft!;

        var applied = await wiring.ApplyAsync(BaseUrl, Token, draft, Ct);

        Assert.Equal((0, null), (applied.Done, applied.Problem));
        Assert.Equal(["gate.app.delete", "tab.delete"], applied.Remaining!.Body["steps"]!.AsArray().Select(s => (string?)s!["op"]));
        Assert.Single(homePort.GateApps);
        Assert.Single(homePort.Tabs);
    }

    [Fact]
    public async Task An_unrig_the_token_may_make_deletes_the_gate_app_then_the_tab()
    {
        var homePort = Rigged(docked: false);
        var wiring = Service(homePort);
        var draft = (await wiring.DraftUnwireAsync(BaseUrl, Token, "rigging-wire-abc", Ct)).Draft!;

        var applied = await wiring.ApplyAsync(BaseUrl, Token, draft, Ct);

        Assert.Equal(new Applied(2, null), applied);
        // The first only asks whether a tab may be deleted: there is no tab 0.
        Assert.Equal(["DELETE tabs/0", "DELETE gate/apps/7", "DELETE tabs/12"], homePort.Writes);
        Assert.Empty(homePort.GateApps);
        Assert.Empty(homePort.Tabs);
    }

    [Fact]
    public async Task An_unrig_writes_nothing_when_it_cant_tell_whether_the_tab_may_be_deleted()
    {
        var homePort = Rigged(docked: false);
        homePort.RefuseWrite = _ => (HttpStatusCode.TooManyRequests, "rate-limited");
        var wiring = Service(homePort);
        var draft = (await wiring.DraftUnwireAsync(BaseUrl, Token, "rigging-wire-abc", Ct)).Draft!;

        var applied = await wiring.ApplyAsync(BaseUrl, Token, draft, Ct);

        Assert.NotNull(applied.Problem);
        Assert.Null(applied.Remaining);
        Assert.Equal(["DELETE tabs/0"], homePort.Writes);
    }

    private static Engine.FakeHomePort Rigged(bool docked)
    {
        var homePort = new Engine.FakeHomePort { DirectAllowed = true };
        homePort.GateApps[7] = JsonNode.Parse("""{ "id": 7, "host": "uptime.example.com", "ownerRef": "rigging-wire-abc" }""")!;
        homePort.Tabs[12] = JsonNode.Parse("""{ "id": 12, "name": "Uptime", "ownerRef": "rigging-wire-abc" }""")!;
        homePort.Tabs[12]["docked"] = docked;
        return homePort;
    }

    private static WiringService Service(HttpMessageHandler homePort)
    {
        var http = new HttpClient(homePort);
        return new WiringService(http, new HomePortClient(http, TimeProvider.System));
    }

    [Fact]
    public async Task A_list_answer_without_items_is_unreadable_rather_than_empty()
    {
        var homePort = new FakeHomePort { Tabs = """{ "items": null }""", PlanReads = (HttpStatusCode.OK, "{}") };
        var wiring = homePort.Service();

        var drafted = await wiring.DraftUnwireAsync(BaseUrl, Token, "rigging-wire-abc", Ct);
        var polled = await wiring.PollAsync(BaseUrl, Token, new PlanRef("rigging-wire-abc"), Ct);

        Assert.NotNull(drafted.Problem);
        Assert.Null(polled.Status);
        Assert.NotNull(polled.Problem);
    }

    private static string GateApps(string ownerRef) =>
        $$"""{ "items": [ { "id": 7, "host": "uptime.example.com", "upstream": "http://192.168.0.20:3001", "enabled": true, "owner": "rigging", "ownerRef": "{{ownerRef}}" } ] }""";

    private static string Plan(string status, string url = "/admin/plans/pl_1") =>
        $$"""{ "id": "pl_1", "status": "{{status}}", "approvalUrl": "{{url}}" }""";

    private sealed class FakeHomePort : HttpMessageHandler
    {
        public string GateApps { get; set; } = """{ "items": [] }""";

        public string Tabs { get; set; } = """{ "items": [] }""";

        public string Categories { get; set; } = """{ "items": [] }""";

        public (HttpStatusCode Status, string Body) PlanReads { get; set; } = (HttpStatusCode.OK, """{ "items": [] }""");

        public (HttpStatusCode Status, string Body) Post { get; set; } = (HttpStatusCode.Created, Plan("pending"));

        public List<string> Posted { get; } = [];

        public WiringService Service()
        {
            var http = new HttpClient(this);
            return new WiringService(http, new HomePortClient(http, TimeProvider.System));
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Assert.Equal(Token, request.Headers.Authorization?.Parameter);
            var path = request.RequestUri!.AbsolutePath;
            (HttpStatusCode Status, string Body) answer = path switch
            {
                _ when request.Method == HttpMethod.Post => Post,
                "/api/admin/v1/gate/apps" => (HttpStatusCode.OK, GateApps),
                "/api/admin/v1/tabs" => (HttpStatusCode.OK, Tabs),
                "/api/admin/v1/categories" => (HttpStatusCode.OK, Categories),
                _ when path.StartsWith("/api/admin/v1/plans", StringComparison.Ordinal) => PlanReads,
                _ => (HttpStatusCode.NotFound, ""),
            };
            if (request.Method == HttpMethod.Post)
            {
                Assert.Equal("/api/admin/v1/plans", path);
                Posted.Add(await request.Content!.ReadAsStringAsync(cancellationToken));
            }

            return new HttpResponseMessage(answer.Status)
            {
                Content = new StringContent(answer.Body, Encoding.UTF8, "application/json"),
            };
        }
    }
}
