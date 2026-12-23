using System.Net;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Approvals;
using Rigging.Agent.Channel;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Library;

public sealed class LibraryInstallTests : IDisposable
{
    private const string ApiKey = "arc_test_key";

    private readonly string _state = Directory.CreateTempSubdirectory("rigging-library-").FullName;
    private readonly ManualTime _time = new();
    private readonly FakeArcane _arcane = new();
    private readonly StringWriter _output = new();
    private readonly PlanStore _store;
    private readonly LibraryPlans _library;
    private readonly string _compose = Recipe.All.Single(r => r.Id == "whoami").Compose("who", 8123);

    public LibraryInstallTests()
    {
        _store = new PlanStore(_state, _time);
        var keyFile = Path.Combine(_state, "arcane-api-key");
        File.WriteAllText(keyFile, ApiKey + "\n");
        _library = Library(new ArcaneSettings("http://arcane.test:3552", keyFile));
    }

    public void Dispose()
    {
        _library.Dispose();
        _arcane.Dispose();
        _output.Dispose();
        Directory.Delete(_state, recursive: true);
    }

    [Fact]
    public async Task An_approved_plan_is_deployed_through_Arcane_once_with_the_exact_text()
    {
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));
        Assert.Equal(LibraryStates.Pending, made.State);
        Assert.Empty(_arcane.Requests);

        Assert.Equal(0, await PlansAsync("approve", made.Code!, "approve"));

        Assert.Equal(
            ["POST /api/agents/0/projects", "POST /api/agents/0/projects/p1/deploy?action=up"],
            _arcane.Requests.Select(r => r.Line));
        Assert.All(_arcane.Requests, r => Assert.Equal(ApiKey, r.Key));
        Assert.Contains(JsonSerializer.Serialize(new { name = "who", composeContent = _compose }), _arcane.Requests[0].Body, StringComparison.Ordinal);
        Assert.Contains(_compose, _output.ToString().ReplaceLineEndings("\n"), StringComparison.Ordinal);
        Assert.DoesNotContain(ApiKey, _output.ToString(), StringComparison.Ordinal);
        Assert.Equal(LibraryStates.Running, Ask(new(Code: made.Code)).State);

        Assert.Equal(1, await PlansAsync("approve", made.Code!, "approve"));
        Assert.Equal(1, await PlansAsync("undo", made.Code!, "undo"));
        Assert.Equal(2, _arcane.Requests.Count);
        Assert.Equal(LibraryStates.Running, Ask(new(Code: made.Code)).State);
    }

    [Fact]
    public async Task Nothing_reaches_Arcane_without_the_hosts_approval()
    {
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));

        Assert.Equal(1, await PlansAsync("approve", made.Code!, "y"));
        Assert.Equal(LibraryStates.Pending, Ask(new(Code: made.Code)).State);

        _time.Advance(PlanStore.PendingLifetime + TimeSpan.FromSeconds(1));
        Assert.Equal(1, await PlansAsync("approve", made.Code!, "approve"));
        Assert.Equal(LibraryStates.Expired, Ask(new(Code: made.Code)).State);
        Assert.Empty(_arcane.Requests);
    }

    [Fact]
    public async Task A_compose_text_that_doesnt_match_its_hash_or_a_recipe_is_refused()
    {
        var other = _compose.Replace("8123", "9999", StringComparison.Ordinal);
        var mismatch = Ask(new("who", other, LibraryRules.Hash(_compose)));
        Assert.Equal((LibraryStates.Refused, null), (mismatch.State, mismatch.Code));

        string[] notRecipes =
        [
            _compose.Replace("name: \"who\"", "name: \"other\"", StringComparison.Ordinal),
            _compose.Replace("services:", "services:" + new string('\n', 3000), StringComparison.Ordinal),
            _compose + "    privileged: true\n",
        ];
        Assert.All(notRecipes, text => Assert.Null(_library.Request(new("who", text, LibraryRules.Hash(text)))));
        Assert.False(LibraryRules.IsProjectName("sk-status-monitoring-prod"));
        Assert.Empty(_store.List());

        // A plan file rewritten on disk after the request.
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));
        var plan = _store.Get(made.Code!)!;
        foreach (var (text, hash) in new[] { (other, LibraryRules.Hash(_compose)), (notRecipes[2], LibraryRules.Hash(notRecipes[2])) })
        {
            _store.Save(plan with { Payload = JsonSerializer.SerializeToElement(new LibraryPlan("who", text, hash), RiggingJson.Options) });
            Assert.Equal(1, await PlansAsync("approve", made.Code!, "approve"));
        }

        Assert.Empty(_arcane.Requests);
    }

    [Fact]
    public async Task A_deploy_error_is_reported_without_Arcanes_text()
    {
        _arcane.Stream = """{"type":"activity","activityId":"a"}""" + "\n" + """{"error":"pull failed for secret-path"}""" + "\n";
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));

        Assert.Equal(1, await PlansAsync("approve", made.Code!, "approve"));

        var status = Ask(new(Code: made.Code));
        Assert.Equal(LibraryStates.Failed, status.State);
        Assert.DoesNotContain("secret-path", status.Message, StringComparison.Ordinal);
        Assert.Contains("secret-path", _output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Without_Arcane_configured_no_plan_is_made()
    {
        using var library = Library(new ArcaneSettings(null, null));

        var result = library.Request(new("who", _compose, LibraryRules.Hash(_compose)))!;

        Assert.False(result.Configured);
        Assert.Null(result.Code);
        Assert.Empty(_store.List());
    }

    private LibraryPlans Library(ArcaneSettings settings) =>
        new(settings, _store, () => new FakeDocker(_arcane), _arcane, _output, _time) { VerifyDelay = TimeSpan.Zero };

    private LibraryDeployResult Ask(LibraryDeployArgs args) => _library.Request(args)!;

    private async Task<int> PlansAsync(string verb, string code, string answer)
    {
        using var input = new StringReader(answer);
        return await PlanCommands.RunAsync(
            [verb, code], _store, [_library], input, _output, TestContext.Current.CancellationToken);
    }

    private sealed class FakeArcane : HttpMessageHandler
    {
        public List<(string Line, string? Key, string Body)> Requests { get; } = [];

        public string Stream { get; set; } = "{\"type\":\"activity\",\"activityId\":\"a\"}\n{\"done\":true}\n";

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add((
                $"{request.Method} {request.RequestUri!.PathAndQuery}",
                request.Headers.TryGetValues("X-API-Key", out var key) ? key.Single() : null,
                await request.Content!.ReadAsStringAsync(cancellationToken)));
            var body = request.RequestUri.Query.Length == 0 ? """{"success":true,"data":{"id":"p1"}}""" : Stream;
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8) };
        }
    }

    // The project's container appears once Arcane was asked to deploy it.
    private sealed class FakeDocker(FakeArcane arcane) : IAgentOperations
    {
        public Task<InventorySnapshot> InventoryListAsync(CancellationToken ct) => Task.FromResult(new InventorySnapshot(
            DateTimeOffset.UtcNow,
            arcane.Requests.Count < 2 ? [] : [new ContainerInfo(
                "0123456789ab", "who-whoami-1", ContainerState.Running, HealthState.None, "unless-stopped",
                DateTimeOffset.UtcNow, new ImageInfo("traefik/whoami", null), new ComposeInfo("who", "whoami", null, [], null),
                [], [], [], [], new Dictionary<string, string>(), new RiskFlags(false, false, false, false, false, []))]));

        public Task<HostFacts> HostFactsAsync(CancellationToken ct) => throw new NotSupportedException();

        public Task<ContainerInfo?> InventoryGetAsync(string idOrName, CancellationToken ct) => throw new NotSupportedException();

        public Task<CertificateStatus> CertStatusAsync(string host, int port, CancellationToken ct) => throw new NotSupportedException();
    }
}
