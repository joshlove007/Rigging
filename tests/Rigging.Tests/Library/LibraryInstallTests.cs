using System.Net;
using System.Text;
using System.Text.Json;
using Rigging.Agent.Channel;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Contracts.Channel;
using Rigging.Tests.Channel;

namespace Rigging.Tests.Library;

public sealed class LibraryInstallTests : IDisposable
{
    private const string ApiKey = "arc_test_key";

    private readonly string _state = Directory.CreateTempSubdirectory("rigging-library-").FullName;
    private readonly ManualTime _time = new();
    private readonly FakeArcane _arcane = new();
    private readonly StringWriter _output = new();
    private readonly LibraryPlans _plans;
    private readonly ArcaneSettings _settings;
    private readonly string _compose = Recipe.All.Single(r => r.Id == "whoami").Compose("who", 8123);

    public LibraryInstallTests()
    {
        _plans = new LibraryPlans(_state, _time);
        var keyFile = Path.Combine(_state, "arcane-api-key");
        File.WriteAllText(keyFile, ApiKey + "\n");
        _settings = new ArcaneSettings("http://arcane.test:3552", keyFile);
    }

    public void Dispose()
    {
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

        Assert.Equal(0, await ApproveAsync(made.Code!, "y"));

        Assert.Equal(
            ["POST /api/agents/0/projects", "POST /api/agents/0/projects/p1/deploy?action=up"],
            _arcane.Requests.Select(r => r.Line));
        Assert.All(_arcane.Requests, r => Assert.Equal(ApiKey, r.Key));
        Assert.Contains(JsonSerializer.Serialize(new { name = "who", composeContent = _compose }), _arcane.Requests[0].Body, StringComparison.Ordinal);
        Assert.Contains(_compose, _output.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(ApiKey, _output.ToString(), StringComparison.Ordinal);
        Assert.Equal(LibraryStates.Running, Ask(new(Code: made.Code)).State);

        Assert.Equal(1, await ApproveAsync(made.Code!, "y"));
        Assert.Equal(2, _arcane.Requests.Count);
    }

    [Fact]
    public async Task Nothing_reaches_Arcane_without_the_hosts_approval()
    {
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));

        Assert.Equal(1, await ApproveAsync(made.Code!, ""));
        Assert.Equal(LibraryStates.Pending, Ask(new(Code: made.Code)).State);

        _time.Advance(LibraryPlans.ApprovalWindow + TimeSpan.FromSeconds(1));
        Assert.Equal(1, await ApproveAsync(made.Code!, "y"));
        Assert.Equal(LibraryStates.Expired, Ask(new(Code: made.Code)).State);
        Assert.Empty(_arcane.Requests);
    }

    [Fact]
    public async Task A_compose_text_that_doesnt_match_its_hash_is_refused()
    {
        var other = _compose.Replace("8123", "9999", StringComparison.Ordinal);
        var response = Handler().Handle(new("who", other, LibraryRules.Hash(_compose)));
        Assert.Equal(LibraryRules.HashMismatch, response.Error);

        // Changed on disk after the plan was made.
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));
        _plans.Save(_plans.Read(made.Code!)! with { Compose = other });
        Assert.Equal(1, await ApproveAsync(made.Code!, "y"));
        Assert.Empty(_arcane.Requests);
    }

    [Fact]
    public async Task Only_the_built_in_text_for_that_project_is_accepted()
    {
        string[] others =
        [
            _compose.Replace("name: \"who\"", "name: \"other\"", StringComparison.Ordinal),
            _compose.Replace("services:", "services:" + new string('\n', 3000), StringComparison.Ordinal),
            _compose + "    privileged: true\n",
        ];
        Assert.All(others, text => Assert.Equal(
            ChannelErrors.BadArgs, Handler().Handle(new("who", text, LibraryRules.Hash(text))).Error));

        Assert.False(LibraryRules.IsProjectName("sk-status-monitoring-prod"));

        // A plan file rewritten on disk, hash and all.
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));
        _plans.Save(_plans.Read(made.Code!)! with { Compose = others[2], ComposeSha256 = LibraryRules.Hash(others[2]) });
        Assert.Equal(1, await ApproveAsync(made.Code!, "y"));
        Assert.Empty(_arcane.Requests);
    }

    [Fact]
    public async Task A_deploy_error_is_reported_without_Arcanes_text()
    {
        _arcane.Stream = """{"type":"activity","activityId":"a"}""" + "\n" + """{"error":"pull failed for secret-path"}""" + "\n";
        var made = Ask(new("who", _compose, LibraryRules.Hash(_compose)));

        Assert.Equal(1, await ApproveAsync(made.Code!, "y"));

        var status = Ask(new(Code: made.Code));
        Assert.Equal(LibraryStates.Failed, status.State);
        Assert.DoesNotContain("secret-path", status.Message, StringComparison.Ordinal);
        Assert.Contains("secret-path", _output.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Without_Arcane_configured_no_plan_is_made()
    {
        var handler = new LibraryDeploy(_plans, new ArcaneSettings(null, null));

        var response = handler.Handle(new("who", _compose, LibraryRules.Hash(_compose)));

        var result = response.Result!.Value.Deserialize<LibraryDeployResult>(RiggingJson.Options)!;
        Assert.False(result.Configured);
        Assert.Null(result.Code);
    }

    private LibraryDeploy Handler() => new(_plans, _settings);

    private LibraryDeployResult Ask(LibraryDeployArgs args) =>
        Handler().Handle(args).Result!.Value.Deserialize<LibraryDeployResult>(RiggingJson.Options)!;

    private async Task<int> ApproveAsync(string code, string answer)
    {
        using var input = new StringReader(answer);
        var approval = new PlanApproval(_plans, _settings, new FakeDocker(_arcane), _arcane, input, _output)
        {
            VerifyDelay = TimeSpan.Zero,
        };
        return await approval.RunAsync(code, TestContext.Current.CancellationToken);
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
