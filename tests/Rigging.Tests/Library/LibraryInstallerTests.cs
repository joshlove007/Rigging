using System.Text.Json;
using Rigging.Agent.Jobs;
using Rigging.Agent.Library;
using Rigging.Contracts;
using Rigging.Tests.Engine;

namespace Rigging.Tests.Library;

public sealed class LibraryInstallerTests : IDisposable
{
    private readonly FakeArcane _arcane = new();
    private readonly StringWriter _log = new();
    private readonly AgentJobs _jobs;
    private readonly LibraryInstaller _library;
    private readonly string _compose = Recipe.All.Single(r => r.Id == "whoami").Compose("who", 8123);

    public LibraryInstallerTests()
    {
        _jobs = new AgentJobs(TextWriter.Synchronized(_log), TimeProvider.System);
        var docker = new FakeDocker
        {
            // The project's container appears once Arcane was asked to deploy it.
            Containers = () => _arcane.Requests.Count < 2 ? [] : [FakeDocker.Container("whoami", "traefik/whoami", "who")],
        };
        _library = new LibraryInstaller(() => new ArcaneSettings("http://arcane.test:3552", null, ApiKey: _arcane.ApiKey),
            () => docker, _arcane, _jobs, TextWriter.Synchronized(_log)) { VerifyDelay = TimeSpan.Zero };
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _library.Dispose();
        _jobs.Dispose();
        _log.Dispose();
    }

    [Fact]
    public async Task An_install_deploys_exactly_the_recipe_with_no_approval()
    {
        var started = _library.Request(new("who", _compose, LibraryRules.Hash(_compose)))!;
        Assert.Equal(LibraryStates.Deploying, started.State);
        await _jobs.WaitAsync(started.Code!, TimeSpan.FromSeconds(10), Ct);

        Assert.Equal(LibraryStates.Running, _library.Request(new(Code: started.Code))!.State);
        Assert.Equal(["POST /api/agents/0/projects", "POST /api/agents/0/projects/p1/deploy?action=up"],
            _arcane.Requests.Select(r => r.Line));
        Assert.Contains(JsonSerializer.Serialize(new { name = "who", composeContent = _compose }), _arcane.Requests[0].Body,
            StringComparison.Ordinal);
    }

    [Fact]
    public async Task Only_recipes_with_a_matching_hash_are_deployed_and_Arcanes_words_stay_in_the_log()
    {
        Assert.Null(_library.Request(new("who", _compose + "    privileged: true\n", LibraryRules.Hash(_compose))));
        Assert.Equal(LibraryStates.Refused, _library.Request(new("who", _compose, "sha256:00"))!.State);
        Assert.Empty(_arcane.Requests);

        _arcane.Stream = """{"error":"pull failed for secret-path"}""" + "\n";
        var started = _library.Request(new("who", _compose, LibraryRules.Hash(_compose)))!;
        await _jobs.WaitAsync(started.Code!, TimeSpan.FromSeconds(10), Ct);
        var done = _library.Request(new(Code: started.Code))!;

        Assert.Equal(LibraryStates.Failed, done.State);
        Assert.DoesNotContain("secret-path", done.Message, StringComparison.Ordinal);
        Assert.Contains("secret-path", _log.ToString(), StringComparison.Ordinal);
    }
}
